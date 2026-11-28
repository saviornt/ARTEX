package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// REA reverse-engineering HTTP API: artifact registration (upload + authorize) and a
// status probe for the bundled REA MCP sidecar. The analysis itself runs through the
// REA MCP tools; these endpoints back the dedicated Reverse Engineering UI section.
// See docs/integration_plans/rea-integration-plan.md.

const (
	// reaMCPName is the seeded MCP server row (db/schema.sql) for the REA sidecar.
	reaMCPName = "rea"
	// maxArtifactUpload caps a single artifact upload (256 MiB).
	maxArtifactUpload = 256 << 20
)

// reaArtifactsDir is where uploaded artifacts are stored: <dataDir>/rea/<sha256>/<name>.
// The REA sidecar shares the same mount at the same path, so the file is readable by
// REA at exactly this path (no host/container translation).
func (s *Server) reaArtifactsDir() string {
	return filepath.Join(s.m.dir, "rea")
}

// GET /api/rea/status — reports whether the REA sidecar MCP is configured, enabled and
// healthy, with its discovered tool count, so the UI can guide the operator.
func (s *Server) reaStatus(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"configured": false,
		"enabled":    false,
		"healthy":    false,
		"tool_count": 0,
		"data_root":  s.reaArtifactsDir(),
	}
	for _, m := range servers {
		if m.Name != reaMCPName {
			continue
		}
		resp["configured"] = true
		resp["enabled"] = m.Enabled
		resp["url"] = m.URL
		if m.LastConnectOK != nil {
			resp["healthy"] = *m.LastConnectOK
		}
		if m.LastConnectErr != nil {
			resp["last_error"] = *m.LastConnectErr
		}
		if tools, err := s.m.pg.MCPToolNames(m.ID); err == nil {
			resp["tool_count"] = len(tools)
		}
		break
	}
	writeJSON(w, 200, resp)
}

// POST /api/rea/artifacts — multipart upload of a file to reverse-engineer. The file is
// hashed (SHA256), stored under the shared REA mount, and registered as an authorized
// `artifact` asset. This is the operator-authorized ingestion gate: an artifact only
// becomes an RE target by being registered here (or by an in-scope worker).
//
// Form fields: file (required), source (optional provenance), task_id (optional int).
func (s *Server) reaUploadArtifact(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxArtifactUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "failed to parse the upload or size limit exceeded: "+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "missing upload file (form field file)")
		return
	}
	hdr := files[0]
	name := filepath.Base(hdr.Filename)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		writeErr(w, 400, "invalid filename")
		return
	}
	source := r.FormValue("source")
	var taskID int64
	if v := r.FormValue("task_id"); v != "" {
		taskID, _ = strconv.ParseInt(v, 10, 64)
	}

	// Hash into a temp file first; the final location is content-addressed.
	tmp, err := os.CreateTemp(s.m.dir, ".rea-upload-*")
	if err != nil {
		writeErr(w, 500, "staging failed: "+err.Error())
		return
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	src, err := hdr.Open()
	if err != nil {
		tmp.Close()
		writeErr(w, 500, "open upload failed: "+err.Error())
		return
	}
	h := sha256.New()
	size, err := io.Copy(tmp, io.TeeReader(src, h))
	src.Close()
	tmp.Close()
	if err != nil {
		writeErr(w, 500, "save failed: "+err.Error())
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))

	// Content-addressed destination: <dataDir>/rea/<sha256>/<name>.
	destDir := filepath.Join(s.reaArtifactsDir(), sum)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		writeErr(w, 500, "mkdir failed: "+err.Error())
		return
	}
	dest := filepath.Join(destDir, name)
	if _, statErr := os.Stat(dest); os.IsNotExist(statErr) {
		if err := os.Rename(tmpName, dest); err != nil {
			writeErr(w, 500, "store failed: "+err.Error())
			return
		}
	}

	sz := size
	id, err := as.UpsertArtifact(db.UpsertArtifactReq{
		SHA256: sum,
		Name:   name,
		Format: artifactFormatHint(name),
		Size:   &sz,
		Source: source,
		TaskID: taskID,
	})
	if err != nil {
		writeErr(w, 500, "register artifact failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id":     id,
		"sha256": sum,
		"name":   name,
		"size":   size,
		"path":   dest, // pass this path to REA tools (shared mount)
	})
}

// artifactFormatHint is a best-effort format label from the filename extension. REA
// authoritatively determines the real format on analysis; this only pre-fills the asset
// so the UI has something to show before the first analysis runs.
func artifactFormatHint(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".apk":
		return "apk"
	case ".ipa":
		return "ipa"
	case ".hap":
		return "hap"
	case ".exe", ".dll", ".sys":
		return "pe"
	case ".so":
		return "elf"
	case ".dylib":
		return "macho"
	case ".wasm":
		return "wasm"
	case ".jar":
		return "jar"
	case ".dex":
		return "dex"
	case ".pyc":
		return "pyc"
	case ".asar":
		return "asar"
	case ".zip", ".tar", ".gz", ".bin", ".img":
		return "container"
	default:
		return ""
	}
}
