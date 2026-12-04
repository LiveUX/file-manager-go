package filemanager

import (
	"archive/zip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed i18n/*.json
var embeddedI18n embed.FS

// VolumeConfig defines a mounted storage volume.
type VolumeConfig struct {
	Name            string
	Label           string
	Root            string
	URLPrefix       string
	MaxStorageBytes int64
	ReadOnly        bool
}

// AuthContext is passed to Authorizer for every operation.
type AuthContext struct {
	Request    *http.Request
	Action     string
	Profile    string
	Volume     string
	Path       string
	TargetPath string
}

// Config configures the LiveUX FileManager HTTP handler.
type Config struct {
	Volumes            []VolumeConfig
	BaseURL            string
	CSRFToken          string
	CSRFRequired       bool
	ShareSecret        string
	TrashEnabled       bool
	UploadMaxSizeBytes int64
	Authorizer         func(ctx AuthContext) bool
}

// Handler implements http.Handler (compatible with net/http, Gin, Echo, Chi, Fiber).
type Handler struct {
	cfg         Config
	shareSecret []byte
}

// NewHandler builds a framework-agnostic http.Handler implementing the LiveUX FileManager HTTP Protocol.
func NewHandler(cfg Config) (*Handler, error) {
	if len(cfg.Volumes) == 0 {
		return nil, errors.New("liveux/file-manager-go: at least one VolumeConfig is required")
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "/_liveux-file-manager"
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.UploadMaxSizeBytes <= 0 {
		cfg.UploadMaxSizeBytes = 10 * 1024 * 1024
	}
	secret := cfg.ShareSecret
	if secret == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		secret = hex.EncodeToString(b)
	}
	return &Handler{cfg: cfg, shareSecret: []byte(secret)}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	sub := r.URL.Path
	if h.cfg.BaseURL != "" && strings.HasPrefix(sub, h.cfg.BaseURL) {
		sub = sub[len(h.cfg.BaseURL):]
	}
	sub = strings.TrimRight(sub, "/")
	if sub == "" {
		sub = "/"
	}

	var err error
	switch {
	case r.Method == http.MethodGet && sub == "/api/i18n":
		err = h.handleI18n(w, r)
	case r.Method == http.MethodGet && sub == "/api/list":
		err = h.handleList(w, r, started)
	case r.Method == http.MethodGet && sub == "/api/tree":
		err = h.handleTree(w, r)
	case r.Method == http.MethodGet && sub == "/api/trash":
		err = h.handleTrash(w, r)
	case r.Method == http.MethodGet && sub == "/api/preview-text":
		err = h.handlePreviewText(w, r)
	case r.Method == http.MethodGet && (sub == "/download" || sub == "/thumb"):
		err = h.handleDownload(w, r, sub == "/thumb")
	case r.Method == http.MethodGet && sub == "/share":
		err = h.handleShare(w, r)
	case r.Method == http.MethodPost && sub == "/upload":
		err = h.handleUpload(w, r)
	case r.Method == http.MethodPost && sub == "/zip":
		err = h.handleZip(w, r)
	case r.Method == http.MethodPost && sub == "/api/action":
		err = h.handleAction(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "Not Found"})
		return
	}

	if err != nil {
		var se *SecurityError
		if errors.As(err, &se) {
			writeJSON(w, se.Status, map[string]any{"ok": false, "error": se.Message, "code": se.Code})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
	}
}

func (h *Handler) resolveVolume(name string) (*VolumeConfig, error) {
	if name == "" {
		return &h.cfg.Volumes[0], nil
	}
	for i := range h.cfg.Volumes {
		if h.cfg.Volumes[i].Name == name {
			return &h.cfg.Volumes[i], nil
		}
	}
	return nil, newSecErr(http.StatusBadRequest, "errors.invalid_volume", fmt.Sprintf("Unknown volume %q", name))
}

func (h *Handler) authorize(r *http.Request, action, profile, vol, p, target string) error {
	if h.cfg.Authorizer == nil {
		return nil
	}
	if !h.cfg.Authorizer(AuthContext{Request: r, Action: action, Profile: profile, Volume: vol, Path: p, TargetPath: target}) {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Access denied.")
	}
	return nil
}

func (h *Handler) assertCSRF(r *http.Request, formToken string) error {
	if !h.cfg.CSRFRequired || h.cfg.CSRFToken == "" {
		return nil
	}
	submitted := r.Header.Get("X-LiveUX-FM-CSRF")
	if submitted == "" {
		submitted = formToken
	}
	if subtle.ConstantTimeCompare([]byte(submitted), []byte(h.cfg.CSRFToken)) != 1 {
		return newSecErr(http.StatusForbidden, "errors.csrf_invalid", "Invalid or missing CSRF token.")
	}
	return nil
}

func (h *Handler) handleI18n(w http.ResponseWriter, r *http.Request) error {
	loc := normalizeLocale(r.URL.Query().Get("locale"))
	raw, err := embeddedI18n.ReadFile("i18n/" + loc + ".json")
	if err != nil {
		raw, err = embeddedI18n.ReadFile("i18n/en.json")
		if err != nil {
			return err
		}
		loc = "en"
	}
	var messages map[string]string
	_ = json.Unmarshal(raw, &messages)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "locale": loc, "messages": messages})
	return nil
}

func (h *Handler) handleList(w http.ResponseWriter, r *http.Request, started time.Time) error {
	q := r.URL.Query()
	profile := defaultStr(q.Get("profile"), "default")
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil {
		return err
	}
	if err := h.authorize(r, "view", profile, vol.Name, cleanPath, ""); err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	absDir, err := ResolveConfined(rootReal, cleanPath)
	if err != nil {
		return err
	}

	entries, _ := os.ReadDir(absDir)
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		rel := name
		if cleanPath != "" {
			rel = cleanPath + "/" + name
		}
		mtime := info.ModTime().Unix()
		if e.IsDir() {
			items = append(items, map[string]any{
				"kind":         "folder",
				"name":         name,
				"path":         rel,
				"lastModified": mtime,
			})
		} else {
			ext := getExt(name)
			qs := fmt.Sprintf("profile=%s&volume=%s&path=%s", url.QueryEscape(profile), url.QueryEscape(vol.Name), url.QueryEscape(rel))
			dl := h.cfg.BaseURL + "/download?" + qs
			items = append(items, map[string]any{
				"kind":          "file",
				"name":          name,
				"path":          rel,
				"size":          info.Size(),
				"sizeFormatted": formatBytes(info.Size()),
				"extension":     ext,
				"ext":           ext,
				"mime":          guessMime(name),
				"category":      categoryForExt(ext),
				"lastModified":  mtime,
				"createdAt":     mtime,
				"isImage":       isImageExt(ext),
				"url":           dl + "&inline=1",
				"downloadUrl":   dl,
			})
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i]["kind"] != items[j]["kind"] {
			return items[i]["kind"] == "folder"
		}
		return strings.ToLower(fmt.Sprint(items[i]["name"])) < strings.ToLower(fmt.Sprint(items[j]["name"]))
	})

	perPage := 24
	if v, err := strconv.Atoi(q.Get("perPage")); err == nil && v >= 1 && v <= 500 {
		perPage = v
	}
	total := len(items)
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"volume":          vol.Name,
		"volumeLabel":     vol.Label,
		"path":            cleanPath,
		"fallbackApplied": false,
		"recursive":       false,
		"serverPaginated": false,
		"filterApplied":   false,
		"breadcrumbs":     buildBreadcrumbs(cleanPath),
		"items":           items,
		"total":           total,
		"page":            1,
		"perPage":         perPage,
		"totalPages":      totalPages,
		"fromCache":       false,
		"durationMs":      float64(time.Since(started).Microseconds()) / 1000.0,
		"quota":           nil,
	})
	return nil
}

func (h *Handler) handleTree(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	profile := defaultStr(q.Get("profile"), "default")
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil {
		return err
	}
	if err := h.authorize(r, "view", profile, vol.Name, cleanPath, ""); err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	absDir, err := ResolveConfined(rootReal, cleanPath)
	if err != nil {
		return err
	}

	folders := make([]map[string]any, 0)
	collectTree(absDir, cleanPath, q.Get("full") == "1", 0, &folders)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "volume": vol.Name, "folders": folders})
	return nil
}

func (h *Handler) handleTrash(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	trashDir := filepath.Join(rootReal, ".trash")
	entries := make([]map[string]any, 0)
	if list, err := os.ReadDir(trashDir); err == nil {
		for _, e := range list {
			id, name, ok := strings.Cut(e.Name(), "__")
			if !ok {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			entries = append(entries, map[string]any{
				"id":           id,
				"name":         name,
				"originalPath": name,
				"isFolder":     e.IsDir(),
				"size":         info.Size(),
				"deletedAt":    info.ModTime().Format("2006-01-02 15:04"),
				"deletedAtTs":  info.ModTime().Unix(),
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "entries": entries})
	return nil
}

func (h *Handler) handlePreviewText(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil || cleanPath == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	ext := getExt(cleanPath)
	if !isSafeTextExt(ext) {
		return newSecErr(http.StatusUnprocessableEntity, "errors.preview_unsupported", "Unsupported preview type.")
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	abs, err := ResolveConfined(rootReal, cleanPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return newSecErr(http.StatusNotFound, "errors.not_found", "File not found.")
	}
	truncated := len(data) > 65536
	if truncated {
		data = data[:65536]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "content": string(data), "truncated": truncated, "size": len(data), "ext": ext})
	return nil
}

func (h *Handler) handleDownload(w http.ResponseWriter, r *http.Request, isThumb bool) error {
	q := r.URL.Query()
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil || cleanPath == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	abs, err := ResolveConfined(rootReal, cleanPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return newSecErr(http.StatusNotFound, "errors.not_found", "File not found.")
	}
	name := path.Base(cleanPath)
	inline := isThumb || q.Get("inline") == "1"
	disp := "attachment"
	if inline {
		disp = "inline"
		w.Header().Set("Content-Security-Policy", "sandbox")
	}
	w.Header().Set("Content-Type", guessMime(name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disp, name))
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return nil
}

func (h *Handler) handleShare(w http.ResponseWriter, r *http.Request) error {
	token := r.URL.Query().Get("token")
	payloadB64, sig, ok := strings.Cut(token, ".")
	if !ok {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Invalid share token.")
	}
	mac := hmac.New(sha256.New, h.shareSecret)
	mac.Write([]byte(payloadB64))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Invalid share signature.")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Malformed share token.")
	}
	var claims struct {
		V   string `json:"v"`
		P   string `json:"p"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || time.Now().Unix() > claims.Exp {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Share link expired.")
	}
	vol, err := h.resolveVolume(claims.V)
	if err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	abs, err := ResolveConfined(rootReal, claims.P)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return newSecErr(http.StatusNotFound, "errors.not_found", "File not found.")
	}
	w.Header().Set("Content-Type", guessMime(path.Base(claims.P)))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return nil
}

func (h *Handler) handleUpload(w http.ResponseWriter, r *http.Request) error {
	if err := r.ParseMultipartForm(h.cfg.UploadMaxSizeBytes); err != nil {
		return newSecErr(http.StatusBadRequest, "errors.upload_failed", "Invalid multipart form.")
	}
	if err := h.assertCSRF(r, r.FormValue("_token")); err != nil {
		return err
	}
	vol, err := h.resolveVolume(r.FormValue("volume"))
	if err != nil {
		return err
	}
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	dirPath, err := NormalizeRelativePath(r.FormValue("path"))
	if err != nil {
		return err
	}
	f, header, err := r.FormFile("file")
	if err != nil {
		return newSecErr(http.StatusUnprocessableEntity, "errors.upload_failed", "Missing uploaded file.")
	}
	defer f.Close()

	rawName := defaultStr(r.FormValue("originalName"), header.Filename)
	name, err := AssertSafeFilename(rawName)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, h.cfg.UploadMaxSizeBytes+1))
	if err != nil || int64(len(data)) > h.cfg.UploadMaxSizeBytes {
		return newSecErr(http.StatusUnprocessableEntity, "errors.file_too_large", "File exceeds upload limit.")
	}

	rel := name
	if dirPath != "" {
		rel = dirPath + "/" + name
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	abs, err := ResolveConfined(rootReal, rel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(abs, data, 0o644); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"completed": true,
		"file":      map[string]any{"kind": "file", "name": name, "path": rel, "size": len(data)},
	})
	return nil
}

func (h *Handler) handleZip(w http.ResponseWriter, r *http.Request) error {
	if err := h.assertCSRF(r, ""); err != nil {
		return err
	}
	var req struct {
		Volume string   `json:"volume"`
		Paths  []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 {
		return newSecErr(http.StatusUnprocessableEntity, "errors.invalid_json", "Paths are required.")
	}
	vol, err := h.resolveVolume(req.Volume)
	if err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="archive.zip"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	zw := zip.NewWriter(w)
	defer zw.Close()

	for _, raw := range req.Paths {
		clean, err := NormalizeRelativePath(raw)
		if err != nil {
			continue
		}
		abs, err := ResolveConfined(rootReal, clean)
		if err != nil {
			continue
		}
		if data, err := os.ReadFile(abs); err == nil {
			if fw, err := zw.Create(clean); err == nil {
				_, _ = fw.Write(data)
			}
		}
	}
	return nil
}

func (h *Handler) handleAction(w http.ResponseWriter, r *http.Request) error {
	if err := h.assertCSRF(r, ""); err != nil {
		return err
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&payload); err != nil {
		return newSecErr(http.StatusBadRequest, "errors.invalid_json", "Invalid JSON payload.")
	}
	action, _ := payload["action"].(string)
	volName, _ := payload["volume"].(string)
	vol, err := h.resolveVolume(volName)
	if err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}

	switch action {
	case "createFolder":
		if vol.ReadOnly {
			return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
		}
		parent, err := NormalizeRelativePath(fmt.Sprint(payload["parentPath"]))
		if err != nil {
			return err
		}
		name, err := NormalizeSegment(fmt.Sprint(payload["name"]))
		if err != nil {
			return err
		}
		rel := name
		if parent != "" {
			rel = parent + "/" + name
		}
		abs, err := ResolveConfined(rootReal, rel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(abs, 0o755); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": rel, "message": "Folder created: " + name})
		return nil

	case "rename":
		if vol.ReadOnly {
			return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
		}
		oldRel, err := NormalizeRelativePath(fmt.Sprint(payload["path"]))
		if err != nil {
			return err
		}
		newName, err := NormalizeSegment(fmt.Sprint(payload["newName"]))
		if err != nil {
			return err
		}
		parent := path.Dir(oldRel)
		newRel := newName
		if parent != "." && parent != "" {
			newRel = parent + "/" + newName
		}
		oldAbs, err := ResolveConfined(rootReal, oldRel)
		if err != nil {
			return err
		}
		newAbs, err := ResolveConfined(rootReal, newRel)
		if err != nil {
			return err
		}
		if err := os.Rename(oldAbs, newAbs); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": newRel, "message": "Renamed to " + newName})
		return nil

	case "delete":
		if vol.ReadOnly {
			return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
		}
		var paths []string
		if rawList, ok := payload["paths"].([]any); ok {
			for _, item := range rawList {
				paths = append(paths, fmt.Sprint(item))
			}
		}
		for _, raw := range paths {
			clean, err := NormalizeRelativePath(raw)
			if err != nil {
				return err
			}
			abs, err := ResolveConfined(rootReal, clean)
			if err != nil {
				return err
			}
			if h.cfg.TrashEnabled {
				trashDir := filepath.Join(rootReal, ".trash")
				_ = os.MkdirAll(trashDir, 0o755)
				b := make([]byte, 6)
				_, _ = rand.Read(b)
				dst := filepath.Join(trashDir, hex.EncodeToString(b)+"__"+path.Base(clean))
				_ = os.Rename(abs, dst)
			} else {
				_ = os.RemoveAll(abs)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Deleted."})
		return nil

	case "purgeTrash":
		id, _ := payload["id"].(string)
		trashDir := filepath.Join(rootReal, ".trash")
		if list, err := os.ReadDir(trashDir); err == nil {
			for _, e := range list {
				if strings.HasPrefix(e.Name(), id+"__") {
					_ = os.RemoveAll(filepath.Join(trashDir, e.Name()))
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Purged."})
		return nil

	case "emptyTrash":
		_ = os.RemoveAll(filepath.Join(rootReal, ".trash"))
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Trash emptied."})
		return nil

	case "clearCache", "checkUsage", "abortUpload":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "usage": []any{}, "message": "OK"})
		return nil

	default:
		return newSecErr(http.StatusUnprocessableEntity, "errors.unknown_action", fmt.Sprintf("Unknown action %q", action))
	}
}

func collectTree(absDir, relDir string, recursive bool, depth int, out *[]map[string]any) {
	if depth > 6 {
		return
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		rel := e.Name()
		if relDir != "" {
			rel = relDir + "/" + e.Name()
		}
		*out = append(*out, map[string]any{"name": e.Name(), "path": rel, "parent": relDir})
		if recursive {
			collectTree(filepath.Join(absDir, e.Name()), rel, true, depth+1, out)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func defaultStr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func buildBreadcrumbs(cleanPath string) []map[string]string {
	if cleanPath == "" {
		return []map[string]string{}
	}
	parts := strings.Split(cleanPath, "/")
	out := make([]map[string]string, 0, len(parts))
	acc := ""
	for _, p := range parts {
		if acc != "" {
			acc += "/"
		}
		acc += p
		out = append(out, map[string]string{"label": p, "path": acc})
	}
	return out
}

func guessMime(filename string) string {
	if m := mime.TypeByExtension("." + getExt(filename)); m != "" {
		return m
	}
	return "application/octet-stream"
}
