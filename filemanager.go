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
	// Optional custom handler for /upload/presign, /upload/presign/complete, and /upload/presign/abort.
	PresignHandler http.HandlerFunc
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
	case r.Method == http.MethodPost && (sub == "/upload/presign" || sub == "/upload/presign/complete" || sub == "/upload/presign/abort"):
		err = h.handlePresign(w, r)
	case r.Method == http.MethodPost && sub == "/image-edit":
		err = h.handleImageEdit(w, r)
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

func (h *Handler) serializeFile(vol *VolumeConfig, profile, rel, name string, size, mtime int64, meta StoredMeta) map[string]any {
	ext := getExt(name)
	isImg := isImageExt(ext)
	qs := fmt.Sprintf("profile=%s&volume=%s&path=%s", url.QueryEscape(profile), url.QueryEscape(vol.Name), url.QueryEscape(rel))
	dl := h.cfg.BaseURL + "/download?" + qs
	inlineURL := dl + "&inline=1"
	if vol.URLPrefix != "" {
		inlineURL = strings.TrimRight(vol.URLPrefix, "/") + "/" + rel
	}
	var thumbURL any
	if isImg {
		thumbURL = fmt.Sprintf("%s/thumb?%s&v=%d", h.cfg.BaseURL, qs, mtime)
	}
	var fileMeta any
	if fm, ok := meta.Files[rel]; ok {
		fileMeta = fm
	}
	return map[string]any{
		"kind":          "file",
		"name":          name,
		"path":          rel,
		"size":          size,
		"sizeFormatted": formatBytes(size),
		"extension":     ext,
		"ext":           ext,
		"mime":          guessMime(name),
		"category":      categoryForExt(ext),
		"lastModified":  mtime,
		"createdAt":     mtime,
		"isImage":       isImg,
		"url":           inlineURL,
		"downloadUrl":   dl,
		"thumbUrl":      thumbURL,
		"meta":          fileMeta,
	}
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

	meta := readMeta(rootReal)
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	recursive := q.Get("recursive") == "1" && search != ""
	typeFilter := defaultStr(q.Get("type"), "all")
	sortBy := defaultStr(q.Get("sortBy"), "name")
	sortDir := q.Get("sortDir")

	items := make([]map[string]any, 0)
	var collect func(dirAbs, dirRel string, depth int)
	collect = func(dirAbs, dirRel string, depth int) {
		entries, err := os.ReadDir(dirAbs)
		if err != nil {
			return
		}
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
			if dirRel != "" {
				rel = dirRel + "/" + name
			}
			mtime := info.ModTime().Unix()
			if e.IsDir() {
				if !recursive || strings.Contains(strings.ToLower(name), search) {
					fm := meta.Folders[rel]
					items = append(items, map[string]any{
						"kind":         "folder",
						"name":         name,
						"path":         rel,
						"color":        fm.Color,
						"icon":         fm.Icon,
						"pinned":       fm.Pinned,
						"itemCount":    countVisibleChildren(filepath.Join(dirAbs, name)),
						"lastModified": mtime,
					})
				}
				if recursive && depth < 6 {
					collect(filepath.Join(dirAbs, name), rel, depth+1)
				}
			} else {
				if search == "" || strings.Contains(strings.ToLower(name), search) {
					items = append(items, h.serializeFile(vol, profile, rel, name, info.Size(), mtime, meta))
				}
			}
		}
	}
	collect(absDir, cleanPath, 0)

	filtered := make([]map[string]any, 0, len(items))
	for _, it := range items {
		if !recursive && search != "" && !strings.Contains(strings.ToLower(fmt.Sprint(it["name"])), search) {
			continue
		}
		if typeFilter != "all" {
			if typeFilter == "folder" && it["kind"] != "folder" {
				continue
			}
			if typeFilter != "folder" && (it["kind"] != "file" || it["category"] != typeFilter) {
				continue
			}
		}
		filtered = append(filtered, it)
	}

	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i]["kind"] != filtered[j]["kind"] {
			return filtered[i]["kind"] == "folder"
		}
		cmp := 0
		switch sortBy {
		case "size":
			a, _ := filtered[i]["size"].(int64)
			b, _ := filtered[j]["size"].(int64)
			if a < b {
				cmp = -1
			} else if a > b {
				cmp = 1
			}
		case "date":
			a, _ := filtered[i]["lastModified"].(int64)
			b, _ := filtered[j]["lastModified"].(int64)
			if a < b {
				cmp = -1
			} else if a > b {
				cmp = 1
			}
		case "type":
			cmp = strings.Compare(fmt.Sprint(filtered[i]["extension"]), fmt.Sprint(filtered[j]["extension"]))
		default:
			cmp = strings.Compare(strings.ToLower(fmt.Sprint(filtered[i]["name"])), strings.ToLower(fmt.Sprint(filtered[j]["name"])))
		}
		if sortDir == "desc" {
			return cmp > 0
		}
		return cmp < 0
	})

	perPage := 24
	if v, err := strconv.Atoi(q.Get("perPage")); err == nil && v >= 1 && v <= 500 {
		perPage = v
	}
	page := 1
	if v, err := strconv.Atoi(q.Get("page")); err == nil && v >= 1 {
		page = v
	}
	total := len(filtered)
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}

	resp := map[string]any{
		"ok":              true,
		"volume":          vol.Name,
		"volumeLabel":     vol.Label,
		"path":            cleanPath,
		"fallbackApplied": false,
		"recursive":       recursive,
		"serverPaginated": false,
		"filterApplied":   false,
		"breadcrumbs":     buildBreadcrumbs(cleanPath),
		"items":           filtered,
		"total":           total,
		"page":            page,
		"perPage":         perPage,
		"totalPages":      totalPages,
		"fromCache":       false,
		"durationMs":      float64(time.Since(started).Microseconds()) / 1000.0,
		"quota":           buildQuotaSummary(vol, rootReal),
	}
	if q.Get("includeTree") == "1" {
		tree := make([]map[string]any, 0)
		collectTree(rootReal, "", true, 0, meta, &tree)
		resp["tree"] = tree
	}
	writeJSON(w, http.StatusOK, resp)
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

	meta := readMeta(rootReal)
	folders := make([]map[string]any, 0)
	if q.Get("full") == "1" {
		collectTree(rootReal, "", true, 0, meta, &folders)
	} else {
		collectTree(absDir, cleanPath, false, 0, meta, &folders)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "volume": vol.Name, "folders": folders})
	return nil
}

func (h *Handler) handleTrash(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	profile := defaultStr(q.Get("profile"), "default")
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	if err := h.authorize(r, "view", profile, vol.Name, "", ""); err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}

	records := readTrashIndex(rootReal)
	entries := make([]map[string]any, 0, len(records))
	seen := make(map[string]bool, len(records))
	for _, rec := range records {
		seen[rec.StoredName] = true
		entries = append(entries, map[string]any{
			"id":           rec.ID,
			"name":         rec.Name,
			"originalPath": rec.OriginalPath,
			"isFolder":     rec.IsFolder,
			"size":         rec.Size,
			"deletedAt":    time.Unix(rec.DeletedAt, 0).Format("2006-01-02 15:04"),
			"deletedAtTs":  rec.DeletedAt,
		})
	}
	// Fallback for legacy id__name entries without index.json
	trashDir := filepath.Join(rootReal, trashDirName)
	if list, err := os.ReadDir(trashDir); err == nil {
		for _, e := range list {
			if e.Name() == trashIndexFilename || seen[e.Name()] {
				continue
			}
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
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"entries": entries,
		"quota":   buildQuotaSummary(vol, rootReal),
	})
	return nil
}

func (h *Handler) handlePreviewText(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	profile := defaultStr(q.Get("profile"), "default")
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil || cleanPath == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	if err := h.authorize(r, "view", profile, vol.Name, cleanPath, ""); err != nil {
		return err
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
	fullSize := len(data)
	truncated := fullSize > 65536
	if truncated {
		data = data[:65536]
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "content": string(data), "truncated": truncated, "size": fullSize, "ext": ext})
	return nil
}

func (h *Handler) handleDownload(w http.ResponseWriter, r *http.Request, isThumb bool) error {
	q := r.URL.Query()
	profile := defaultStr(q.Get("profile"), "default")
	vol, err := h.resolveVolume(q.Get("volume"))
	if err != nil {
		return err
	}
	cleanPath, err := NormalizeRelativePath(q.Get("path"))
	if err != nil || cleanPath == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	if err := h.authorize(r, "download", profile, vol.Name, cleanPath, ""); err != nil {
		return err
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
	if isThumb {
		w.Header().Set("Cache-Control", "private, max-age=86400")
	} else {
		w.Header().Set("Cache-Control", "private, no-store")
	}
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
		I   bool   `json:"i"`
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
	name := path.Base(claims.P)
	disp := "attachment"
	if claims.I {
		disp = "inline"
	}
	w.Header().Set("Content-Type", guessMime(name))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=%q", disp, name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
	return nil
}

func (h *Handler) handlePresign(w http.ResponseWriter, r *http.Request) error {
	if err := h.assertCSRF(r, ""); err != nil {
		return err
	}
	if h.cfg.PresignHandler != nil {
		h.cfg.PresignHandler(w, r)
		return nil
	}
	return newSecErr(http.StatusUnprocessableEntity, "errors.presign_not_configured", "Direct-to-cloud presigned uploads require configuring Config.PresignHandler.")
}

func (h *Handler) handleUpload(w http.ResponseWriter, r *http.Request) error {
	if err := r.ParseMultipartForm(h.cfg.UploadMaxSizeBytes); err != nil {
		return newSecErr(http.StatusBadRequest, "errors.upload_failed", "Invalid multipart form.")
	}
	if err := h.assertCSRF(r, r.FormValue("_token")); err != nil {
		return err
	}
	profile := defaultStr(r.FormValue("profile"), "default")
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
	if err := h.authorize(r, "upload", profile, vol.Name, dirPath, ""); err != nil {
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

	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}

	uploadID := sanitizeUploadID(r.FormValue("uploadId"))
	chunkIdxStr := r.FormValue("chunkIndex")
	totalChunksStr := r.FormValue("totalChunks")
	if uploadID != "" && chunkIdxStr != "" && totalChunksStr != "" {
		chunkIdx, err1 := strconv.Atoi(chunkIdxStr)
		totalChunks, err2 := strconv.Atoi(totalChunksStr)
		if err1 != nil || err2 != nil || chunkIdx < 0 || totalChunks < 1 || chunkIdx >= totalChunks {
			return newSecErr(http.StatusBadRequest, "errors.upload_failed", "Invalid chunk parameters.")
		}
		chunkDir := filepath.Join(rootReal, chunkDirName, uploadID)
		if err := os.MkdirAll(chunkDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(chunkDir, fmt.Sprintf("%d.part", chunkIdx)), data, 0o644); err != nil {
			return err
		}
		if chunkIdx+1 < totalChunks {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "completed": false, "chunkIndex": chunkIdx, "totalChunks": totalChunks})
			return nil
		}
		combined := make([]byte, 0)
		for i := 0; i < totalChunks; i++ {
			part, err := os.ReadFile(filepath.Join(chunkDir, fmt.Sprintf("%d.part", i)))
			if err != nil {
				_ = os.RemoveAll(chunkDir)
				return newSecErr(http.StatusUnprocessableEntity, "errors.upload_failed", "Missing upload chunk.")
			}
			if int64(len(combined)+len(part)) > h.cfg.UploadMaxSizeBytes {
				_ = os.RemoveAll(chunkDir)
				return newSecErr(http.StatusUnprocessableEntity, "errors.file_too_large", "File exceeds upload limit.")
			}
			combined = append(combined, part...)
		}
		_ = os.RemoveAll(chunkDir)
		data = combined
	}

	if getExt(name) == "svg" {
		data = []byte(SanitizeSVG(string(data)))
	}

	rel := name
	if dirPath != "" {
		rel = dirPath + "/" + name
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
	now := time.Now().Unix()
	meta := readMeta(rootReal)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"completed": true,
		"file":      h.serializeFile(vol, profile, rel, name, int64(len(data)), now, meta),
		"quota":     buildQuotaSummary(vol, rootReal),
	})
	return nil
}

func (h *Handler) handleImageEdit(w http.ResponseWriter, r *http.Request) error {
	if err := r.ParseMultipartForm(h.cfg.UploadMaxSizeBytes); err != nil {
		return newSecErr(http.StatusBadRequest, "errors.upload_failed", "Invalid multipart form.")
	}
	if err := h.assertCSRF(r, r.FormValue("_token")); err != nil {
		return err
	}
	profile := defaultStr(r.FormValue("profile"), "default")
	vol, err := h.resolveVolume(r.FormValue("volume"))
	if err != nil {
		return err
	}
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	srcRel, err := NormalizeRelativePath(r.FormValue("path"))
	if err != nil || srcRel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Image path is required.")
	}
	if err := h.authorize(r, "edit_image", profile, vol.Name, srcRel, ""); err != nil {
		return err
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		return newSecErr(http.StatusUnprocessableEntity, "errors.upload_failed", "Missing edited image file.")
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, h.cfg.UploadMaxSizeBytes+1))
	if err != nil || int64(len(data)) > h.cfg.UploadMaxSizeBytes {
		return newSecErr(http.StatusUnprocessableEntity, "errors.file_too_large", "Edited image exceeds upload limit.")
	}

	mode := defaultStr(r.FormValue("mode"), "copy")
	parent := path.Dir(srcRel)
	if parent == "." {
		parent = ""
	}
	var targetName string
	if mode == "overwrite" {
		targetName, err = AssertSafeFilename(path.Base(srcRel))
	} else {
		rawOut := defaultStr(r.FormValue("outputName"), "edited_"+path.Base(srcRel))
		targetName, err = AssertSafeFilename(rawOut)
	}
	if err != nil {
		return err
	}
	destRel := targetName
	if parent != "" {
		destRel = parent + "/" + targetName
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}
	absDest, err := ResolveConfined(rootReal, destRel)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(absDest, data, 0o644); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": destRel, "message": "Image saved."})
	return nil
}

func (h *Handler) handleZip(w http.ResponseWriter, r *http.Request) error {
	if err := h.assertCSRF(r, ""); err != nil {
		return err
	}
	var req struct {
		Profile string   `json:"profile"`
		Volume  string   `json:"volume"`
		Paths   []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Paths) == 0 {
		return newSecErr(http.StatusUnprocessableEntity, "errors.invalid_json", "Paths are required.")
	}
	profile := defaultStr(req.Profile, "default")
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
	w.Header().Set("Cache-Control", "private, no-store")
	zw := zip.NewWriter(w)
	defer zw.Close()

	var addToZip func(rel string)
	addToZip = func(rel string) {
		clean, err := NormalizeRelativePath(rel)
		if err != nil || clean == "" {
			return
		}
		if err := h.authorize(r, "download", profile, vol.Name, clean, ""); err != nil {
			return
		}
		abs, err := ResolveConfined(rootReal, clean)
		if err != nil {
			return
		}
		info, err := os.Lstat(abs)
		if err != nil || info.Mode()&os.ModeSymlink != 0 {
			return
		}
		if info.IsDir() {
			if kids, err := os.ReadDir(abs); err == nil {
				for _, k := range kids {
					if !strings.HasPrefix(k.Name(), ".") {
						addToZip(clean + "/" + k.Name())
					}
				}
			}
			return
		}
		if data, err := os.ReadFile(abs); err == nil {
			if fw, err := zw.Create(clean); err == nil {
				_, _ = fw.Write(data)
			}
		}
	}
	for _, raw := range req.Paths {
		addToZip(raw)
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
	profile := defaultStr(strField(payload, "profile"), "default")
	vol, err := h.resolveVolume(strField(payload, "volume"))
	if err != nil {
		return err
	}
	rootReal, err := ensureRoot(vol.Root)
	if err != nil {
		return err
	}

	switch action {
	case "createFolder":
		return h.actionCreateFolder(w, r, profile, vol, rootReal, payload)
	case "rename":
		return h.actionRename(w, r, profile, vol, rootReal, payload)
	case "clone":
		return h.actionClone(w, r, profile, vol, rootReal, payload)
	case "move", "bulkMove":
		return h.actionMove(w, r, action, profile, vol, rootReal, payload)
	case "delete":
		return h.actionDelete(w, r, profile, vol, rootReal, payload)
	case "restoreTrash":
		return h.actionRestoreTrash(w, r, profile, vol, rootReal, payload)
	case "purgeTrash":
		return h.actionPurgeTrash(w, r, profile, vol, rootReal, payload)
	case "emptyTrash":
		return h.actionEmptyTrash(w, r, profile, vol, rootReal)
	case "saveMetadata", "togglePin":
		return h.actionFolderMeta(w, r, action, profile, vol, rootReal, payload)
	case "saveFileMetadata":
		return h.actionFileMeta(w, r, profile, vol, rootReal, payload)
	case "createShareLink":
		return h.actionCreateShareLink(w, r, profile, vol, payload)
	case "extractZip":
		return h.actionExtractZip(w, r, profile, vol, rootReal, payload)
	case "quotaDetails":
		return h.actionQuotaDetails(w, r, profile, vol, rootReal)
	case "suggestFileMetadata":
		return h.actionSuggestFileMeta(w, r, profile, vol, payload)
	case "importUrl":
		return newSecErr(http.StatusUnprocessableEntity, "errors.import_url_disabled", "Remote URL import is disabled by default for SSRF protection.")
	case "clearCache", "checkUsage", "abortUpload":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "usage": []any{}, "message": "OK"})
		return nil
	default:
		return newSecErr(http.StatusUnprocessableEntity, "errors.unknown_action", fmt.Sprintf("Unknown action %q", action))
	}
}

func (h *Handler) actionCreateFolder(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	parent, err := NormalizeRelativePath(strField(payload, "parentPath"))
	if err != nil {
		return err
	}
	name, err := NormalizeSegment(strField(payload, "name"))
	if err != nil {
		return err
	}
	rel := name
	if parent != "" {
		rel = parent + "/" + name
	}
	if err := h.authorize(r, "create_folder", profile, vol.Name, parent, rel); err != nil {
		return err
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
}

func (h *Handler) actionRename(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	oldRel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || oldRel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	newName, err := NormalizeSegment(strField(payload, "newName"))
	if err != nil {
		return err
	}
	parent := path.Dir(oldRel)
	newRel := newName
	if parent != "." && parent != "" {
		newRel = parent + "/" + newName
	}
	if err := h.authorize(r, "rename", profile, vol.Name, oldRel, newRel); err != nil {
		return err
	}
	oldAbs, err := ResolveConfined(rootReal, oldRel)
	if err != nil {
		return err
	}
	newAbs, err := ResolveConfined(rootReal, newRel)
	if err != nil {
		return err
	}
	info, err := os.Lstat(oldAbs)
	if err != nil {
		return newSecErr(http.StatusNotFound, "errors.not_found", "Source item not found.")
	}
	if !info.IsDir() {
		if _, err := AssertSafeFilename(newName); err != nil {
			return err
		}
	}
	if err := os.Rename(oldAbs, newAbs); err != nil {
		return err
	}
	remapMetaPath(rootReal, oldRel, newRel)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": newRel, "message": "Renamed to " + newName})
	return nil
}

func (h *Handler) actionClone(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	srcRel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || srcRel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	rawNew := defaultStr(strField(payload, "newName"), "copy_"+path.Base(srcRel))
	newName, err := NormalizeSegment(rawNew)
	if err != nil {
		return err
	}
	parent := path.Dir(srcRel)
	destRel := newName
	if parent != "." && parent != "" {
		destRel = parent + "/" + newName
	}
	if err := h.authorize(r, "clone", profile, vol.Name, srcRel, destRel); err != nil {
		return err
	}
	srcAbs, err := ResolveConfined(rootReal, srcRel)
	if err != nil {
		return err
	}
	destAbs, err := ResolveConfined(rootReal, destRel)
	if err != nil {
		return err
	}
	info, err := os.Lstat(srcAbs)
	if err != nil {
		return newSecErr(http.StatusNotFound, "errors.not_found", "Source item not found.")
	}
	if !info.IsDir() {
		if _, err := AssertSafeFilename(newName); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(destAbs); err == nil {
		return newSecErr(http.StatusUnprocessableEntity, "errors.already_exists", "Destination already exists.")
	}
	if err := copyRecursive(srcAbs, destAbs); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": destRel, "message": "Cloned to " + newName})
	return nil
}

func (h *Handler) actionMove(w http.ResponseWriter, r *http.Request, action, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	copyMode := strField(payload, "mode") == "copy" || boolField(payload, "copy")
	rawTarget := strField(payload, "targetDir")
	if rawTarget == "" {
		rawTarget = strField(payload, "targetPath")
	}
	targetDir, err := NormalizeRelativePath(rawTarget)
	if err != nil {
		return err
	}
	srcList := extractStringList(payload, "paths")
	if action != "bulkMove" && len(srcList) == 0 {
		if p := strField(payload, "path"); p != "" {
			srcList = []string{p}
		}
	}
	for _, rawSrc := range srcList {
		srcRel, err := NormalizeRelativePath(rawSrc)
		if err != nil || srcRel == "" {
			return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Invalid source path.")
		}
		baseName := path.Base(srcRel)
		destRel := baseName
		if targetDir != "" {
			destRel = targetDir + "/" + baseName
		}
		if destRel == srcRel || strings.HasPrefix(destRel, srcRel+"/") {
			return newSecErr(http.StatusUnprocessableEntity, "errors.invalid_move", "Cannot move a folder into itself.")
		}
		authAct := "move"
		if copyMode {
			authAct = "copy"
		}
		if err := h.authorize(r, authAct, profile, vol.Name, srcRel, destRel); err != nil {
			return err
		}
		srcAbs, err := ResolveConfined(rootReal, srcRel)
		if err != nil {
			return err
		}
		destAbs, err := ResolveConfined(rootReal, destRel)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(destAbs), 0o755); err != nil {
			return err
		}
		if copyMode {
			if err := copyRecursive(srcAbs, destAbs); err != nil {
				return err
			}
		} else {
			if err := os.Rename(srcAbs, destAbs); err != nil {
				return err
			}
			remapMetaPath(rootReal, srcRel, destRel)
		}
	}
	msg := "Items moved."
	if copyMode {
		msg = "Items copied."
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
	return nil
}

func (h *Handler) actionDelete(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	paths := extractStringList(payload, "paths")
	if len(paths) == 0 {
		if p := strField(payload, "path"); p != "" {
			paths = []string{p}
		}
	}
	trashList := readTrashIndex(rootReal)
	for _, raw := range paths {
		clean, err := NormalizeRelativePath(raw)
		if err != nil || clean == "" {
			return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Invalid path.")
		}
		if err := h.authorize(r, "delete", profile, vol.Name, clean, ""); err != nil {
			return err
		}
		abs, err := ResolveConfined(rootReal, clean)
		if err != nil {
			return err
		}
		info, err := os.Lstat(abs)
		if err != nil {
			continue
		}
		if h.cfg.TrashEnabled {
			trashDir := filepath.Join(rootReal, trashDirName)
			_ = os.MkdirAll(trashDir, 0o755)
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			id := hex.EncodeToString(b)
			baseName := path.Base(clean)
			storedName := id + "__" + baseName
			sz := info.Size()
			if info.IsDir() {
				sz = computeDirStats(abs, "").Bytes
			}
			if err := os.Rename(abs, filepath.Join(trashDir, storedName)); err != nil {
				return err
			}
			trashList = append(trashList, TrashRecord{
				ID:           id,
				Name:         baseName,
				OriginalPath: clean,
				IsFolder:     info.IsDir(),
				Size:         sz,
				DeletedAt:    time.Now().Unix(),
				StoredName:   storedName,
			})
		} else {
			if err := os.RemoveAll(abs); err != nil {
				return err
			}
		}
	}
	if h.cfg.TrashEnabled {
		_ = writeTrashIndex(rootReal, trashList)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Deleted.",
		"quota":   buildQuotaSummary(vol, rootReal),
	})
	return nil
}

func (h *Handler) actionRestoreTrash(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	id := strField(payload, "id")
	trashList := readTrashIndex(rootReal)
	idx := -1
	for i, rec := range trashList {
		if rec.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return newSecErr(http.StatusNotFound, "errors.not_found", "Trash entry not found.")
	}
	rec := trashList[idx]
	if err := h.authorize(r, "trash_restore", profile, vol.Name, rec.OriginalPath, ""); err != nil {
		return err
	}
	destAbs, err := ResolveConfined(rootReal, rec.OriginalPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destAbs), 0o755); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(rootReal, trashDirName, rec.StoredName), destAbs); err != nil {
		return err
	}
	trashList = append(trashList[:idx], trashList[idx+1:]...)
	_ = writeTrashIndex(rootReal, trashList)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Restored."})
	return nil
}

func (h *Handler) actionPurgeTrash(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	id := strField(payload, "id")
	trashDir := filepath.Join(rootReal, trashDirName)
	trashList := readTrashIndex(rootReal)
	remaining := make([]TrashRecord, 0, len(trashList))
	for _, rec := range trashList {
		if rec.ID == id {
			if err := h.authorize(r, "trash_purge", profile, vol.Name, rec.OriginalPath, ""); err != nil {
				return err
			}
			_ = os.RemoveAll(filepath.Join(trashDir, rec.StoredName))
			continue
		}
		remaining = append(remaining, rec)
	}
	_ = writeTrashIndex(rootReal, remaining)
	if list, err := os.ReadDir(trashDir); err == nil {
		for _, e := range list {
			if strings.HasPrefix(e.Name(), id+"__") {
				_ = os.RemoveAll(filepath.Join(trashDir, e.Name()))
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Purged."})
	return nil
}

func (h *Handler) actionEmptyTrash(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	if err := h.authorize(r, "trash_purge", profile, vol.Name, "", ""); err != nil {
		return err
	}
	_ = os.RemoveAll(filepath.Join(rootReal, trashDirName))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Trash emptied."})
	return nil
}

func (h *Handler) actionFolderMeta(w http.ResponseWriter, r *http.Request, action, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	rel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || rel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Folder path is required.")
	}
	if err := h.authorize(r, "edit_metadata", profile, vol.Name, rel, ""); err != nil {
		return err
	}
	meta := readMeta(rootReal)
	fm := meta.Folders[rel]
	if action == "togglePin" {
		fm.Pinned = !fm.Pinned
	} else {
		if c := strField(payload, "color"); c != "" {
			fm.Color = &c
		} else {
			fm.Color = nil
		}
		if ic := strField(payload, "icon"); ic != "" {
			fm.Icon = &ic
		} else {
			fm.Icon = nil
		}
	}
	meta.Folders[rel] = fm
	if err := writeMeta(rootReal, meta); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pinned": fm.Pinned, "message": "Saved."})
	return nil
}

func (h *Handler) actionFileMeta(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	rel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || rel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "File path is required.")
	}
	if err := h.authorize(r, "edit_metadata", profile, vol.Name, rel, ""); err != nil {
		return err
	}
	meta := readMeta(rootReal)
	fm := FileMeta{
		Alt:     strField(payload, "alt"),
		Title:   strField(payload, "title"),
		Caption: strField(payload, "caption"),
		Tags:    extractStringList(payload, "tags"),
	}
	if rawFP, ok := payload["focalPoint"].(map[string]any); ok {
		x, xOk := rawFP["x"].(float64)
		y, yOk := rawFP["y"].(float64)
		if xOk && yOk {
			fm.FocalPoint = &FocalPoint{X: clamp01(x), Y: clamp01(y)}
		}
	}
	meta.Files[rel] = fm
	if err := writeMeta(rootReal, meta); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "meta": fm, "message": "Saved."})
	return nil
}

func (h *Handler) actionCreateShareLink(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, payload map[string]any) error {
	rel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || rel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	if err := h.authorize(r, "share", profile, vol.Name, rel, ""); err != nil {
		return err
	}
	ttl := int64(86400)
	if v, ok := payload["ttl"].(float64); ok && v > 0 {
		ttl = int64(v)
	}
	if ttl < 60 {
		ttl = 60
	}
	if ttl > 30*86400 {
		ttl = 30 * 86400
	}
	exp := time.Now().Unix() + ttl
	claimsBytes, err := json.Marshal(map[string]any{
		"v":   vol.Name,
		"p":   rel,
		"exp": exp,
		"i":   boolField(payload, "inline"),
	})
	if err != nil {
		return err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsBytes)
	mac := hmac.New(sha256.New, h.shareSecret)
	mac.Write([]byte(payloadB64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"url":       fmt.Sprintf("%s/share?token=%s.%s", h.cfg.BaseURL, payloadB64, sig),
		"expiresAt": time.Unix(exp, 0).UTC().Format(time.RFC3339),
	})
	return nil
}

func (h *Handler) actionExtractZip(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string, payload map[string]any) error {
	if vol.ReadOnly {
		return newSecErr(http.StatusForbidden, "errors.access_denied", "Volume is read-only.")
	}
	rel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || rel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Archive path is required.")
	}
	if err := h.authorize(r, "extract_zip", profile, vol.Name, rel, ""); err != nil {
		return err
	}
	absZip, err := ResolveConfined(rootReal, rel)
	if err != nil {
		return err
	}
	zr, err := zip.OpenReader(absZip)
	if err != nil {
		return newSecErr(http.StatusUnprocessableEntity, "errors.invalid_archive", "Unable to open ZIP archive.")
	}
	defer zr.Close()

	parent := path.Dir(rel)
	if parent == "." {
		parent = ""
	}
	maxTotal := h.cfg.UploadMaxSizeBytes * 5
	if maxTotal < 50*1024*1024 {
		maxTotal = 50 * 1024 * 1024
	}
	var extracted int64
	count := 0
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			continue
		}
		memberClean, err := NormalizeRelativePath(zf.Name)
		if err != nil || memberClean == "" {
			continue
		}
		destRel := memberClean
		if parent != "" {
			destRel = parent + "/" + memberClean
		}
		destAbs, err := ResolveConfined(rootReal, destRel)
		if err != nil {
			continue
		}
		if zf.FileInfo().IsDir() {
			_ = os.MkdirAll(destAbs, 0o755)
			continue
		}
		if _, err := AssertSafeFilename(path.Base(memberClean)); err != nil {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxTotal-extracted+1))
		_ = rc.Close()
		if err != nil || extracted+int64(len(data)) > maxTotal {
			return newSecErr(http.StatusUnprocessableEntity, "errors.archive_too_large", "Extracted archive exceeds safety limit.")
		}
		extracted += int64(len(data))
		if err := os.MkdirAll(filepath.Dir(destAbs), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(destAbs, data, 0o644); err != nil {
			return err
		}
		count++
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "extractedFiles": count, "message": fmt.Sprintf("Extracted %d files.", count)})
	return nil
}

func (h *Handler) actionQuotaDetails(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, rootReal string) error {
	if err := h.authorize(r, "view", profile, vol.Name, "", ""); err != nil {
		return err
	}
	st := computeDirStats(rootReal, "")
	byType := make([]map[string]any, 0, len(st.ByCategory))
	for cat, sz := range st.ByCategory {
		byType = append(byType, map[string]any{
			"category":      cat,
			"bytes":         sz,
			"sizeFormatted": formatBytes(sz),
		})
	}
	trashBytes := int64(0)
	for _, rec := range readTrashIndex(rootReal) {
		trashBytes += rec.Size
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"quota":          buildQuotaSummary(vol, rootReal),
		"fileCount":      st.Files,
		"folderCount":    st.Folders,
		"byType":         byType,
		"topFolders":     []any{},
		"largestFiles":   st.LargestFiles,
		"trashBytes":     trashBytes,
		"trashFormatted": formatBytes(trashBytes),
	})
	return nil
}

func (h *Handler) actionSuggestFileMeta(w http.ResponseWriter, r *http.Request, profile string, vol *VolumeConfig, payload map[string]any) error {
	rel, err := NormalizeRelativePath(strField(payload, "path"))
	if err != nil || rel == "" {
		return newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path is required.")
	}
	if err := h.authorize(r, "view", profile, vol.Name, rel, ""); err != nil {
		return err
	}
	base := path.Base(rel)
	if idx := strings.LastIndexByte(base, '.'); idx > 0 {
		base = base[:idx]
	}
	cleaned := strings.NewReplacer("-", " ", "_", " ", ".", " ").Replace(base)
	words := strings.Fields(cleaned)
	titleParts := make([]string, 0, len(words))
	tags := make([]string, 0, len(words))
	for _, word := range words {
		low := strings.ToLower(word)
		if len(low) >= 2 {
			tags = append(tags, low)
		}
		runes := []rune(word)
		titleParts = append(titleParts, strings.ToUpper(string(runes[:1]))+strings.ToLower(string(runes[1:])))
	}
	title := strings.Join(titleParts, " ")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"alt":   title,
		"title": title,
		"tags":  tags,
	})
	return nil
}

func collectTree(absDir, relDir string, recursive bool, depth int, meta StoredMeta, out *[]map[string]any) {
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
		childAbs := filepath.Join(absDir, e.Name())
		fm := meta.Folders[rel]
		*out = append(*out, map[string]any{
			"name":        e.Name(),
			"path":        rel,
			"parent":      relDir,
			"hasChildren": hasVisibleSubdir(childAbs),
			"color":       fm.Color,
			"icon":        fm.Icon,
			"pinned":      fm.Pinned,
			"itemCount":   countVisibleChildren(childAbs),
		})
		if recursive {
			collectTree(childAbs, rel, true, depth+1, meta, out)
		}
	}
}

func countVisibleChildren(absDir string) int {
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") && e.Type()&os.ModeSymlink == 0 {
			n++
		}
	}
	return n
}

func hasVisibleSubdir(absDir string) bool {
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Type()&os.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

func sanitizeUploadID(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return s
	}
	return fmt.Sprint(v)
}

func boolField(m map[string]any, key string) bool {
	v, ok := m[key].(bool)
	return ok && v
}

func extractStringList(m map[string]any, key string) []string {
	raw, ok := m[key].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if item != nil {
			out = append(out, fmt.Sprint(item))
		}
	}
	return out
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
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
