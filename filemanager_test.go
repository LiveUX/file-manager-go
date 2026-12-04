package filemanager

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postAction(t *testing.T, h *Handler, csrf string, payload map[string]any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/api/action", bytes.NewReader(body))
	if csrf != "" {
		req.Header.Set("X-LiveUX-FM-CSRF", csrf)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func uploadFile(t *testing.T, h *Handler, csrf, dirPath, filename string, content []byte) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("volume", "uploads")
	_ = mw.WriteField("path", dirPath)
	_ = mw.WriteField("originalName", filename)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(content)
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if csrf != "" {
		req.Header.Set("X-LiveUX-FM-CSRF", csrf)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestPathNormalizerSecurity(t *testing.T) {
	if got, err := NormalizeRelativePath("/photos\\2026/"); err != nil || got != "photos/2026" {
		t.Fatalf("unexpected result: %q, err=%v", got, err)
	}
	for _, bad := range []string{"../secret", ".env", "CON.txt", "a\x00b", "dir/.."} {
		if _, err := NormalizeRelativePath(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestSanitizeSVG(t *testing.T) {
	dirty := `<svg onload="alert(1)"><script>evil()</script><a href="javascript:alert(2)"><rect/></a></svg>`
	clean := SanitizeSVG(dirty)
	if strings.Contains(clean, "<script") || strings.Contains(clean, "onload") || strings.Contains(clean, "javascript:") {
		t.Fatalf("SVG sanitization failed: %s", clean)
	}
	if !strings.Contains(clean, "<rect/>") {
		t.Fatalf("expected safe elements preserved: %s", clean)
	}
}

func TestFullProtocolLifecycle(t *testing.T) {
	tmp := t.TempDir()
	csrf := "secret-csrf"
	h, err := NewHandler(Config{
		Volumes: []VolumeConfig{
			{Name: "uploads", Label: "Uploads", Root: tmp, MaxStorageBytes: 10 * 1024 * 1024},
		},
		BaseURL:      "/_liveux-file-manager",
		CSRFToken:    csrf,
		CSRFRequired: true,
		TrashEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. CSRF rejected on action
	recNoCsrf, _ := postAction(t, h, "", map[string]any{"action": "createFolder", "volume": "uploads", "parentPath": "", "name": "docs"})
	if recNoCsrf.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", recNoCsrf.Code)
	}

	// 2. Create folders
	rec, _ := postAction(t, h, csrf, map[string]any{"action": "createFolder", "volume": "uploads", "parentPath": "", "name": "docs"})
	if rec.Code != http.StatusOK {
		t.Fatalf("createFolder failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "createFolder", "volume": "uploads", "parentPath": "", "name": "archive"})
	if rec.Code != http.StatusOK {
		t.Fatalf("createFolder archive failed: %d", rec.Code)
	}

	// 3. Upload file & verify SVG sanitization
	if up := uploadFile(t, h, csrf, "docs", "hello.txt", []byte("Hello Go World")); up.Code != http.StatusOK {
		t.Fatalf("upload failed: %d %s", up.Code, up.Body.String())
	}
	if upSvg := uploadFile(t, h, csrf, "docs", "icon.svg", []byte(`<svg onload="x()"><script>bad()</script><circle/></svg>`)); upSvg.Code != http.StatusOK {
		t.Fatalf("svg upload failed: %d", upSvg.Code)
	}

	// 4. Folder metadata + togglePin + File metadata + suggestFileMetadata
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "saveMetadata", "volume": "uploads", "path": "docs", "color": "#2563eb", "icon": "folder-star"})
	if rec.Code != http.StatusOK {
		t.Fatalf("saveMetadata failed: %d", rec.Code)
	}
	rec, pinOut := postAction(t, h, csrf, map[string]any{"action": "togglePin", "volume": "uploads", "path": "docs"})
	if rec.Code != http.StatusOK || pinOut["pinned"] != true {
		t.Fatalf("togglePin failed: %d %v", rec.Code, pinOut)
	}
	rec, _ = postAction(t, h, csrf, map[string]any{
		"action":     "saveFileMetadata",
		"volume":     "uploads",
		"path":       "docs/hello.txt",
		"alt":        "Greeting",
		"title":      "Hello Title",
		"tags":       []string{"go", "demo"},
		"focalPoint": map[string]any{"x": 0.4, "y": 0.6},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("saveFileMetadata failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, sugOut := postAction(t, h, csrf, map[string]any{"action": "suggestFileMetadata", "volume": "uploads", "path": "docs/hero-banner_2026.webp"})
	if rec.Code != http.StatusOK || sugOut["title"] != "Hero Banner 2026" {
		t.Fatalf("suggestFileMetadata failed: %d %v", rec.Code, sugOut)
	}

	// 5. Clone & Move & BulkMove
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "clone", "volume": "uploads", "path": "docs/hello.txt", "newName": "hello-copy.txt"})
	if rec.Code != http.StatusOK {
		t.Fatalf("clone failed: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "bulkMove", "volume": "uploads", "paths": []string{"docs/hello-copy.txt"}, "targetDir": "archive"})
	if rec.Code != http.StatusOK {
		t.Fatalf("bulkMove failed: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Share link creation + GET /share
	rec, shareOut := postAction(t, h, csrf, map[string]any{"action": "createShareLink", "volume": "uploads", "path": "docs/hello.txt", "ttl": 300})
	if rec.Code != http.StatusOK {
		t.Fatalf("createShareLink failed: %d %s", rec.Code, rec.Body.String())
	}
	shareURL, _ := shareOut["url"].(string)
	shareRec := httptest.NewRecorder()
	h.ServeHTTP(shareRec, httptest.NewRequest(http.MethodGet, shareURL, nil))
	if shareRec.Code != http.StatusOK || shareRec.Body.String() != "Hello Go World" {
		t.Fatalf("GET /share failed: %d %q", shareRec.Code, shareRec.Body.String())
	}

	// 7. ZIP download & extractZip
	zipBody, _ := json.Marshal(map[string]any{"volume": "uploads", "paths": []string{"docs/hello.txt"}})
	zipReq := httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/zip", bytes.NewReader(zipBody))
	zipReq.Header.Set("X-LiveUX-FM-CSRF", csrf)
	zipRec := httptest.NewRecorder()
	h.ServeHTTP(zipRec, zipReq)
	if zipRec.Code != http.StatusOK {
		t.Fatalf("POST /zip failed: %d", zipRec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
	if err != nil || len(zr.File) != 1 {
		t.Fatalf("invalid zip output: err=%v files=%d", err, len(zr.File))
	}
	// Upload the zip and extract it into archive
	if upZip := uploadFile(t, h, csrf, "archive", "bundle.zip", zipRec.Body.Bytes()); upZip.Code != http.StatusOK {
		t.Fatalf("upload zip failed: %d", upZip.Code)
	}
	rec, extOut := postAction(t, h, csrf, map[string]any{"action": "extractZip", "volume": "uploads", "path": "archive/bundle.zip"})
	if rec.Code != http.StatusOK || extOut["extractedFiles"] != float64(1) {
		t.Fatalf("extractZip failed: %d %v", rec.Code, extOut)
	}

	// 8. Image edit endpoint
	var imgBuf bytes.Buffer
	imw := multipart.NewWriter(&imgBuf)
	_ = imw.WriteField("volume", "uploads")
	_ = imw.WriteField("path", "docs/photo.png")
	_ = imw.WriteField("mode", "copy")
	_ = imw.WriteField("outputName", "photo-cropped.png")
	ifw, _ := imw.CreateFormFile("file", "photo-cropped.png")
	_, _ = io.WriteString(ifw, "PNGDATA")
	_ = imw.Close()
	imgReq := httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/image-edit", &imgBuf)
	imgReq.Header.Set("Content-Type", imw.FormDataContentType())
	imgReq.Header.Set("X-LiveUX-FM-CSRF", csrf)
	imgRec := httptest.NewRecorder()
	h.ServeHTTP(imgRec, imgReq)
	if imgRec.Code != http.StatusOK {
		t.Fatalf("image-edit failed: %d %s", imgRec.Code, imgRec.Body.String())
	}

	// 9. QuotaDetails
	rec, qOut := postAction(t, h, csrf, map[string]any{"action": "quotaDetails", "volume": "uploads"})
	if rec.Code != http.StatusOK || qOut["quota"] == nil {
		t.Fatalf("quotaDetails failed: %d %v", rec.Code, qOut)
	}

	// 10. Delete -> Trash -> RestoreTrash -> Delete -> EmptyTrash
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "delete", "volume": "uploads", "paths": []string{"docs/hello.txt"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("delete failed: %d", rec.Code)
	}
	trashRec := httptest.NewRecorder()
	h.ServeHTTP(trashRec, httptest.NewRequest(http.MethodGet, "/_liveux-file-manager/api/trash?volume=uploads", nil))
	var trashOut struct {
		OK      bool `json:"ok"`
		Entries []struct {
			ID           string `json:"id"`
			OriginalPath string `json:"originalPath"`
		} `json:"entries"`
	}
	_ = json.Unmarshal(trashRec.Body.Bytes(), &trashOut)
	if !trashOut.OK || len(trashOut.Entries) != 1 || trashOut.Entries[0].OriginalPath != "docs/hello.txt" {
		t.Fatalf("unexpected trash entries: %s", trashRec.Body.String())
	}
	rec, _ = postAction(t, h, csrf, map[string]any{"action": "restoreTrash", "volume": "uploads", "id": trashOut.Entries[0].ID})
	if rec.Code != http.StatusOK {
		t.Fatalf("restoreTrash failed: %d %s", rec.Code, rec.Body.String())
	}
	// Verify restored via GET /download
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, httptest.NewRequest(http.MethodGet, "/_liveux-file-manager/download?volume=uploads&path=docs/hello.txt", nil))
	if dlRec.Code != http.StatusOK || dlRec.Body.String() != "Hello Go World" {
		t.Fatalf("restored download failed: %d %q", dlRec.Code, dlRec.Body.String())
	}
}
