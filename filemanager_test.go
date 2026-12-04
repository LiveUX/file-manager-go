package filemanager

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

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

func TestHandlerListAndCSRF(t *testing.T) {
	tmp := t.TempDir()
	h, err := NewHandler(Config{
		Volumes:      []VolumeConfig{{Name: "uploads", Label: "Uploads", Root: tmp}},
		BaseURL:      "/_liveux-file-manager",
		CSRFToken:    "secret-csrf",
		CSRFRequired: true,
		TrashEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// GET /api/list
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_liveux-file-manager/api/list?volume=uploads", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// POST /api/action without CSRF -> 403
	body, _ := json.Marshal(map[string]any{"action": "createFolder", "volume": "uploads", "parentPath": "", "name": "testdir"})
	recNoCsrf := httptest.NewRecorder()
	h.ServeHTTP(recNoCsrf, httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/api/action", bytes.NewReader(body)))
	if recNoCsrf.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF, got %d", recNoCsrf.Code)
	}

	// POST /api/action with CSRF -> 200
	reqOk := httptest.NewRequest(http.MethodPost, "/_liveux-file-manager/api/action", bytes.NewReader(body))
	reqOk.Header.Set("X-LiveUX-FM-CSRF", "secret-csrf")
	recOk := httptest.NewRecorder()
	h.ServeHTTP(recOk, reqOk)
	if recOk.Code != http.StatusOK {
		t.Fatalf("expected 200 with CSRF, got %d: %s", recOk.Code, recOk.Body.String())
	}
}
