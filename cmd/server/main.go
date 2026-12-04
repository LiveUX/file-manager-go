package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	filemanager "github.com/LiveUX/file-manager-go"
)

const demoPageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>LiveUX FileManager — Go (net/http) Standalone Demo</title>
  <link rel="stylesheet" href="{{.AssetBase}}/styles/liveux-file-manager.css">
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #f8fafc; color: #0f172a; }
    .wrap { max-width: 1320px; margin: 0 auto; padding: 24px 20px 60px; }
    .hdr { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 16px; }
    .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; background: #e0f2fe; color: #0369a1; }
    .card { margin-top: 24px; padding: 20px; background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
    .field { padding: 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; }
    .field label { display: block; margin: 0 0 8px; font-size: 0.78rem; font-weight: 700; text-transform: uppercase; color: #475569; }
    .btn { padding: 8px 16px; border-radius: 8px; border: 1px solid #cbd5e1; background: #fff; font-weight: 600; cursor: pointer; }
    .btn-primary { background: #2563eb; border-color: #2563eb; color: #fff; }
    pre { margin: 14px 0 0; padding: 12px; background: #0f172a; color: #e2e8f0; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; }
  </style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1 style="margin:0 0 4px;font-size:1.35rem;">LiveUX FileManager — Go Backend Demo <span class="badge">Zero-Dep net/http</span></h1>
      <p style="margin:0;color:#64748b;font-size:0.9rem;">All API calls (<code>list</code>, <code>upload</code>, <code>rename</code>, <code>clone</code>, <code>move</code>, <code>trash</code>, <code>share</code>, <code>zip</code>, <code>image-edit</code>, <code>SEO metadata</code>) run live against this Go binary.</p>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <select id="fm-theme" class="btn">
        <option value="tailwind" selected>Tailwind</option>
        <option value="bootstrap">Bootstrap</option>
        <option value="shadcn">shadcn</option>
        <option value="material">Material</option>
        <option value="macos">macOS</option>
        <option value="windows11">Windows 11</option>
        <option value="vscode">VS Code</option>
      </select>
      <select id="fm-icons" class="btn">
        <option value="classic" selected>Classic Icons</option>
        <option value="vscode">VS Code Icons</option>
        <option value="minimal">Minimal Icons</option>
        <option value="windows11">Windows 11 Icons</option>
      </select>
    </div>
  </div>

  <div id="fm-root"></div>

  <section class="card">
    <h2 style="margin:0 0 6px;font-size:1.05rem;">Form Picker Integration (Connected to Go Storage)</h2>
    <p style="margin:0 0 14px;color:#64748b;font-size:0.85rem;">Select files from your Go backend and inspect the serialized <code>FormData</code>.</p>
    <form id="go-picker-form">
      <div class="grid">
        <div class="field"><label>Cover Image (Compact)</label><div id="picker-cover"></div></div>
        <div class="field"><label>Gallery (Multi-File)</label><div id="picker-gallery"></div></div>
      </div>
      <div style="margin-top:14px;display:flex;gap:8px;">
        <button type="submit" class="btn btn-primary">Inspect FormData</button>
      </div>
    </form>
    <pre id="form-out" style="display:none;"></pre>
  </section>
</div>

<script src="{{.AssetBase}}/js/liveux-file-manager.global.js"></script>
<script>
  const cfg = {
    endpoint: {{.BaseURL}},
    csrfToken: {{.CSRFToken}},
    volumes: [{ name: 'uploads', label: 'Go Storage', driver: 'LocalFileSystem', network: false }],
    defaultVolume: 'uploads',
    theme: 'tailwind',
    locale: 'en',
    iconSet: 'classic',
    height: '600px'
  };
  const fm = LiveUXFileManager.mount(document.getElementById('fm-root'), cfg);
  document.getElementById('fm-theme').addEventListener('change', (e) => fm.setTheme(e.target.value));
  document.getElementById('fm-icons').addEventListener('change', (e) => fm.setIconSet(e.target.value));

  LiveUXFileManager.mountPicker(document.getElementById('picker-cover'), { ...cfg, name: 'cover', variant: 'compact' });
  LiveUXFileManager.mountPicker(document.getElementById('picker-gallery'), { ...cfg, name: 'gallery', variant: 'compact', multiple: true, maxFiles: 6 });

  document.getElementById('go-picker-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const out = {};
    for (const [k, v] of new FormData(e.currentTarget).entries()) out[k] = v;
    const pre = document.getElementById('form-out');
    pre.style.display = 'block';
    pre.textContent = JSON.stringify(out, null, 2);
  });
</script>
</body>
</html>
`

func main() {
	root := os.Getenv("LIVEUX_FM_STORAGE_ROOT")
	if root == "" {
		root = "./storage/uploads"
	}
	csrf := os.Getenv("LIVEUX_FM_TEST_CSRF")
	isTestMode := csrf != ""
	if !isTestMode {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		csrf = hex.EncodeToString(b)
		if _, err := os.Stat(root); os.IsNotExist(err) {
			if err := os.MkdirAll(root, 0o755); err == nil {
				_ = os.WriteFile(filepath.Join(root, "welcome.md"), []byte("# LiveUX FileManager — Go Backend\n\nZero-dependency Go net/http server running all 20 protocol actions.\n"), 0o644)
			}
		}
	}

	baseURL := "/_liveux-file-manager"
	h, err := filemanager.NewHandler(filemanager.Config{
		Volumes: []filemanager.VolumeConfig{
			{Name: "uploads", Label: "Go Storage", Root: root, MaxStorageBytes: 100 * 1024 * 1024},
		},
		BaseURL:      baseURL,
		CSRFToken:    csrf,
		CSRFRequired: true,
		TrashEnabled: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	assetBase := os.Getenv("LIVEUX_FM_ASSET_BASE")
	if assetBase == "" {
		assetBase = "https://liveux.github.io/file-manager-playground/assets"
	}
	assetBase = strings.TrimRight(assetBase, "/")
	tmpl := template.Must(template.New("demo").Parse(demoPageHTML))

	mux := http.NewServeMux()
	mux.Handle(baseURL+"/", h)
	mux.Handle(baseURL, h)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = tmpl.Execute(w, map[string]string{
			"AssetBase": assetBase,
			"BaseURL":   baseURL,
			"CSRFToken": csrf,
		})
	})

	addr := os.Getenv("LIVEUX_FM_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8096"
	}
	fmt.Printf("LiveUX FileManager Go server listening on http://%s\n", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
