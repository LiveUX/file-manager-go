# LiveUX FileManager Go

<p>
  <a href="https://github.com/LiveUX/file-manager-go/actions/workflows/ci.yml"><img src="https://github.com/LiveUX/file-manager-go/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="https://liveux.github.io/file-manager-playground/"><img src="https://img.shields.io/badge/Live_Demo-Interactive_Playground-0EA5E9?style=flat-square" alt="Live Demo"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10B981?style=flat-square" alt="MIT License"></a>
</p>

**Zero-dependency Go standard-library `http.Handler`** implementing the **LiveUX FileManager HTTP Protocol** — works out-of-the-box with `net/http`, **Gin, Echo, Chi, and Fiber**, embeds all **12 UI languages** (`//go:embed i18n/*.json`), symlink-confined local disk storage, streaming ZIP (`archive/zip`), HMAC-SHA256 expiring Share Links, and constant-time CSRF protection.

**Documentation (12 Languages):**
[English](docs/en/README.md) · [Türkçe](docs/tr/README.md) · [Français](docs/fr/README.md) · [Deutsch](docs/de/README.md) · [Español](docs/es/README.md) · [العربية](docs/ar/README.md) · [Italiano](docs/it/README.md) · [Português](docs/pt/README.md) · [Nederlands](docs/nl/README.md) · [Polski](docs/pl/README.md) · [日本語](docs/ja/README.md) · [简体中文](docs/zh_CN/README.md)

## Quick Start

```go
h, err := filemanager.NewHandler(filemanager.Config{
    Volumes: []filemanager.VolumeConfig{
        {Name: "uploads", Label: "Media Library", Root: "./uploads"},
    },
    BaseURL:      "/_liveux-file-manager",
    CSRFToken:    "your-csrf-token",
    CSRFRequired: true,
    TrashEnabled: true,
})
http.Handle("/_liveux-file-manager/", h)
```

```bash
go test -v ./...
go run ./cmd/server
# Open http://127.0.0.1:8096/ in your browser for the built-in interactive FileManager & Form Picker UI!
```

## Supported Protocol Features

- **All 20 `/api/action` commands:** `createFolder`, `rename`, `clone`, `move`, `bulkMove`, `delete`, `restoreTrash`, `purgeTrash`, `emptyTrash`, `saveMetadata`, `saveFileMetadata`, `togglePin`, `extractZip`, `createShareLink`, `suggestFileMetadata`, `quotaDetails`, `clearCache`, `checkUsage`, `abortUpload`, `importUrl` (SSRF-safe disabled by default).
- **Full media & upload endpoints:** chunked `/upload`, `/image-edit`, recursive `/zip`, HMAC-SHA256 `/share`, `/download`, `/thumb`, `/api/preview-text`, `/api/tree`, `/api/trash`, `/api/i18n`, plus optional `Config.PresignHandler` for `/upload/presign*`.

## License

MIT — see [LICENSE](LICENSE).
