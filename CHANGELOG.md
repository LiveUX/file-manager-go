# Changelog

All notable changes to **LiveUX FileManager Go** (`github.com/LiveUX/file-manager-go`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-04

### Added
- Zero-dependency Go standard-library `net/http` `http.Handler` compatible with Gin, Echo, Chi, and Fiber.
- Full LiveUX FileManager HTTP Protocol parity: all 20 `/api/action` commands (`createFolder`, `rename`, `clone`, `move`, `bulkMove`, `delete`, `restoreTrash`, `purgeTrash`, `emptyTrash`, `saveMetadata`, `saveFileMetadata`, `togglePin`, `extractZip`, `createShareLink`, `suggestFileMetadata`, `quotaDetails`, `clearCache`, `checkUsage`, `abortUpload`, `importUrl`), chunked `/upload`, `/image-edit`, `/zip`, `/share`, `/download`, `/thumb`, `/upload/presign*`.
- Symlink-confined storage, SVG XSS sanitization, constant-time CSRF verification, HMAC-SHA256 expiring share links, and embedded 12-language UI catalogs (`//go:embed`).
- Built-in interactive browser demo UI in `cmd/server/main.go` (`go run ./cmd/server` -> `http://127.0.0.1:8096/`).
