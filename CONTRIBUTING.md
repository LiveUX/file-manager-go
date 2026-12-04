# Contributing to LiveUX FileManager Go

Thank you for considering contributing to the **LiveUX FileManager** open-source ecosystem!

## Ecosystem Repositories

- Protocol Spec, 12-Language i18n & Conformance Suite: https://github.com/LiveUX/file-manager-spec
- TypeScript / React / Vite / Next.js / Web Components: https://github.com/LiveUX/file-manager-js
- Interactive Static Playground: https://github.com/LiveUX/file-manager-playground
- Pure PHP 8.3+ Backend: https://github.com/LiveUX/file-manager-php
- Go Backend: https://github.com/LiveUX/file-manager-go
- Rust Backend: https://github.com/LiveUX/file-manager-rs

## Pull Request Checklist

1. Fork the repository and create a topic branch from `main`.
2. Keep changes focused and aligned with the canonical protocol in [LiveUX/file-manager-spec](https://github.com/LiveUX/file-manager-spec).
3. Run the local test suite before opening a PR:
   ```bash
   go test -v ./...
   ```
4. If adding or changing UI copy, update all 12 locale catalogs in `file-manager-spec` to preserve 100% key parity.
5. Never weaken path confinement, CSRF validation, SVG sanitization, or media security headers.

## License

By contributing, you agree that your contributions will be licensed under the MIT License (see [LICENSE](LICENSE)).
