# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |

## Security Architecture

All LiveUX FileManager implementations enforce defense-in-depth by default:

- **Path & Symlink Confinement:** Rejects `..`, NUL bytes, Unicode control characters, dot-segments, Windows reserved names, and symlink escapes outside configured volume roots.
- **CSRF Protection:** Constant-time token verification via `X-LiveUX-FM-CSRF` header or `_token` form field on all state-changing requests.
- **SVG & Media Hardening:** Strips `<script>`, `<foreignObject>`, inline event handlers, and `javascript:` URIs; serves inline previews with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`.
- **Signed Share Links:** Expiring HMAC-SHA256 signed tokens validated in constant time.
- **SSRF & Archive Safety:** Remote URL imports are disabled by default; ZIP extraction validates every entry path, extension, and total uncompressed size.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for undisclosed security vulnerabilities.

Instead, report privately using GitHub Security Advisories:
https://github.com/LiveUX/file-manager-go/security/advisories/new

Include reproduction steps, affected version, and potential impact. We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.
