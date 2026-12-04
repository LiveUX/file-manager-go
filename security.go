package filemanager

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

// SecurityError represents a protocol error with an HTTP status and i18n code.
type SecurityError struct {
	Status  int
	Code    string
	Message string
}

func (e *SecurityError) Error() string { return e.Message }

func newSecErr(status int, code, msg string) *SecurityError {
	return &SecurityError{Status: status, Code: code, Message: msg}
}

var dangerousExts = map[string]bool{
	"php": true, "phtml": true, "phar": true, "php3": true, "php4": true, "php5": true, "php7": true, "php8": true,
	"exe": true, "bat": true, "cmd": true, "com": true, "msi": true, "dll": true,
	"sh": true, "bash": true, "zsh": true, "ps1": true, "jsp": true, "jspx": true,
	"asp": true, "aspx": true, "cgi": true, "pl": true, "py": true, "rb": true,
	"htaccess": true, "htpasswd": true,
}

var safeTextExts = map[string]bool{
	"txt": true, "md": true, "markdown": true, "json": true, "yaml": true, "yml": true,
	"csv": true, "css": true, "scss": true, "ts": true, "sql": true, "log": true, "toml": true,
}

var imageExts = map[string]bool{
	"jpg": true, "jpeg": true, "png": true, "gif": true, "webp": true, "avif": true, "svg": true, "bmp": true, "ico": true,
}

var supportedLocales = map[string]bool{
	"ar": true, "de": true, "en": true, "es": true, "fr": true, "it": true,
	"ja": true, "nl": true, "pl": true, "pt": true, "tr": true, "zh_CN": true,
}

var (
	reSvgScript        = regexp.MustCompile(`(?is)<\s*script\b[^>]*>.*?<\s*/\s*script\s*>`)
	reSvgForeignObject = regexp.MustCompile(`(?is)<\s*foreignObject\b[^>]*>.*?<\s*/\s*foreignObject\s*>`)
	reSvgEventHandler  = regexp.MustCompile(`(?i)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	reSvgJavascriptURI = regexp.MustCompile(`(?i)javascript\s*:`)
)

// SanitizeSVG strips script tags, foreignObject blocks, inline event handlers, and javascript: URIs.
func SanitizeSVG(raw string) string {
	out := reSvgScript.ReplaceAllString(raw, "")
	out = reSvgForeignObject.ReplaceAllString(out, "")
	out = reSvgEventHandler.ReplaceAllString(out, "")
	out = reSvgJavascriptURI.ReplaceAllString(out, "")
	return out
}

func normalizeLocale(raw string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(raw), "-", "_")
	if supportedLocales[norm] {
		return norm
	}
	lower := strings.ToLower(norm)
	if strings.HasPrefix(lower, "zh") {
		return "zh_CN"
	}
	base := strings.Split(lower, "_")[0]
	if supportedLocales[base] {
		return base
	}
	return "en"
}

func isWindowsReserved(seg string) bool {
	stem := strings.Split(strings.ToLower(seg), ".")[0]
	switch stem {
	case "con", "prn", "aux", "nul",
		"com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
		"lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
		"conin$", "conout$":
		return true
	}
	return false
}

// NormalizeRelativePath rejects traversal, hidden segments, control chars, and Windows reserved names.
func NormalizeRelativePath(raw string) (string, error) {
	if raw == "<nil>" {
		raw = ""
	}
	for _, r := range raw {
		if unicode.IsControl(r) || r == '\u200B' || r == '\u200E' || r == '\u200F' || r == '\uFEFF' || r == '\u061C' {
			return "", newSecErr(http.StatusBadRequest, "errors.invalid_path", "Path contains forbidden control characters.")
		}
	}
	norm := strings.Trim(strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/")), "/")
	if norm == "" {
		return "", nil
	}
	if len(norm) >= 2 && norm[1] == ':' && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) {
		return "", newSecErr(http.StatusBadRequest, "errors.invalid_path", "Absolute drive paths are forbidden.")
	}
	parts := strings.Split(norm, "/")
	clean := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg != strings.TrimSpace(seg) {
			return "", newSecErr(http.StatusBadRequest, "errors.invalid_path", "Invalid path segment.")
		}
		folded := strings.NewReplacer("\uFF0E", ".", "\u3002", ".", "\uFF61", ".", "\uFE52", ".", "\u2024", ".").Replace(seg)
		if folded == "." || folded == ".." || strings.HasPrefix(folded, ".") || strings.HasSuffix(folded, ".") || strings.EqualFold(folded, ".trash") || isWindowsReserved(folded) {
			return "", newSecErr(http.StatusBadRequest, "errors.invalid_path", fmt.Sprintf("Forbidden path segment %q.", seg))
		}
		clean = append(clean, seg)
	}
	return strings.Join(clean, "/"), nil
}

// NormalizeSegment validates a single filename or folder name.
func NormalizeSegment(raw string) (string, error) {
	if raw == "<nil>" {
		raw = ""
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\") {
		return "", newSecErr(http.StatusUnprocessableEntity, "errors.invalid_name", "Invalid file or folder name.")
	}
	return NormalizeRelativePath(trimmed)
}

// AssertSafeFilename ensures a filename is valid and not a dangerous executable/script extension.
func AssertSafeFilename(raw string) (string, error) {
	clean, err := NormalizeSegment(raw)
	if err != nil {
		return "", err
	}
	if ext := getExt(clean); ext != "" && dangerousExts[ext] {
		return "", newSecErr(http.StatusUnprocessableEntity, "errors.file_type_denied", fmt.Sprintf("File extension .%s is forbidden.", ext))
	}
	return clean, nil
}

func ensureRoot(root string) (string, error) {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(root)
}

// ResolveConfined guarantees the resolved path and deepest existing ancestor stay within rootReal.
func ResolveConfined(rootReal, relPath string) (string, error) {
	clean, err := NormalizeRelativePath(relPath)
	if err != nil {
		return "", err
	}
	target := rootReal
	if clean != "" {
		target = filepath.Join(rootReal, filepath.FromSlash(clean))
	}
	rel, err := filepath.Rel(rootReal, target)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", newSecErr(http.StatusForbidden, "errors.invalid_path", "Path escapes storage root.")
	}
	probe := target
	for {
		if _, err := os.Lstat(probe); err == nil {
			realProbe, err := filepath.EvalSymlinks(probe)
			if err != nil {
				return "", newSecErr(http.StatusForbidden, "errors.invalid_path", "Symlink resolution failed.")
			}
			realRel, err := filepath.Rel(rootReal, realProbe)
			if err != nil || strings.HasPrefix(realRel, "..") || filepath.IsAbs(realRel) {
				return "", newSecErr(http.StatusForbidden, "errors.invalid_path", "Symlink escape detected.")
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return target, nil
}

func getExt(name string) string {
	idx := strings.LastIndexByte(name, '.')
	if idx <= 0 || idx == len(name)-1 {
		return ""
	}
	return strings.ToLower(name[idx+1:])
}

func isImageExt(ext string) bool    { return imageExts[ext] }
func isSafeTextExt(ext string) bool { return safeTextExts[ext] }

func categoryForExt(ext string) string {
	if imageExts[ext] {
		return "image"
	}
	if ext == "mp4" || ext == "webm" || ext == "mov" || ext == "ogv" || ext == "avi" || ext == "mkv" {
		return "video"
	}
	if ext == "pdf" || ext == "doc" || ext == "docx" || ext == "xls" || ext == "xlsx" || ext == "ppt" || ext == "pptx" || ext == "txt" || ext == "md" || ext == "csv" {
		return "doc"
	}
	return "other"
}

func formatBytes(b int64) string {
	switch {
	case b < 1024:
		return fmt.Sprintf("%d B", b)
	case b < 1024*1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	case b < 1024*1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024.0*1024.0))
	default:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024.0*1024.0*1024.0))
	}
}
