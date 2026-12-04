package filemanager

import (
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	metaFilename       = ".liveux-fm-meta.json"
	trashDirName       = ".trash"
	trashIndexFilename = "index.json"
	chunkDirName       = ".liveux-fm-chunks"
)

// FolderMeta holds custom folder visual/pinning metadata.
type FolderMeta struct {
	Color  *string `json:"color"`
	Icon   *string `json:"icon"`
	Pinned bool    `json:"pinned"`
}

// FocalPoint represents normalized 0..1 image crop focus coordinates.
type FocalPoint struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// FileMeta holds SEO and DAM metadata for an individual file.
type FileMeta struct {
	Alt        string      `json:"alt,omitempty"`
	Title      string      `json:"title,omitempty"`
	Caption    string      `json:"caption,omitempty"`
	Tags       []string    `json:"tags,omitempty"`
	FocalPoint *FocalPoint `json:"focalPoint"`
}

// StoredMeta persists folder and file metadata inside each volume root.
type StoredMeta struct {
	Folders map[string]FolderMeta `json:"folders"`
	Files   map[string]FileMeta   `json:"files"`
}

// TrashRecord tracks a soft-deleted item inside .trash/index.json.
type TrashRecord struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	OriginalPath string `json:"originalPath"`
	IsFolder     bool   `json:"isFolder"`
	Size         int64  `json:"size"`
	DeletedAt    int64  `json:"deletedAt"`
	StoredName   string `json:"storedName"`
}

type dirStats struct {
	Bytes        int64
	Files        int
	Folders      int
	ByCategory   map[string]int64
	LargestFiles []map[string]any
}

func readMeta(rootReal string) StoredMeta {
	out := StoredMeta{
		Folders: make(map[string]FolderMeta),
		Files:   make(map[string]FileMeta),
	}
	raw, err := os.ReadFile(filepath.Join(rootReal, metaFilename))
	if err != nil {
		return out
	}
	var parsed StoredMeta
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return out
	}
	if parsed.Folders != nil {
		out.Folders = parsed.Folders
	}
	if parsed.Files != nil {
		out.Files = parsed.Files
	}
	return out
}

func writeMeta(rootReal string, meta StoredMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(rootReal, metaFilename), raw, 0o644)
}

func remapMetaPath(rootReal, oldRel, newRel string) {
	meta := readMeta(rootReal)
	changed := false
	if fm, ok := meta.Folders[oldRel]; ok {
		delete(meta.Folders, oldRel)
		meta.Folders[newRel] = fm
		changed = true
	}
	if fl, ok := meta.Files[oldRel]; ok {
		delete(meta.Files, oldRel)
		meta.Files[newRel] = fl
		changed = true
	}
	prefix := oldRel + "/"
	for k, v := range meta.Folders {
		if strings.HasPrefix(k, prefix) {
			delete(meta.Folders, k)
			meta.Folders[newRel+"/"+strings.TrimPrefix(k, prefix)] = v
			changed = true
		}
	}
	for k, v := range meta.Files {
		if strings.HasPrefix(k, prefix) {
			delete(meta.Files, k)
			meta.Files[newRel+"/"+strings.TrimPrefix(k, prefix)] = v
			changed = true
		}
	}
	if changed {
		_ = writeMeta(rootReal, meta)
	}
}

func readTrashIndex(rootReal string) []TrashRecord {
	raw, err := os.ReadFile(filepath.Join(rootReal, trashDirName, trashIndexFilename))
	if err != nil {
		return []TrashRecord{}
	}
	var list []TrashRecord
	if err := json.Unmarshal(raw, &list); err != nil {
		return []TrashRecord{}
	}
	return list
}

func writeTrashIndex(rootReal string, list []TrashRecord) error {
	dir := filepath.Join(rootReal, trashDirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, trashIndexFilename), raw, 0o644)
}

func copyRecursive(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if err := copyRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func computeDirStats(absDir, relPrefix string) dirStats {
	stats := dirStats{
		ByCategory:   make(map[string]int64),
		LargestFiles: make([]map[string]any, 0),
	}
	var walk func(dir, rel string)
	walk = func(dir, rel string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if strings.HasPrefix(name, ".") || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			full := filepath.Join(dir, name)
			itemRel := name
			if rel != "" {
				itemRel = rel + "/" + name
			}
			if e.IsDir() {
				stats.Folders++
				walk(full, itemRel)
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			sz := info.Size()
			stats.Files++
			stats.Bytes += sz
			cat := categoryForExt(getExt(name))
			stats.ByCategory[cat] += sz
			stats.LargestFiles = append(stats.LargestFiles, map[string]any{
				"name":          name,
				"path":          itemRel,
				"size":          sz,
				"sizeFormatted": formatBytes(sz),
			})
		}
	}
	walk(absDir, relPrefix)
	sort.Slice(stats.LargestFiles, func(i, j int) bool {
		a, _ := stats.LargestFiles[i]["size"].(int64)
		b, _ := stats.LargestFiles[j]["size"].(int64)
		return a > b
	})
	if len(stats.LargestFiles) > 10 {
		stats.LargestFiles = stats.LargestFiles[:10]
	}
	return stats
}

func buildQuotaSummary(vol *VolumeConfig, rootReal string) map[string]any {
	if vol.MaxStorageBytes <= 0 {
		return nil
	}
	st := computeDirStats(rootReal, "")
	remaining := vol.MaxStorageBytes - st.Bytes
	if remaining < 0 {
		remaining = 0
	}
	pct := math.Round((float64(st.Bytes)/float64(vol.MaxStorageBytes))*1000.0) / 10.0
	if pct > 100 {
		pct = 100
	}
	return map[string]any{
		"enabled":            true,
		"usedBytes":          st.Bytes,
		"maxBytes":           vol.MaxStorageBytes,
		"remainingBytes":     remaining,
		"percent":            pct,
		"usedFormatted":      formatBytes(st.Bytes),
		"maxFormatted":       formatBytes(vol.MaxStorageBytes),
		"remainingFormatted": formatBytes(remaining),
	}
}
