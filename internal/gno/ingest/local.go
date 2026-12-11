package ingest

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gooseyard-indexer/internal/model"
)

// CrawlLocalDir indexes Gno packages from a local directory tree (such as gnolang/gno examples).
func CrawlLocalDir(ctx context.Context, rootDir, network string) ([]model.Package, error) {
	if network == "" {
		network = "local"
	}
	pkgFiles := make(map[string][]string)

	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		if strings.HasSuffix(base, ".gno") || base == "gnomod.toml" || strings.EqualFold(base, "README.md") {
			dir := filepath.Dir(path)
			pkgFiles[dir] = append(pkgFiles[dir], path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var pkgs []model.Package
	for dir, paths := range pkgFiles {
		if ctx.Err() != nil {
			return pkgs, ctx.Err()
		}
		var rawFiles []RawFile
		var modPath string
		hasGno := false

		for _, fp := range paths {
			raw, err := os.ReadFile(fp)
			if err != nil {
				continue
			}
			base := filepath.Base(fp)
			if strings.HasSuffix(base, ".gno") {
				hasGno = true
			}
			if base == "gnomod.toml" {
				modPath = parseGnoModModule(string(raw))
			}
			rawFiles = append(rawFiles, RawFile{Name: base, Body: string(raw)})
		}
		if !hasGno {
			continue
		}
		if modPath == "" {
			rel, _ := filepath.Rel(rootDir, dir)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "gno.land/") {
				modPath = rel
			} else {
				modPath = "gno.land/" + strings.TrimPrefix(rel, "./")
			}
		}
		pkgs = append(pkgs, BuildPackage(modPath, network, "", 0, rawFiles, nil))
	}
	return pkgs, nil
}

func parseGnoModModule(tomlText string) string {
	for _, line := range strings.Split(tomlText, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "module") {
			if _, val, ok := strings.Cut(line, "="); ok {
				return strings.Trim(strings.TrimSpace(val), `"'`)
			}
		}
	}
	return ""
}
