package audit

import (
	"context"
	"fmt"
	"sort"
	"strings"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// Request specifies either an indexed package path or draft Gno source files to audit.
type Request struct {
	PkgPath string            `json:"pkg_path"`
	Files   map[string]string `json:"files,omitempty"`
}

// Run resolves the target package from draft files or the index store and runs AnalyzePackage.
func Run(ctx context.Context, st store.IndexReader, req Request) (Report, error) {
	pkg, err := ResolvePackage(ctx, st, req)
	if err != nil {
		return Report{}, err
	}
	return AnalyzePackage(&pkg), nil
}

// ResolvePackage loads a parsed, classified model.Package from draft files or the index store.
func ResolvePackage(ctx context.Context, st store.IndexReader, req Request) (model.Package, error) {
	pkgPath := strings.TrimSpace(req.PkgPath)
	if len(req.Files) > 0 {
		if pkgPath == "" {
			pkgPath = "gno.land/r/draft/contract"
		}
		var srcFiles []model.SourceFile
		for name, body := range req.Files {
			srcFiles = append(srcFiles, model.SourceFile{
				Filename: name,
				IsTest:   strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno"),
				Content:  body,
			})
		}
		sort.Slice(srcFiles, func(i, j int) bool { return srcFiles[i].Filename < srcFiles[j].Filename })
		pkg := gnoast.ParsePackage(pkgPath, "draft", srcFiles, nil)
		classify.Package(&pkg)
		return pkg, nil
	}

	if pkgPath == "" {
		return model.Package{}, fmt.Errorf("pkg_path or files is required")
	}
	if st == nil {
		return model.Package{}, fmt.Errorf("store is required when files are not provided")
	}
	bundle, err := st.GetContractBundle(ctx, pkgPath, true)
	if err != nil {
		return model.Package{}, err
	}
	return bundle.Package, nil
}
