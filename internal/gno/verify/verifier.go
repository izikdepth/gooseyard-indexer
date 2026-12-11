package verify

import (
	"bytes"
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// Request holds draft Gno files to verify against the indexed chain packages and (optionally) `gno test`.
type Request struct {
	PkgPath    string            `json:"pkg_path"`
	Files      map[string]string `json:"files"`
	RunGnoTest bool              `json:"run_gno_test,omitempty"`
}

// Result reports static AST/import/symbol checks, security footguns, and optional `gno test` output.
type Result struct {
	Valid            bool                    `json:"valid"`
	PkgPath          string                  `json:"pkg_path"`
	SyntaxErrors     []string                `json:"syntax_errors,omitempty"`
	ImportErrors     []string                `json:"import_errors,omitempty"`
	SymbolErrors     []string                `json:"symbol_errors,omitempty"`
	SecurityFindings []model.SecurityFinding `json:"security_findings,omitempty"`
	HydratedDeps     []string                `json:"hydrated_deps,omitempty"`
	GnoTestRan       bool                    `json:"gno_test_ran"`
	GnoTestPassed    bool                    `json:"gno_test_passed,omitempty"`
	GnoTestOutput    string                  `json:"gno_test_output,omitempty"`
}

// Verify checks syntax, indexed imports & exported symbols, security footguns, and optionally runs `gno test`.
func Verify(ctx context.Context, st *store.Store, req Request) Result {
	pkgPath := strings.TrimSpace(req.PkgPath)
	if pkgPath == "" {
		pkgPath = "gno.land/r/draft/contract"
	}
	res := Result{PkgPath: pkgPath}

	var srcFiles []model.SourceFile
	for name, body := range req.Files {
		if strings.HasSuffix(name, ".gno") {
			fset := token.NewFileSet()
			if _, err := parser.ParseFile(fset, name, body, parser.ParseComments); err != nil {
				res.SyntaxErrors = append(res.SyntaxErrors, fmt.Sprintf("%s: %v", name, err))
			}
		}
		srcFiles = append(srcFiles, model.SourceFile{
			Filename: name,
			IsTest:   strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno"),
			Content:  body,
		})
	}
	sort.Slice(srcFiles, func(i, j int) bool { return srcFiles[i].Filename < srcFiles[j].Filename })

	pkg := gnoast.ParsePackage(pkgPath, "draft", srcFiles, nil)
	classify.Package(&pkg)
	audit.AnalyzePackage(&pkg)
	res.SecurityFindings = pkg.SecurityFindings

	// Validate every gno.land/* import and every pkg.Symbol call against the indexed SQLite store.
	if st != nil {
		depSymbols := make(map[string]map[string]bool)
		for _, imp := range pkg.Imports {
			if !strings.HasPrefix(imp, "gno.land/") {
				continue
			}
			syms, ok := st.GetExportedSymbols(ctx, imp)
			if !ok {
				res.ImportErrors = append(res.ImportErrors, "unknown on-chain package import: "+imp)
				continue
			}
			depSymbols[imp] = syms
		}

		for _, fn := range pkg.Functions {
			for _, ext := range fn.Signals.ExternalCalls {
				dot := strings.LastIndex(ext, ".")
				if dot <= 0 {
					continue
				}
				impPkg, sym := ext[:dot], ext[dot+1:]
				syms, ok := depSymbols[impPkg]
				if !ok {
					continue
				}
				if !syms[sym] {
					res.SymbolErrors = append(res.SymbolErrors, fmt.Sprintf("%s: %s does not export %q", fn.Name, impPkg, sym))
				}
			}
		}
	}

	if req.RunGnoTest && len(res.SyntaxErrors) == 0 && len(res.ImportErrors) == 0 {
		runHydratedGnoTest(ctx, st, pkgPath, pkg.Imports, srcFiles, &res)
	}

	res.Valid = len(res.SyntaxErrors) == 0 &&
		len(res.ImportErrors) == 0 &&
		len(res.SymbolErrors) == 0 &&
		(!res.GnoTestRan || res.GnoTestPassed)
	return res
}

func runHydratedGnoTest(ctx context.Context, st *store.Store, pkgPath string, rootImports []string, draftFiles []model.SourceFile, res *Result) {
	gnoBin, err := exec.LookPath("gno")
	if err != nil {
		res.GnoTestOutput = "gno CLI not found in PATH; static verification completed"
		return
	}

	tmpDir, err := os.MkdirTemp("", "gooseyard-verify-*")
	if err != nil {
		res.GnoTestOutput = err.Error()
		return
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	var members []string
	writePkgDir := func(p string, files []model.SourceFile) (string, error) {
		rel := strings.TrimPrefix(p, "gno.land/")
		rel = strings.TrimLeft(rel, "/")
		dir := filepath.Join(tmpDir, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		hasMod := false
		for _, f := range files {
			if f.Filename == "gnomod.toml" || f.Filename == "gno.mod" {
				hasMod = true
			}
			if err := os.WriteFile(filepath.Join(dir, f.Filename), []byte(f.Content), 0o644); err != nil {
				return "", err
			}
		}
		if !hasMod {
			mod := fmt.Sprintf("module = %q\ngno = \"0.9\"\n", p)
			if err := os.WriteFile(filepath.Join(dir, "gnomod.toml"), []byte(mod), 0o644); err != nil {
				return "", err
			}
		}
		members = append(members, rel)
		return dir, nil
	}

	draftDir, err := writePkgDir(pkgPath, draftFiles)
	if err != nil {
		res.GnoTestOutput = err.Error()
		return
	}

	// Recursively hydrate all transitive gno.land/* dependencies from SQLite.
	if st != nil {
		visited := map[string]bool{pkgPath: true}
		queue := append([]string{}, rootImports...)
		for len(queue) > 0 {
			dep := queue[0]
			queue = queue[1:]
			if visited[dep] || !strings.HasPrefix(dep, "gno.land/") {
				continue
			}
			visited[dep] = true
			_, _, _, depFiles, err := st.LoadPackageSources(ctx, dep)
			if err != nil || len(depFiles) == 0 {
				continue
			}
			// Skip test files of dependencies so only runtime code builds.
			var runtimeFiles []model.SourceFile
			for _, df := range depFiles {
				if !df.IsTest {
					runtimeFiles = append(runtimeFiles, df)
				}
			}
			if _, err := writePkgDir(dep, runtimeFiles); err == nil {
				res.HydratedDeps = append(res.HydratedDeps, dep)
				parsedDep := gnoast.ParsePackage(dep, "hydrated", runtimeFiles, nil)
				queue = append(queue, parsedDep.Imports...)
			}
		}
		sort.Strings(res.HydratedDeps)
	}

	var workBuf strings.Builder
	workBuf.WriteString("[workspace]\nmembers = [\n")
	for _, m := range members {
		fmt.Fprintf(&workBuf, "  %q,\n", m)
	}
	workBuf.WriteString("]\n")
	if err := os.WriteFile(filepath.Join(tmpDir, "gnowork.toml"), []byte(workBuf.String()), 0o644); err != nil {
		res.GnoTestOutput = err.Error()
		return
	}

	tCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tCtx, gnoBin, "test", "-v", "-C", draftDir, ".")
	gnoHome := filepath.Join(tmpDir, ".gnohome")
	_ = os.MkdirAll(gnoHome, 0o755)
	cmd.Env = append(os.Environ(), "GNOHOME="+gnoHome)

	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	runErr := cmd.Run()
	output := strings.TrimSpace(out.String())
	res.GnoTestOutput = output

	// If host lacks GNOROOT/gnovm/stdlibs, treat runtime execution as skipped rather than a false code failure.
	if runErr != nil && strings.Contains(output, "unknown import path") && !hasStdlibRoot() {
		res.GnoTestOutput = "gno test skipped (host GNOROOT stdlibs not installed): " + output
		return
	}
	res.GnoTestRan = true
	res.GnoTestPassed = runErr == nil
}

func hasStdlibRoot() bool {
	if root := os.Getenv("GNOROOT"); root != "" {
		if _, err := os.Stat(filepath.Join(root, "gnovm", "stdlibs")); err == nil {
			return true
		}
	}
	return false
}
