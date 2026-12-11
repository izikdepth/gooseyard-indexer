package ast

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"
	"strings"

	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/model"
)

type parsedFile struct {
	filename string
	fset     *token.FileSet
	node     *ast.File
	src      string
}

// ParsePackage extracts AST structures, state schema, constants, functions, signals, and test links from Gno files.
func ParsePackage(pkgPath, network string, files []model.SourceFile, qdoc *rpc.QDocResponse) model.Package {
	pkg := model.Package{
		PkgPath:   pkgPath,
		Network:   network,
		Kind:      detectKind(pkgPath),
		Name:      path.Base(pkgPath),
		Namespace: ExtractNamespace(pkgPath),
		Files:     files,
	}

	importSet := make(map[string]struct{})
	testImportSet := make(map[string]struct{})
	globalNames := make(map[string]struct{})
	var docParts []string
	var contractFiles []parsedFile
	var testFiles []parsedFile

	for _, sf := range files {
		switch {
		case sf.Filename == "gnomod.toml":
			pkg.GnoMod = sf.Content
			continue
		case strings.EqualFold(sf.Filename, "README.md"):
			if trimmed := strings.TrimSpace(sf.Content); trimmed != "" {
				docParts = append(docParts, trimmed)
			}
			continue
		case !strings.HasSuffix(sf.Filename, ".gno"):
			continue
		}

		fset := token.NewFileSet()
		node, err := parser.ParseFile(fset, sf.Filename, sf.Content, parser.ParseComments)
		if err != nil {
			continue
		}

		pf := parsedFile{filename: sf.Filename, fset: fset, node: node, src: sf.Content}
		if sf.IsTest {
			for _, imp := range node.Imports {
				if p := strings.Trim(imp.Path.Value, `"`); p != "" {
					testImportSet[p] = struct{}{}
				}
			}
			testFiles = append(testFiles, pf)
			continue
		}

		if node.Name != nil && node.Name.Name != "" {
			pkg.Name = node.Name.Name
		}
		if node.Doc != nil {
			if txt := strings.TrimSpace(node.Doc.Text()); txt != "" {
				docParts = append(docParts, txt)
			}
		}
		for _, imp := range node.Imports {
			if p := strings.Trim(imp.Path.Value, `"`); p != "" {
				importSet[p] = struct{}{}
			}
		}
		collectGlobalNames(node, globalNames)
		contractFiles = append(contractFiles, pf)
	}

	if qdoc != nil {
		if qdoc.PackageDoc != "" && len(docParts) == 0 {
			docParts = append(docParts, strings.TrimSpace(qdoc.PackageDoc))
		}
		for _, imp := range qdoc.Imports {
			if imp != "" {
				importSet[imp] = struct{}{}
			}
		}
	}

	pkg.Doc = strings.Join(docParts, "\n\n")
	pkg.Imports = sortedKeys(importSet)

	typeSeen := make(map[string]struct{})
	valueSeen := make(map[string]struct{})
	funcSeen := make(map[string]struct{})

	for _, pf := range contractFiles {
		importAliases := buildImportAliasMap(pf.node)
		for _, td := range extractTypes(pf.fset, pf.node, pf.filename) {
			if _, ok := typeSeen[td.Name]; !ok {
				typeSeen[td.Name] = struct{}{}
				pkg.Types = append(pkg.Types, td)
			}
		}
		for _, vd := range extractValues(pf.fset, pf.node, pf.filename) {
			if _, ok := valueSeen[vd.Name]; !ok {
				valueSeen[vd.Name] = struct{}{}
				pkg.Values = append(pkg.Values, vd)
			}
		}
		for _, fn := range extractFunctions(pkgPath, pf, importAliases, globalNames) {
			if _, ok := funcSeen[fn.ID]; !ok {
				funcSeen[fn.ID] = struct{}{}
				pkg.Functions = append(pkg.Functions, fn)
			}
		}
		pkg.CrossCalls = append(pkg.CrossCalls, extractCallerSnippets(pkgPath, pf, importAliases)...)
	}

	if qdoc != nil {
		mergeQDocFallback(&pkg, qdoc, typeSeen, funcSeen)
	}

	symbolSet := buildSymbolSet(pkg.Functions, pkg.Types)
	for _, tf := range testFiles {
		pkg.TestLinks = append(pkg.TestLinks, extractTestLinks(pkgPath, tf, symbolSet)...)
	}

	pkg.Era = detectEra(&pkg, testImportSet)
	pkg.Deployer = ResolveDeployer(pkgPath, pkg.Namespace, pkg.GnoMod, "")
	return pkg
}

// ExtractNamespace returns the first path segment after gno.land/r/ or gno.land/p/.
func ExtractNamespace(pkgPath string) string {
	for _, prefix := range []string{"gno.land/r/", "gno.land/p/"} {
		if strings.HasPrefix(pkgPath, prefix) {
			rest := strings.TrimPrefix(pkgPath, prefix)
			if ns, _, ok := strings.Cut(rest, "/"); ok {
				return ns
			}
			return rest
		}
	}
	return ""
}

// ResolveDeployer picks the best deployer identity from explicit creator, gnomod.toml [addpkg], or namespace.
func ResolveDeployer(pkgPath, namespace, gnoMod, explicitCreator string) string {
	if c := strings.TrimSpace(explicitCreator); c != "" {
		return c
	}
	if c := parseGnoModCreator(gnoMod); c != "" {
		return c
	}
	if strings.HasPrefix(namespace, "g1") && len(namespace) >= 38 {
		return namespace
	}
	if namespace != "" {
		return "ns:" + namespace
	}
	return "unknown"
}

func parseGnoModCreator(gnoMod string) string {
	inAddPkg := false
	for _, line := range strings.Split(gnoMod, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inAddPkg = line == "[addpkg]"
			continue
		}
		if inAddPkg && strings.HasPrefix(line, "creator") {
			if _, val, ok := strings.Cut(line, "="); ok {
				return strings.Trim(strings.TrimSpace(val), `"'`)
			}
		}
	}
	return ""
}

func detectKind(pkgPath string) model.PackageKind {
	if strings.Contains(pkgPath, "/r/") {
		return model.KindRealm
	}
	return model.KindPackage
}

func collectGlobalNames(f *ast.File, out map[string]struct{}) {
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for _, id := range vs.Names {
				if id.Name != "_" {
					out[id.Name] = struct{}{}
				}
			}
		}
	}
}

func buildImportAliasMap(f *ast.File) map[string]string {
	aliases := make(map[string]string, len(f.Imports))
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		if p == "" {
			continue
		}
		alias := defaultImportAlias(p)
		if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "." && imp.Name.Name != "_" {
			alias = imp.Name.Name
		}
		aliases[alias] = p
	}
	return aliases
}

// defaultImportAlias resolves Gno versioned paths like gno.land/p/nt/ufmt/v0 -> "ufmt".
func defaultImportAlias(p string) string {
	base := path.Base(p)
	if len(base) >= 2 && base[0] == 'v' && isAllDigits(base[1:]) {
		if parent := path.Base(path.Dir(p)); parent != "." && parent != "/" {
			return parent
		}
	}
	return base
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func extractTypes(fset *token.FileSet, f *ast.File, filename string) []model.TypeDef {
	var out []model.TypeDef
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			kind := "other"
			switch ts.Type.(type) {
			case *ast.StructType:
				kind = "struct"
			case *ast.InterfaceType:
				kind = "interface"
			default:
				if ts.Assign.IsValid() {
					kind = "alias"
				}
			}
			doc := specDoc(ts.Doc, gen.Doc, len(gen.Specs))
			out = append(out, model.TypeDef{
				Name: ts.Name.Name,
				Kind: kind,
				Decl: "type " + formatNode(fset, ts),
				Doc:  doc,
				File: filename,
				Line: fset.Position(ts.Pos()).Line,
			})
		}
	}
	return out
}

func extractValues(fset *token.FileSet, f *ast.File, filename string) []model.ValueDef {
	var out []model.ValueDef
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		isConst := gen.Tok == token.CONST
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			typStr := ""
			if vs.Type != nil {
				typStr = formatNode(fset, vs.Type)
			}
			doc := specDoc(vs.Doc, gen.Doc, len(gen.Specs))
			if doc == "" && vs.Comment != nil {
				doc = strings.TrimSpace(vs.Comment.Text())
			}
			for idx, id := range vs.Names {
				if id.Name == "_" {
					continue
				}
				valStr := ""
				if idx < len(vs.Values) {
					valStr = formatNode(fset, vs.Values[idx])
					if len(valStr) > 140 {
						valStr = valStr[:140] + "..."
					}
				}
				out = append(out, model.ValueDef{
					Name:    id.Name,
					IsConst: isConst,
					Type:    typStr,
					Value:   valStr,
					Doc:     doc,
					File:    filename,
					Line:    fset.Position(id.Pos()).Line,
				})
			}
		}
	}
	return out
}

func extractFunctions(
	pkgPath string,
	pf parsedFile,
	importAliases map[string]string,
	globalNames map[string]struct{},
) []model.FunctionDef {
	var out []model.FunctionDef
	for _, decl := range pf.node.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil {
			continue
		}
		receiver, recvVar := extractReceiver(pf.fset, fn.Recv)
		id := pkgPath + "#" + fn.Name.Name
		if receiver != "" {
			id = pkgPath + "#" + receiver + "." + fn.Name.Name
		}
		doc := ""
		if fn.Doc != nil {
			doc = strings.TrimSpace(fn.Doc.Text())
		}
		isExported := ast.IsExported(fn.Name.Name)
		isCrossing := hasCrossingParam(fn.Type) || hasLegacyCrossingCall(fn.Body)
		signals := analyzeFuncSignals(fn, receiver, recvVar, importAliases, globalNames)

		out = append(out, model.FunctionDef{
			ID:                id,
			PkgPath:           pkgPath,
			Name:              fn.Name.Name,
			Receiver:          receiver,
			Signature:         formatSignature(pf.fset, fn),
			Params:            extractFieldParams(pf.fset, fn.Type.Params),
			Results:           extractFieldParams(pf.fset, fn.Type.Results),
			CallingConvention: detectCallingConvention(fn.Name.Name, receiver, isExported, isCrossing, signals),
			IsExported:        isExported,
			IsCrossing:        isCrossing,
			Doc:               doc,
			Body:              sliceNodeSource(pf.fset, pf.src, fn),
			File:              pf.filename,
			Line:              pf.fset.Position(fn.Pos()).Line,
			Signals:           signals,
		})
	}
	return out
}

func extractFieldParams(fset *token.FileSet, fl *ast.FieldList) []model.ParamDef {
	if fl == nil || len(fl.List) == 0 {
		return nil
	}
	var out []model.ParamDef
	for _, f := range fl.List {
		t := formatNode(fset, f.Type)
		if len(f.Names) == 0 {
			out = append(out, model.ParamDef{Type: t})
			continue
		}
		for _, n := range f.Names {
			out = append(out, model.ParamDef{Name: n.Name, Type: t})
		}
	}
	return out
}

func detectCallingConvention(name, receiver string, isExported, isCrossing bool, sig model.ASTSignals) string {
	switch {
	case sig.IsInit:
		return "lifecycle_init"
	case sig.IsRender:
		return "gnoweb_render"
	case isCrossing:
		return "crossing_tx"
	case isExported && receiver == "":
		return "readonly_query"
	case isExported && receiver != "":
		return "exported_method"
	default:
		return "internal_helper"
	}
}

func extractReceiver(fset *token.FileSet, recv *ast.FieldList) (typeName, varName string) {
	if recv == nil || len(recv.List) == 0 {
		return "", ""
	}
	field := recv.List[0]
	if len(field.Names) > 0 {
		varName = field.Names[0].Name
	}
	expr := field.Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name, varName
	}
	return formatNode(fset, expr), varName
}

func formatSignature(fset *token.FileSet, fn *ast.FuncDecl) string {
	clone := *fn
	clone.Body = nil
	clone.Doc = nil
	if sig := formatNode(fset, &clone); sig != "" {
		return sig
	}
	return "func " + fn.Name.Name + "()"
}

func formatNode(fset *token.FileSet, n ast.Node) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, n); err != nil {
		return ""
	}
	return strings.TrimSpace(buf.String())
}

func specDoc(spec, group *ast.CommentGroup, groupLen int) string {
	if spec != nil {
		return strings.TrimSpace(spec.Text())
	}
	if group != nil && groupLen == 1 {
		return strings.TrimSpace(group.Text())
	}
	return ""
}

func sliceNodeSource(fset *token.FileSet, src string, node ast.Node) string {
	start := fset.Position(node.Pos()).Offset
	end := fset.Position(node.End()).Offset
	if start < 0 || end < start || end > len(src) {
		return ""
	}
	return src[start:end]
}

func mergeQDocFallback(pkg *model.Package, qdoc *rpc.QDocResponse, typeSeen, funcSeen map[string]struct{}) {
	for _, t := range qdoc.Types {
		if _, ok := typeSeen[t.Name]; !ok {
			typeSeen[t.Name] = struct{}{}
			pkg.Types = append(pkg.Types, model.TypeDef{
				Name: t.Name,
				Kind: t.Kind,
				Decl: t.Type,
				Doc:  strings.TrimSpace(t.Doc),
			})
		}
	}
	for _, f := range qdoc.Funcs {
		id := pkg.PkgPath + "#" + f.Name
		if f.Type != "" {
			id = pkg.PkgPath + "#" + f.Type + "." + f.Name
		}
		if _, ok := funcSeen[id]; ok {
			continue
		}
		funcSeen[id] = struct{}{}
		line, _ := strconv.Atoi(f.Line)
		isExported := ast.IsExported(f.Name)
		pkg.Functions = append(pkg.Functions, model.FunctionDef{
			ID:                id,
			PkgPath:           pkg.PkgPath,
			Name:              f.Name,
			Receiver:          f.Type,
			Signature:         f.Signature,
			CallingConvention: detectCallingConvention(f.Name, f.Type, isExported, f.Crossing, model.ASTSignals{}),
			IsExported:        isExported,
			IsCrossing:        f.Crossing,
			Doc:               strings.TrimSpace(f.Doc),
			File:              f.File,
			Line:              line,
		})
	}
}

func buildSymbolSet(funcs []model.FunctionDef, types []model.TypeDef) map[string]struct{} {
	set := make(map[string]struct{}, len(funcs)+len(types))
	for _, f := range funcs {
		if f.IsExported {
			set[f.Name] = struct{}{}
		}
	}
	for _, t := range types {
		if ast.IsExported(t.Name) {
			set[t.Name] = struct{}{}
		}
	}
	return set
}

func extractCallerSnippets(callerPkg string, pf parsedFile, importAliases map[string]string) []model.CallerSnippet {
	var out []model.CallerSnippet
	seen := make(map[string]struct{})

	for _, decl := range pf.node.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			targetPkg, ok := importAliases[pkgIdent.Name]
			if !ok || !strings.HasPrefix(targetPkg, "gno.land/") {
				return true
			}
			targetSym := sel.Sel.Name
			key := fn.Name.Name + "|" + targetPkg + "#" + targetSym
			if _, dup := seen[key]; dup {
				return true
			}
			seen[key] = struct{}{}

			line := pf.fset.Position(call.Pos()).Line
			snippet := extractLineWindow(pf.src, line, 2, 4)
			out = append(out, model.CallerSnippet{
				CallerPkg:    callerPkg,
				CallerFunc:   fn.Name.Name,
				TargetPkg:    targetPkg,
				TargetSymbol: targetSym,
				File:         pf.filename,
				Line:         line,
				Snippet:      snippet,
			})
			return true
		})
	}
	return out
}

func extractLineWindow(src string, centerLine, before, after int) string {
	lines := strings.Split(src, "\n")
	start := max(0, centerLine-1-before)
	end := min(len(lines), centerLine+after)
	s := strings.Join(lines[start:end], "\n")
	if len(s) > 650 {
		return s[:650] + "\n// ..."
	}
	return s
}

func extractTestLinks(pkgPath string, tf parsedFile, symbols map[string]struct{}) []model.TestLink {
	var links []model.TestLink
	for _, decl := range tf.node.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name == nil || fn.Body == nil {
			continue
		}
		snippet := sliceNodeSource(tf.fset, tf.src, fn)
		if len(snippet) > 1500 {
			snippet = snippet[:1500] + "\n// ... truncated"
		}
		foundTargets := make(map[string]struct{})
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				if _, ok := symbols[node.Name]; ok {
					foundTargets[node.Name] = struct{}{}
				}
			case *ast.SelectorExpr:
				if _, ok := symbols[node.Sel.Name]; ok {
					foundTargets[node.Sel.Name] = struct{}{}
				}
			}
			return true
		})
		for sym := range foundTargets {
			links = append(links, model.TestLink{
				PkgPath:      pkgPath,
				TestFile:     tf.filename,
				TestFunc:     fn.Name.Name,
				TargetSymbol: sym,
				Snippet:      snippet,
			})
		}
	}
	return links
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
