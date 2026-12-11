package ast

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"gooseyard-indexer/internal/model"
)

func hasCrossingParam(ft *ast.FuncType) bool {
	if ft == nil || ft.Params == nil || len(ft.Params.List) == 0 {
		return false
	}
	id, ok := ft.Params.List[0].Type.(*ast.Ident)
	return ok && id.Name == "realm"
}

func hasLegacyCrossingCall(body *ast.BlockStmt) bool {
	if body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "crossing" && len(call.Args) == 0 {
			found = true
			return false
		}
		return true
	})
	return found
}

func analyzeFuncSignals(
	fn *ast.FuncDecl,
	receiver string,
	recvVar string,
	importAliases map[string]string,
	globalNames map[string]struct{},
) model.ASTSignals {
	sig := model.ASTSignals{
		IsRender: fn.Name.Name == "Render" && receiver == "",
		IsInit:   fn.Name.Name == "init" && receiver == "",
	}
	if fn.Body == nil {
		return sig
	}

	extCalls := make(map[string]struct{})
	localCalls := make(map[string]struct{})
	accessedGlobals := make(map[string]struct{})
	panicMsgs := make(map[string]struct{})
	emittedEvents := make(map[string]struct{})
	localVars := collectLocalVarNames(fn)

	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				checkWriteTarget(lhs, recvVar, localVars, globalNames, &sig, accessedGlobals)
			}
		case *ast.IncDecStmt:
			checkWriteTarget(node.X, recvVar, localVars, globalNames, &sig, accessedGlobals)
		case *ast.CallExpr:
			inspectCallExpr(node, importAliases, localVars, &sig, extCalls, localCalls, panicMsgs, emittedEvents)
		case *ast.Ident:
			if _, isGlobal := globalNames[node.Name]; isGlobal {
				if _, shadowed := localVars[node.Name]; !shadowed {
					accessedGlobals[node.Name] = struct{}{}
				}
			}
		}
		return true
	})

	sig.ExternalCalls = sortedKeys(extCalls)
	sig.LocalCalls = sortedKeys(localCalls)
	sig.AccessedGlobals = sortedKeys(accessedGlobals)
	sig.PanicMessages = sortedKeys(panicMsgs)
	sig.EmittedEvents = sortedKeys(emittedEvents)
	return sig
}

func collectLocalVarNames(fn *ast.FuncDecl) map[string]struct{} {
	locals := make(map[string]struct{})
	addFields := func(fl *ast.FieldList) {
		if fl == nil {
			return
		}
		for _, f := range fl.List {
			for _, name := range f.Names {
				locals[name.Name] = struct{}{}
			}
		}
	}
	addFields(fn.Recv)
	if fn.Type != nil {
		addFields(fn.Type.Params)
	}
	if fn.Body != nil {
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch stmt := n.(type) {
			case *ast.AssignStmt:
				if stmt.Tok == token.DEFINE {
					for _, lhs := range stmt.Lhs {
						if id, ok := lhs.(*ast.Ident); ok {
							locals[id.Name] = struct{}{}
						}
					}
				}
			case *ast.ValueSpec:
				for _, name := range stmt.Names {
					locals[name.Name] = struct{}{}
				}
			}
			return true
		})
	}
	return locals
}

func checkWriteTarget(
	lhs ast.Expr,
	recvVar string,
	localVars map[string]struct{},
	globalNames map[string]struct{},
	sig *model.ASTSignals,
	accessedGlobals map[string]struct{},
) {
	switch target := lhs.(type) {
	case *ast.Ident:
		if _, isGlobal := globalNames[target.Name]; isGlobal {
			if _, shadowed := localVars[target.Name]; !shadowed {
				sig.MutatesGlobals = true
				accessedGlobals[target.Name] = struct{}{}
			}
		}
	case *ast.SelectorExpr:
		root := rootIdent(target.X)
		if root == "" {
			return
		}
		if recvVar != "" && root == recvVar {
			sig.MutatesReceiver = true
		}
		if _, isGlobal := globalNames[root]; isGlobal {
			if _, shadowed := localVars[root]; !shadowed {
				sig.MutatesGlobals = true
				accessedGlobals[root] = struct{}{}
			}
		}
	case *ast.IndexExpr:
		checkWriteTarget(target.X, recvVar, localVars, globalNames, sig, accessedGlobals)
	case *ast.StarExpr:
		checkWriteTarget(target.X, recvVar, localVars, globalNames, sig, accessedGlobals)
	}
}

func inspectCallExpr(
	call *ast.CallExpr,
	importAliases map[string]string,
	localVars map[string]struct{},
	sig *model.ASTSignals,
	extCalls, localCalls, panicMsgs, emittedEvents map[string]struct{},
) {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		switch fun.Name {
		case "panic", "abort":
			sig.CanPanic = true
			if len(call.Args) > 0 {
				if msg, ok := stringLit(call.Args[0]); ok {
					panicMsgs[msg] = struct{}{}
				}
			}
		case "cross":
			sig.CallsCross = true
		default:
			if strings.HasPrefix(strings.ToLower(fun.Name), "require") || strings.HasPrefix(strings.ToLower(fun.Name), "assert") {
				if len(call.Args) >= 2 {
					if msg, ok := stringLit(call.Args[1]); ok {
						panicMsgs[msg] = struct{}{}
					}
				}
			}
			if _, isVar := localVars[fun.Name]; !isVar && !isBuiltin(fun.Name) {
				localCalls[fun.Name] = struct{}{}
			}
		}
	case *ast.SelectorExpr:
		if pkgIdent, ok := fun.X.(*ast.Ident); ok {
			if impPath, isImport := importAliases[pkgIdent.Name]; isImport {
				extCalls[impPath+"."+fun.Sel.Name] = struct{}{}
				classifyExternalCall(impPath, fun.Sel.Name, call.Args, sig, emittedEvents)
				for _, arg := range call.Args {
					if id, ok := arg.(*ast.Ident); ok && id.Name == "cross" {
						sig.CallsCross = true
					}
				}
				return
			}
		}
		selName := fun.Sel.Name
		root := rootIdent(fun.X)
		switch selName {
		case "Previous":
			sig.ChecksCaller = true
			sig.ChecksPreviousRealm = true
		case "OriginCaller":
			sig.ChecksCaller = true
			sig.ChecksOriginCaller = true
		case "AssertOriginCall":
			sig.ChecksCaller = true
			sig.AssertsOriginCall = true
		case "SendCoins":
			sig.UsesBanker = true
			sig.SendsCoins = true
		case "Set", "Remove":
			if root != "" {
				if _, shadowed := localVars[root]; !shadowed {
					sig.MutatesGlobals = true
					sig.UsesAVL = true
				}
			}
		case "Get", "Has", "Iterate", "ReverseIterate":
			if strings.Contains(strings.ToLower(root), "tree") || strings.Contains(strings.ToLower(root), "avl") {
				sig.UsesAVL = true
			}
		}
		if root != "" {
			localCalls[root+"."+selName] = struct{}{}
		}
	}
}

func classifyExternalCall(impPath, fnName string, args []ast.Expr, sig *model.ASTSignals, emittedEvents map[string]struct{}) {
	switch {
	case impPath == "chain" && fnName == "Emit":
		sig.EmitsEvents = true
		if len(args) > 0 {
			if ev, ok := stringLit(args[0]); ok {
				emittedEvents[ev] = struct{}{}
			} else if id, ok := args[0].(*ast.Ident); ok {
				emittedEvents[id.Name] = struct{}{}
			}
		}
	case strings.HasPrefix(impPath, "chain/banker") || (impPath == "chain" && fnName == "OriginSend") || (strings.HasPrefix(impPath, "chain/runtime") && fnName == "OriginSend"):
		sig.UsesBanker = true
		switch fnName {
		case "OriginSend":
			sig.ReadsOriginSend = true
		case "NewBanker", "SendCoins":
			sig.SendsCoins = true
		}
	case impPath == "std" && (fnName == "OriginSend" || fnName == "NewBanker"):
		sig.UsesBanker = true
		if fnName == "OriginSend" {
			sig.ReadsOriginSend = true
		}
	case strings.HasPrefix(impPath, "chain/runtime"):
		switch fnName {
		case "PreviousRealm":
			sig.ChecksCaller = true
			sig.ChecksPreviousRealm = true
		case "OriginCaller":
			sig.ChecksCaller = true
			sig.ChecksOriginCaller = true
		case "AssertOriginCall":
			sig.ChecksCaller = true
			sig.AssertsOriginCall = true
		}
	case impPath == "std":
		switch fnName {
		case "PreviousRealm":
			sig.ChecksCaller = true
			sig.ChecksPreviousRealm = true
		case "OriginCaller":
			sig.ChecksCaller = true
			sig.ChecksOriginCaller = true
		case "AssertOriginCall":
			sig.ChecksCaller = true
			sig.AssertsOriginCall = true
		}
	case strings.Contains(impPath, "/avl") || strings.Contains(impPath, "/bptree"):
		sig.UsesAVL = true
	}
}

func stringLit(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	unq, err := strconv.Unquote(lit.Value)
	if err != nil || strings.TrimSpace(unq) == "" {
		return "", false
	}
	return unq, true
}

func rootIdent(expr ast.Expr) string {
	for expr != nil {
		switch e := expr.(type) {
		case *ast.Ident:
			return e.Name
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		default:
			return ""
		}
	}
	return ""
}

func detectEra(pkg *model.Package, testImports map[string]struct{}) model.EraTag {
	hasModernImport := false
	hasLegacyStd := false
	hasCrossingSig := false

	checkImp := func(imp string) {
		if imp == "chain" || strings.HasPrefix(imp, "chain/") {
			hasModernImport = true
		}
		if imp == "std" {
			hasLegacyStd = true
		}
	}

	for _, imp := range pkg.Imports {
		checkImp(imp)
	}
	for imp := range testImports {
		checkImp(imp)
	}
	for _, fn := range pkg.Functions {
		if fn.IsCrossing && (strings.Contains(fn.Signature, "realm)") || strings.Contains(fn.Signature, "realm,")) {
			hasCrossingSig = true
		}
		if fn.Signals.CallsCross {
			hasModernImport = true
		}
	}

	if hasModernImport || hasCrossingSig {
		return model.EraModernInterrealm
	}
	if hasLegacyStd {
		return model.EraLegacyStd
	}
	if pkg.Kind == model.KindPackage {
		return model.EraPureLibrary
	}
	if strings.Contains(pkg.GnoMod, `gno = "0.9"`) || strings.Contains(pkg.GnoMod, "gno =") {
		return model.EraModernInterrealm
	}
	return model.EraUnknown
}

func isBuiltin(name string) bool {
	switch name {
	case "append", "cap", "clear", "close", "complex", "copy", "delete",
		"imag", "len", "make", "max", "min", "new", "print", "println", "real", "recover",
		"bool", "byte", "rune", "string", "int", "int8", "int16", "int32", "int64",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "float32", "float64",
		"error", "any", "address", "realm":
		return true
	default:
		return false
	}
}
