package classify

import (
	"fmt"
	"sort"
	"strings"

	"gooseyard-indexer/internal/model"
)

// Package enriches every function with 2-hop call-graph propagation, capabilities, and intent roles,
// then classifies the package's domain, sub-domain, implemented standards, and security model.
func Package(pkg *model.Package) {
	if len(pkg.Functions) > 0 {
		buildCallGraph(pkg.Functions)
		for i := range pkg.Functions {
			scoreFunction(pkg.Kind, &pkg.Functions[i])
			extractCapabilities(&pkg.Functions[i])
		}
		propagateCallGraphRoles(pkg.Functions)
		buildFunctionSummaries(pkg)
	}
	classifyDomainAndSecurity(pkg)
	pkg.Summary = buildPackageSummary(pkg)
}

func buildCallGraph(funcs []model.FunctionDef) {
	byName := make(map[string][]int, len(funcs))
	for i := range funcs {
		funcs[i].Callers = nil
		byName[funcs[i].Name] = append(byName[funcs[i].Name], i)
		if funcs[i].Receiver != "" {
			byName[funcs[i].Receiver+"."+funcs[i].Name] = append(byName[funcs[i].Receiver+"."+funcs[i].Name], i)
		}
	}

	callerSets := make([]map[string]struct{}, len(funcs))
	for i := range funcs {
		callerSets[i] = make(map[string]struct{})
	}

	for i := range funcs {
		callerLabel := funcs[i].Name
		if funcs[i].Receiver != "" {
			callerLabel = funcs[i].Receiver + "." + funcs[i].Name
		}
		for _, target := range funcs[i].Signals.LocalCalls {
			if indices, ok := byName[target]; ok {
				for _, idx := range indices {
					if idx != i {
						callerSets[idx][callerLabel] = struct{}{}
					}
				}
				continue
			}
			if dot := strings.LastIndex(target, "."); dot >= 0 {
				for _, idx := range byName[target[dot+1:]] {
					if idx != i {
						callerSets[idx][callerLabel] = struct{}{}
					}
				}
			}
		}
	}

	for i := range funcs {
		if len(callerSets[i]) > 0 {
			funcs[i].Callers = sortedKeys(callerSets[i])
		}
	}
}

type roleScore struct {
	role     string
	score    float64
	evidence []string
}

func scoreFunction(pkgKind model.PackageKind, fn *model.FunctionDef) {
	scores := make(map[string]*roleScore)
	add := func(role string, pts float64, reason string) {
		rs, ok := scores[role]
		if !ok {
			rs = &roleScore{role: role}
			scores[role] = rs
		}
		rs.score += pts
		if reason != "" {
			rs.evidence = append(rs.evidence, reason)
		}
	}

	lowerName := strings.ToLower(fn.Name)
	lowerDoc := strings.ToLower(fn.Doc)
	sig := fn.Signals

	// Lifecycle & UI
	if sig.IsInit {
		add("init_setup", 0.98, "package init() function")
	} else if strings.HasPrefix(lowerName, "new") && fn.IsExported && !fn.IsCrossing && fn.Receiver == "" {
		add("init_setup", 0.72, "exported constructor New*")
	}
	if sig.IsRender {
		add("render_ui", 0.99, "gnoweb Render(string) string entrypoint")
	}

	// Auth / caller guards
	if sig.ChecksCaller {
		add("auth_guard", 0.55, "inspects caller via Previous/OriginCaller/AssertOriginCall")
		if sig.CanPanic {
			add("auth_guard", 0.35, "aborts/panics on failed check")
		}
	}
	if hasAnyPrefix(lowerName, "assert", "require", "check", "verify", "validate", "only", "isadmin", "isowner", "hasrole", "authorize", "guard") {
		pts := 0.30
		if sig.ChecksCaller || sig.CanPanic {
			pts = 0.40
		}
		add("auth_guard", pts, "guard/validation naming pattern")
	}

	// Token mint/burn vs coin transfer
	if hasAnySubstring(lowerName, "mint", "burn") && (fn.IsCrossing || sig.MutatesGlobals || sig.MutatesReceiver) {
		add("token_mint_burn", 0.85, "token supply mint/burn action")
	}
	if sig.UsesBanker {
		add("coin_transfer", 0.85, "uses chain/banker or OriginSend")
	}
	if hasAnySubstring(lowerName, "transfer", "deposit", "withdraw", "send", "pay", "claim", "swap", "stake", "unstake", "approve", "escrow", "bid", "refund", "payout") {
		pts := 0.45
		if fn.IsCrossing || sig.MutatesGlobals || sig.MutatesReceiver {
			pts += 0.25
		}
		add("coin_transfer", pts, "payment/token/settlement action name")
	}

	// Cross-realm invocation
	if sig.CallsCross {
		add("cross_realm_call", 0.90, "invokes cross(...) across realms")
	}
	for _, ext := range sig.ExternalCalls {
		if strings.HasPrefix(ext, "gno.land/r/") {
			add("cross_realm_call", 0.65, "calls external realm "+ext)
			break
		}
	}

	// Events
	if sig.EmitsEvents {
		add("event_emit", 0.60, "calls chain.Emit")
	}

	// Storage CRUD & mutations
	if sig.UsesAVL {
		if sig.MutatesGlobals {
			add("storage_crud", 0.75, "mutates avl.Tree/bptree storage")
		} else {
			add("state_query", 0.45, "reads avl.Tree/bptree storage")
		}
	}
	if fn.IsCrossing {
		add("state_mutation", 0.75, "crossing entrypoint (cur realm)")
	}
	if sig.MutatesGlobals || sig.MutatesReceiver {
		add("state_mutation", 0.65, "mutates package globals or receiver state")
		if hasAnyPrefix(lowerName, "create", "update", "delete", "remove", "set", "add", "register", "put", "upsert", "propose", "vote", "execute", "post", "edit", "cancel", "close") {
			add("storage_crud", 0.45, "CRUD mutation verb")
		}
	}

	// Encoding / math / testing helpers
	if hasAnyPrefix(lowerName, "encode", "decode", "marshal", "unmarshal", "parse", "format", "serialize", "tojson", "fromjson") {
		add("codec_parse", 0.68, "encoding/parsing helper")
	}
	if hasAnyPrefix(lowerName, "mul", "div", "sqrt", "pow", "abs", "min", "max", "clamp", "calc", "compute") && !fn.IsCrossing {
		add("math_calc", 0.62, "pure calculation helper")
	}

	// Read-only queries
	if fn.IsExported && !fn.IsCrossing && !sig.MutatesGlobals && !sig.MutatesReceiver && !sig.UsesBanker && !sig.IsRender && !sig.IsInit {
		if hasAnyPrefix(lowerName, "get", "list", "find", "fetch", "read", "query", "count", "total", "balance", "allowance", "owner", "has", "is", "can", "exists", "lookup", "resolve", "height", "info", "stats", "estimate", "preview") {
			add("state_query", 0.82, "exported read-only query getter")
		} else if pkgKind == model.KindRealm {
			add("state_query", 0.55, "exported non-crossing realm function")
		} else if len(scores) == 0 {
			add("helper_pure", 0.60, "exported pure package function")
		}
	}

	if strings.Contains(lowerDoc, "render") {
		add("render_ui", 0.25, "doc mentions render")
	}
	if strings.Contains(lowerDoc, "admin") || strings.Contains(lowerDoc, "permission") || strings.Contains(lowerDoc, "authorized") {
		add("auth_guard", 0.20, "doc mentions authorization")
	}

	if len(scores) == 0 {
		if sig.MutatesGlobals || sig.MutatesReceiver {
			add("state_mutation", 0.55, "internal mutating helper")
		} else {
			add("helper_pure", 0.65, "internal pure/utility helper")
		}
	}

	applyRoleScores(fn, scores)
}

func extractCapabilities(fn *model.FunctionDef) {
	caps := make(map[string]struct{})
	sig := &fn.Signals

	if sig.ChecksPreviousRealm {
		caps["checks_previous_realm"] = struct{}{}
	}
	if sig.ChecksOriginCaller {
		caps["checks_origin_caller"] = struct{}{}
	}
	if sig.AssertsOriginCall {
		caps["asserts_origin_call"] = struct{}{}
	}
	if sig.ReadsOriginSend {
		caps["reads_origin_send"] = struct{}{}
	}
	if sig.SendsCoins {
		caps["sends_coins"] = struct{}{}
	}
	if sig.UsesAVL && sig.MutatesGlobals {
		caps["mutates_avl"] = struct{}{}
	} else if sig.UsesAVL {
		caps["reads_avl"] = struct{}{}
	}
	if sig.MutatesGlobals {
		caps["mutates_globals"] = struct{}{}
	}
	if sig.MutatesReceiver {
		caps["mutates_receiver"] = struct{}{}
	}
	if sig.EmitsEvents {
		caps["emits_chain_event"] = struct{}{}
	}
	if sig.CallsCross {
		caps["cross_realm_tx"] = struct{}{}
	}
	if sig.CanPanic && len(sig.PanicMessages) > 0 {
		caps["panics_with_guard"] = struct{}{}
	}
	for _, ext := range sig.ExternalCalls {
		switch {
		case strings.Contains(ext, "/md") || strings.Contains(ext, "markdown"):
			caps["formats_markdown"] = struct{}{}
		case strings.Contains(ext, "/mux") || strings.Contains(ext, "txlink") || strings.Contains(ext, "realmpath"):
			caps["parses_route"] = struct{}{}
		case strings.Contains(ext, "seqid"):
			caps["generates_seqid"] = struct{}{}
		}
	}
	sig.Capabilities = sortedKeys(caps)
}

func propagateCallGraphRoles(funcs []model.FunctionDef) {
	byName := make(map[string]*model.FunctionDef, len(funcs)*2)
	for i := range funcs {
		byName[funcs[i].Name] = &funcs[i]
		if funcs[i].Receiver != "" {
			byName[funcs[i].Receiver+"."+funcs[i].Name] = &funcs[i]
		}
	}

	// Tag internal helpers exclusively called by Render / init / state_query.
	for i := range funcs {
		fn := &funcs[i]
		if fn.IsExported || len(fn.Callers) == 0 {
			continue
		}
		if allCallersHaveRole(fn.Callers, byName, "render_ui") {
			fn.Roles = uniqueAppend(fn.Roles, "view_helper")
			if fn.PrimaryRole == "helper_pure" {
				fn.PrimaryRole = "view_helper"
				fn.RoleConfidence = 0.84
			}
			fn.Evidence = uniqueAppend(fn.Evidence, "called only by Render/view functions")
		} else if allCallersHaveRole(fn.Callers, byName, "init_setup") {
			fn.Roles = uniqueAppend(fn.Roles, "init_helper")
			fn.Evidence = uniqueAppend(fn.Evidence, "called only during initialization")
		} else if allCallersHaveRole(fn.Callers, byName, "state_query") && !fn.Signals.MutatesGlobals {
			fn.Roles = uniqueAppend(fn.Roles, "query_helper")
			fn.Evidence = uniqueAppend(fn.Evidence, "called only by read-only query functions")
		}
	}

	// 2-hop upward propagation of security, banker, state mutation, and cross-realm traits.
	for hop := 0; hop < 2; hop++ {
		for i := range funcs {
			fn := &funcs[i]
			for _, target := range fn.Signals.LocalCalls {
				callee := resolveLocalCallee(byName, target)
				if callee == nil || callee.ID == fn.ID {
					continue
				}
				if callee.PrimaryRole == "auth_guard" || callee.Signals.ChecksCaller || containsStr(callee.Roles, "has_auth_guard") {
					fn.Roles = uniqueAppend(fn.Roles, "has_auth_guard")
					fn.Evidence = uniqueAppend(fn.Evidence, "calls auth guard "+callee.Name)
				}
				if callee.PrimaryRole == "coin_transfer" || callee.Signals.UsesBanker || containsStr(callee.Roles, "coin_transfer") {
					fn.Roles = uniqueAppend(fn.Roles, "coin_transfer")
					fn.Evidence = uniqueAppend(fn.Evidence, "calls payment/transfer helper "+callee.Name)
				}
				if callee.Signals.MutatesGlobals && !fn.Signals.MutatesGlobals {
					fn.Roles = uniqueAppend(fn.Roles, "state_mutation")
					fn.Evidence = uniqueAppend(fn.Evidence, "mutates state via "+callee.Name)
				}
				if callee.Signals.CallsCross && !fn.Signals.CallsCross {
					fn.Roles = uniqueAppend(fn.Roles, "cross_realm_call")
					fn.Evidence = uniqueAppend(fn.Evidence, "calls cross-realm helper "+callee.Name)
				}
			}
		}
	}
}

func resolveLocalCallee(byName map[string]*model.FunctionDef, target string) *model.FunctionDef {
	if c := byName[target]; c != nil {
		return c
	}
	if dot := strings.LastIndex(target, "."); dot >= 0 {
		return byName[target[dot+1:]]
	}
	return nil
}

func allCallersHaveRole(callers []string, byName map[string]*model.FunctionDef, role string) bool {
	for _, caller := range callers {
		cf := byName[caller]
		if cf == nil || (cf.PrimaryRole != role && !containsStr(cf.Roles, role)) {
			return false
		}
	}
	return true
}

func applyRoleScores(fn *model.FunctionDef, scores map[string]*roleScore) {
	ranked := make([]*roleScore, 0, len(scores))
	for _, rs := range scores {
		if rs.score > 0.99 {
			rs.score = 0.99
		}
		ranked = append(ranked, rs)
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].score == ranked[j].score {
			return ranked[i].role < ranked[j].role
		}
		return ranked[i].score > ranked[j].score
	})

	fn.PrimaryRole = ranked[0].role
	fn.RoleConfidence = round2(ranked[0].score)
	roles := make([]string, 0, len(ranked))
	var evidence []string
	for _, rs := range ranked {
		if rs.score >= 0.35 || rs == ranked[0] {
			roles = append(roles, rs.role)
			evidence = append(evidence, rs.evidence...)
		}
	}
	fn.Roles = roles
	fn.Evidence = uniqueSlice(evidence)
}

func buildFunctionSummaries(pkg *model.Package) {
	for i := range pkg.Functions {
		fn := &pkg.Functions[i]
		parts := []string{
			fmt.Sprintf("[%s | %s] %s", fn.PrimaryRole, fn.CallingConvention, fn.Signature),
		}
		if len(fn.Signals.Capabilities) > 0 {
			parts = append(parts, "caps="+strings.Join(fn.Signals.Capabilities, ","))
		}
		if len(fn.Signals.EmittedEvents) > 0 {
			parts = append(parts, "events="+strings.Join(fn.Signals.EmittedEvents, ","))
		}
		if len(fn.Signals.PanicMessages) > 0 {
			limit := min(len(fn.Signals.PanicMessages), 3)
			parts = append(parts, "guards="+strings.Join(fn.Signals.PanicMessages[:limit], ";"))
		}
		if fn.Doc != "" {
			doc := strings.ReplaceAll(strings.TrimSpace(fn.Doc), "\n", " ")
			if len(doc) > 160 {
				doc = doc[:160] + "..."
			}
			parts = append(parts, "doc: "+doc)
		}
		fn.Summary = strings.Join(parts, " | ")
	}
}
