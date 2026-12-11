package audit

import (
	"fmt"
	"strings"

	"gooseyard-indexer/internal/model"
)

// AttackSurfaceRow summarizes the security posture of one exported or crossing entrypoint.
type AttackSurfaceRow struct {
	Function          string   `json:"function"`
	CallingConvention string   `json:"calling_convention"`
	CallerAuth        string   `json:"caller_auth"`
	HandlesCoins      bool     `json:"handles_coins"`
	MutatesState      bool     `json:"mutates_state"`
	CrossRealm        bool     `json:"cross_realm"`
	PanicGuards       []string `json:"panic_guards,omitempty"`
	RiskFlags         []string `json:"risk_flags,omitempty"`
}

// Report is a complete Gno-specific security audit report for a package or draft contract.
type Report struct {
	PkgPath       string                  `json:"pkg_path"`
	Kind          model.PackageKind       `json:"kind"`
	Era           model.EraTag            `json:"era"`
	SecurityModel string                  `json:"security_model"`
	RiskGrade     string                  `json:"risk_grade"` // CRITICAL, HIGH, MEDIUM, LOW
	RiskScore     int                     `json:"risk_score"` // 0 (safest) .. 100 (riskiest)
	Findings      []model.SecurityFinding `json:"findings,omitempty"`
	AttackSurface []AttackSurfaceRow      `json:"attack_surface,omitempty"`
	Checklist     []string                `json:"checklist,omitempty"`
}

// AnalyzePackage runs 8 Gno-specific security checks, builds the attack surface, and computes a risk grade.
// It also populates pkg.SecurityFindings and each function's Signals.SecurityWarnings.
func AnalyzePackage(pkg *model.Package) Report {
	rep := Report{
		PkgPath:       pkg.PkgPath,
		Kind:          pkg.Kind,
		Era:           pkg.Era,
		SecurityModel: pkg.SecurityModel,
	}

	mutableGlobals := make(map[string]bool)
	for _, v := range pkg.Values {
		if !v.IsConst && isMutableTypeExpr(v.Type) {
			mutableGlobals[v.Name] = true
		}
	}

	var findings []model.SecurityFinding
	hasBanker := false
	hasCross := false
	hasAVL := false

	for i := range pkg.Functions {
		fn := &pkg.Functions[i]
		sig := &fn.Signals
		sig.SecurityWarnings = nil
		lowerBody := strings.ToLower(fn.Body)
		lowerName := strings.ToLower(fn.Name)

		if sig.UsesBanker {
			hasBanker = true
		}
		if sig.CallsCross {
			hasCross = true
		}
		if sig.UsesAVL {
			hasAVL = true
		}

		addFinding := func(rule, severity, msg string) {
			findings = append(findings, model.SecurityFinding{
				Rule:     rule,
				Severity: severity,
				Function: fn.Name,
				File:     fn.File,
				Line:     fn.Line,
				Message:  msg,
			})
			sig.SecurityWarnings = append(sig.SecurityWarnings, rule)
		}

		if pkg.Kind == model.KindRealm {
			// 1. OriginCaller() without AssertOriginCall()
			if sig.ChecksOriginCaller && !sig.AssertsOriginCall && !sig.IsInit {
				addFinding("origin_caller_without_assert", "high",
					"uses OriginCaller() without AssertOriginCall(); vulnerable to cross-realm spoofing if relied on for auth")
			}

			// 2. OriginSend() without checking coin denom ("ugnot") or bounds/AmountOf
			if sig.ReadsOriginSend {
				if !strings.Contains(fn.Body, `"ugnot"`) && !strings.Contains(fn.Body, "AmountOf(") && !strings.Contains(fn.Body, "len(") {
					addFinding("unchecked_origin_send", "high",
						"reads OriginSend() without checking len() or coin denom (e.g. AmountOf(\"ugnot\"))")
				}
			}

			// 3. Exported crossing mutation with no caller check
			if fn.IsExported && fn.IsCrossing && !sig.IsInit && (sig.MutatesGlobals || sig.UsesBanker) && !sig.ChecksCaller {
				if !hasGuardCallee(fn) {
					addFinding("unprotected_crossing_mutation", "medium",
						"exported crossing entrypoint mutates state or uses banker without checking cur.Previous() or AssertOriginCall()")
				}
			}

			// 4. Unvalidated signed/unsigned amount parameter on token/payment crossing function
			if fn.IsExported && fn.IsCrossing && hasAmountParam(fn.Params) && !hasAmountValidation(fn.Body) {
				addFinding("unvalidated_coin_amount", "medium",
					"accepts numeric amount parameter without obvious <= 0 / > 0 guard; check for zero or negative amount edge cases")
			}

			// 5. Cross-realm call mixed with state mutation (reentrancy / ordering review)
			if fn.IsExported && sig.CallsCross && (sig.MutatesGlobals || sig.MutatesReceiver) && !sig.AssertsOriginCall {
				idxCross := strings.Index(fn.Body, "(cross")
				if idxCross < 0 {
					idxCross = strings.Index(fn.Body, "cross(")
				}
				if idxCross >= 0 {
					after := fn.Body[idxCross:]
					if hasAnySubstring(after, ".Set(", ".Remove(", " = ", "+=", "-=", "++", "--") {
						addFinding("cross_realm_reentrancy_risk", "medium",
							"updates state after cross-realm invocation; apply checks-effects-interactions (mutate state before cross calls)")
					}
				}
			}

			// 6. Unbounded AVL/BPTree iteration
			if fn.IsExported && (strings.Contains(fn.Body, ".Iterate(") || strings.Contains(fn.Body, ".ReverseIterate(")) {
				if !hasAnySubstring(lowerBody, "limit", "max", "page", "count >=", "count >", "offset", "stop") {
					addFinding("unbounded_iteration_dos", "medium",
						"iterates AVL/BPTree in exported function without an explicit limit/pagination cap (gas DoS risk)")
				}
			}

			// 7. SendCoins error ignored
			if sig.SendsCoins && strings.Contains(fn.Body, "SendCoins(") {
				if !strings.Contains(lowerBody, "err") && !strings.Contains(lowerBody, "checkerr") {
					addFinding("unchecked_send_coins_error", "medium",
						"calls banker SendCoins(...) without visibly checking the returned error")
				}
			}

			// 8. Exported read-only getter returning mutable global reference
			if fn.IsExported && !fn.IsCrossing && len(fn.Results) > 0 && len(sig.AccessedGlobals) > 0 {
				if returnsMutableType(fn.Results) && !strings.Contains(lowerBody, "copy(") && !strings.Contains(lowerBody, "clone") {
					for _, g := range sig.AccessedGlobals {
						if mutableGlobals[g] {
							addFinding("mutable_global_return", "low",
								"read-only getter may expose mutable global state ("+g+") by reference")
							break
						}
					}
				}
			}
		}

		// Build attack surface row for exported / crossing entrypoints (skip pure internal helpers).
		if fn.IsExported || fn.IsCrossing || strings.Contains(lowerName, "init") {
			rep.AttackSurface = append(rep.AttackSurface, AttackSurfaceRow{
				Function:          fn.Name,
				CallingConvention: fn.CallingConvention,
				CallerAuth:        describeCallerAuth(fn),
				HandlesCoins:      sig.UsesBanker || sig.ReadsOriginSend || sig.SendsCoins,
				MutatesState:      sig.MutatesGlobals || sig.MutatesReceiver || fn.IsCrossing,
				CrossRealm:        sig.CallsCross,
				PanicGuards:       sig.PanicMessages,
				RiskFlags:         sig.SecurityWarnings,
			})
		}
	}

	pkg.SecurityFindings = findings
	rep.Findings = findings
	rep.RiskScore, rep.RiskGrade = scoreRisk(findings)
	rep.Checklist = buildAuditChecklist(pkg, hasBanker, hasCross, hasAVL)
	return rep
}

// FormatMarkdown renders an AI-ready security audit report.
func FormatMarkdown(r Report) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "# Security Audit: %s\n\n", r.PkgPath)
	fmt.Fprintf(&sb, "- **Kind**: `%s` | **Era**: `%s` | **Security Model**: `%s`\n", r.Kind, r.Era, r.SecurityModel)
	fmt.Fprintf(&sb, "- **Risk Grade**: `%s` (risk score `%d/100`, %d findings)\n\n", r.RiskGrade, r.RiskScore, len(r.Findings))

	if len(r.Findings) > 0 {
		sb.WriteString("## Findings\n\n")
		for _, f := range r.Findings {
			fmt.Fprintf(&sb, "- **[%s] `%s`** in `%s` (`%s:%d`): %s\n",
				strings.ToUpper(f.Severity), f.Rule, f.Function, f.File, f.Line, f.Message)
		}
		sb.WriteString("\n")
	} else {
		sb.WriteString("## Findings\n\nNo automated static footguns detected.\n\n")
	}

	if len(r.AttackSurface) > 0 {
		sb.WriteString("## Attack Surface Matrix\n\n")
		sb.WriteString("| Entrypoint | Calling Convention | Caller Auth | Coins | Mutates | Cross-Realm | Risk Flags |\n")
		sb.WriteString("|---|---|---|---|---|---|---|\n")
		for _, row := range r.AttackSurface {
			fmt.Fprintf(&sb, "| `%s` | `%s` | `%s` | %v | %v | %v | %s |\n",
				row.Function, row.CallingConvention, row.CallerAuth,
				row.HandlesCoins, row.MutatesState, row.CrossRealm, strings.Join(row.RiskFlags, ", "))
		}
		sb.WriteString("\n")
	}

	if len(r.Checklist) > 0 {
		sb.WriteString("## Gno Audit Checklist\n\n")
		for _, item := range r.Checklist {
			fmt.Fprintf(&sb, "- [ ] %s\n", item)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func hasGuardCallee(fn *model.FunctionDef) bool {
	for _, r := range fn.Roles {
		if r == "has_auth_guard" || r == "auth_guard" {
			return true
		}
	}
	for _, lc := range fn.Signals.LocalCalls {
		l := strings.ToLower(lc)
		if strings.Contains(l, "auth") || strings.Contains(l, "admin") || strings.Contains(l, "owner") ||
			strings.Contains(l, "assert") || strings.Contains(l, "require") || strings.Contains(l, "only") {
			return true
		}
	}
	return false
}

func hasAmountParam(params []model.ParamDef) bool {
	for _, p := range params {
		ln := strings.ToLower(p.Name)
		if (ln == "amount" || ln == "qty" || ln == "quantity" || ln == "value" || strings.HasSuffix(ln, "amount")) &&
			(p.Type == "int64" || p.Type == "int" || p.Type == "uint64") {
			return true
		}
	}
	return false
}

func hasAmountValidation(body string) bool {
	return hasAnySubstring(body, "<= 0", "< 0", "> 0", ">= ", "require(", "assert", "panic(")
}

func returnsMutableType(results []model.ParamDef) bool {
	for _, res := range results {
		if isMutableTypeExpr(res.Type) {
			return true
		}
	}
	return false
}

func isMutableTypeExpr(t string) bool {
	t = strings.TrimSpace(t)
	return strings.HasPrefix(t, "*") || strings.HasPrefix(t, "[]") || strings.HasPrefix(t, "map[") || strings.Contains(t, "avl.Tree")
}

func describeCallerAuth(fn *model.FunctionDef) string {
	sig := fn.Signals
	switch {
	case sig.IsInit:
		return "init_only"
	case sig.AssertsOriginCall && sig.ChecksPreviousRealm:
		return "origin_call+previous_realm"
	case sig.ChecksPreviousRealm:
		return "previous_realm"
	case sig.AssertsOriginCall:
		return "assert_origin_call"
	case sig.ChecksOriginCaller:
		return "origin_caller_only"
	case hasGuardCallee(fn):
		return "guard_helper"
	case !fn.IsCrossing && fn.IsExported:
		return "readonly_view"
	default:
		return "public_unrestricted"
	}
}

func scoreRisk(findings []model.SecurityFinding) (int, string) {
	score := 0
	hasHigh := false
	for _, f := range findings {
		switch f.Severity {
		case "critical":
			score += 35
			hasHigh = true
		case "high":
			score += 24
			hasHigh = true
		case "medium":
			score += 12
		case "low":
			score += 4
		}
	}
	if score > 100 {
		score = 100
	}
	switch {
	case score >= 60:
		return score, "CRITICAL"
	case score >= 35 || hasHigh:
		return score, "HIGH"
	case score >= 15:
		return score, "MEDIUM"
	default:
		return score, "LOW"
	}
}

func buildAuditChecklist(pkg *model.Package, hasBanker, hasCross, hasAVL bool) []string {
	items := []string{
		"Confirm every mutating entrypoint requires `cur realm` as its first parameter and validates `cur.Previous()` (not raw `unsafe.OriginCaller()`) for access control.",
	}
	if hasBanker {
		items = append(items,
			"Verify `OriginSend()` checks exact denom (e.g. `\"ugnot\"`), rejects zero/under-minimum deposits, and refunds excess or failed transfers cleanly.",
			"Verify `banker.NewBanker(banker.BankerTypeRealmSend)` `SendCoins` errors are handled and amounts cannot overflow or go negative.",
		)
	}
	if hasCross {
		items = append(items,
			"Verify state invariants are updated before calling `cross(...)` on external realms to prevent cross-realm callback reentrancy.",
		)
	}
	if hasAVL {
		items = append(items,
			"Verify `avl.Tree` / `bptree` iterations are bounded or paginated to prevent unbounded gas consumption.",
		)
	}
	if len(pkg.Values) > 0 {
		items = append(items,
			"Verify package-level state variables cannot be mutated via returned pointers/slices from read-only getters.",
		)
	}
	return items
}

func hasAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
