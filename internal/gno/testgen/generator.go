package testgen

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"

	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// Request configures Gno test generation for either an indexed package path or draft Gno source files.
type Request struct {
	PkgPath string            `json:"pkg_path"`
	Files   map[string]string `json:"files,omitempty"`
}

// TestCase describes one generated unit or filetest scenario.
type TestCase struct {
	Name       string `json:"name"`
	Kind       string `json:"kind"` // happy_path, auth_panic, panic_guard, coin_guard, render_smoke, crossing_call
	TargetFunc string `json:"target_func"`
	Assertion  string `json:"assertion"`
}

// Result contains tailored *_test.gno and *_filetest.gno scaffolds plus matching on-chain reference tests.
type Result struct {
	PkgPath        string           `json:"pkg_path"`
	Domain         string           `json:"domain,omitempty"`
	Era            model.EraTag     `json:"era"`
	UnitTestCode   string           `json:"unit_test_code"`
	FiletestCode   string           `json:"filetest_code,omitempty"`
	Cases          []TestCase       `json:"cases"`
	ReferenceTests []model.TestLink `json:"reference_tests,omitempty"`
	Notes          []string         `json:"notes,omitempty"`
}

// Generate synthesizes an idiomatic *_test.gno suite and *_filetest.gno scaffold
// using AST signatures, panic messages, realm/coin signals, audit findings, and Mainnet test references.
func Generate(ctx context.Context, st store.IndexReader, req Request) (Result, error) {
	pkg, err := audit.ResolvePackage(ctx, st, audit.Request{PkgPath: req.PkgPath, Files: req.Files})
	if err != nil {
		return Result{}, err
	}

	auditReport := audit.AnalyzePackage(&pkg)
	res := Result{
		PkgPath:        pkg.PkgPath,
		Domain:         pkg.Domain,
		Era:            pkg.Era,
		ReferenceTests: collectReferenceTests(ctx, st, &pkg, 4),
	}

	funcs := selectTargetFunctions(pkg.Functions, 12)
	if len(funcs) < countExportedNonTest(pkg.Functions) {
		res.Notes = append(res.Notes, fmt.Sprintf("Generated scaffolds for top %d of %d exported entrypoints; prioritize crossing/state-mutating functions.", len(funcs), countExportedNonTest(pkg.Functions)))
	}
	if len(auditReport.Findings) > 0 {
		res.Notes = append(res.Notes, fmt.Sprintf("Audit detected %d security finding(s) (risk %s, %d/100); negative tests target auth/coin guards.", len(auditReport.Findings), auditReport.RiskGrade, auditReport.RiskScore))
	}

	var unitCases, fileCases []TestCase
	res.UnitTestCode, unitCases = buildUnitTest(&pkg, funcs, auditReport)
	res.FiletestCode, fileCases = buildFiletest(&pkg, funcs)
	res.Cases = append(unitCases, fileCases...)
	return res, nil
}

// FormatMarkdown renders generated test scaffolds, cases, and reference snippets cleanly for chat or CLI.
func FormatMarkdown(r Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Gno Test Suite Generator: %s\n", r.PkgPath)
	if r.Domain != "" || r.Era != "" {
		fmt.Fprintf(&b, "- Domain: `%s` | Era: `%s` | Generated cases: %d\n", r.Domain, r.Era, len(r.Cases))
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "- Note: %s\n", n)
	}
	if len(r.Cases) > 0 {
		b.WriteString("\n## Test Matrix\n")
		for _, c := range r.Cases {
			fmt.Fprintf(&b, "- `%s` (%s -> `%s`): %s\n", c.Name, c.Kind, c.TargetFunc, c.Assertion)
		}
	}
	b.WriteString("\n## Unit Tests (`contract_test.gno`)\n```gno\n")
	b.WriteString(r.UnitTestCode)
	if !strings.HasSuffix(r.UnitTestCode, "\n") {
		b.WriteByte('\n')
	}
	b.WriteString("```\n")

	if r.FiletestCode != "" {
		b.WriteString("\n## Integration Filetest (`contract_filetest.gno`)\n```gno\n")
		b.WriteString(r.FiletestCode)
		if !strings.HasSuffix(r.FiletestCode, "\n") {
			b.WriteByte('\n')
		}
		b.WriteString("```\n")
	}

	if len(r.ReferenceTests) > 0 {
		b.WriteString("\n## Reference Mainnet Tests\n")
		for _, rt := range r.ReferenceTests {
			fmt.Fprintf(&b, "### %s (%s :: %s -> %s)\n", rt.PkgPath, rt.TestFile, rt.TestFunc, rt.TargetSymbol)
			if rt.Snippet != "" {
				b.WriteString("```gno\n")
				b.WriteString(strings.TrimSpace(rt.Snippet))
				b.WriteString("\n```\n")
			}
		}
	}
	return b.String()
}

func collectReferenceTests(ctx context.Context, st store.IndexReader, pkg *model.Package, limit int) []model.TestLink {
	seen := make(map[string]bool)
	var out []model.TestLink
	add := func(links []model.TestLink) {
		for _, l := range links {
			if len(out) >= limit {
				return
			}
			key := l.PkgPath + "|" + l.TestFile + "|" + l.TestFunc + "|" + l.TargetSymbol
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, l)
		}
	}

	// Prioritize tests from the package itself that carry snippets.
	var withSnippet, withoutSnippet []model.TestLink
	for _, l := range pkg.TestLinks {
		if strings.TrimSpace(l.Snippet) != "" {
			withSnippet = append(withSnippet, l)
		} else {
			withoutSnippet = append(withoutSnippet, l)
		}
	}
	add(withSnippet)
	add(withoutSnippet)

	if len(out) >= limit || st == nil {
		return out
	}

	cands, err := st.SearchPackages(ctx, store.PackageFilter{
		Domain: pkg.Domain,
		Kind:   string(pkg.Kind),
		Limit:  8,
	})
	if err != nil {
		return out
	}
	for _, cand := range cands {
		if len(out) >= limit {
			break
		}
		if cand.PkgPath == pkg.PkgPath {
			continue
		}
		b, err := st.GetContractBundle(ctx, cand.PkgPath, false)
		if err != nil || b == nil {
			continue
		}
		for _, l := range b.Package.TestLinks {
			if strings.TrimSpace(l.Snippet) != "" {
				add([]model.TestLink{l})
				break
			}
		}
	}
	return out
}

func countExportedNonTest(funcs []model.FunctionDef) int {
	n := 0
	for _, fn := range funcs {
		if fn.IsExported && !fn.IsTest && !fn.Signals.IsInit {
			n++
		}
	}
	return n
}

func selectTargetFunctions(funcs []model.FunctionDef, limit int) []model.FunctionDef {
	var cand []model.FunctionDef
	for _, fn := range funcs {
		if fn.IsExported && !fn.IsTest && !fn.Signals.IsInit {
			cand = append(cand, fn)
		}
	}
	sort.SliceStable(cand, func(i, j int) bool {
		return funcPriority(cand[i]) > funcPriority(cand[j])
	})
	if len(cand) > limit {
		cand = cand[:limit]
	}
	return cand
}

func funcPriority(fn model.FunctionDef) int {
	score := 0
	if fn.IsCrossing {
		score += 40
	}
	if fn.Signals.MutatesGlobals || fn.Signals.MutatesReceiver {
		score += 20
	}
	if fn.Signals.ChecksCaller || fn.Signals.AssertsOriginCall {
		score += 15
	}
	if fn.Signals.UsesBanker || fn.Signals.ReadsOriginSend || fn.Signals.SendsCoins {
		score += 15
	}
	if len(fn.Signals.PanicMessages) > 0 {
		score += 10
	}
	if fn.Signals.IsRender {
		score += 8
	}
	return score
}

func buildUnitTest(pkg *model.Package, funcs []model.FunctionDef, rep audit.Report) (string, []TestCase) {
	pkgName := pkg.Name
	if pkgName == "" {
		pkgName = path.Base(pkg.PkgPath)
		if pkgName == "" || pkgName == "." || pkgName == "/" {
			pkgName = "contract"
		}
	}

	findingsByFunc := make(map[string][]model.SecurityFinding)
	for _, f := range rep.Findings {
		if f.Function != "" {
			findingsByFunc[f.Function] = append(findingsByFunc[f.Function], f)
		}
	}

	var tests strings.Builder
	var cases []TestCase

	usesTestutils := false
	usesUAssert := false
	usesChain := false
	usesStd := false
	legacyStd := pkg.Era == model.EraLegacyStd

	typeMap := make(map[string]model.TypeDef)
	for _, td := range pkg.Types {
		typeMap[td.Name] = td
	}

	for _, fn := range funcs {
		fnLabel := fn.Name
		if fn.Receiver != "" {
			fnLabel = strings.TrimPrefix(fn.Receiver, "*") + "_" + fn.Name
		}

		// 1. Happy-path or Render smoke test.
		if fn.Signals.IsRender {
			testName := "Test" + fnLabel + "_Render"
			usesUAssert = true
			fmt.Fprintf(&tests, "func %s(t *testing.T) {\n", testName)
			tests.WriteString("\tout := Render(\"\")\n")
			tests.WriteString("\tuassert.True(t, len(out) > 0, \"expected non-empty Render output\")\n")
			tests.WriteString("}\n\n")
			cases = append(cases, TestCase{
				Name:       testName,
				Kind:       "render_smoke",
				TargetFunc: fn.Name,
				Assertion:  "Render(\"\") returns non-empty Markdown output",
			})
			continue
		}

		testName := "Test" + fnLabel + "_HappyPath"
		usesUAssert = true
		sig := "func " + testName + "(t *testing.T)"
		if fn.IsCrossing {
			sig = "func " + testName + "(cur realm, t *testing.T)"
		}
		fmt.Fprintf(&tests, "%s {\n", sig)

		needsAlice := fn.IsCrossing || fn.Signals.ChecksCaller || fn.Signals.AssertsOriginCall || hasParamType(fn, "address")
		if needsAlice {
			usesTestutils = true
			tests.WriteString("\talice := testutils.TestAddress(\"alice\")\n")
		}
		if fn.IsCrossing || fn.Signals.ChecksCaller || fn.Signals.AssertsOriginCall {
			if fn.Signals.ChecksPreviousRealm && !fn.Signals.AssertsOriginCall {
				tests.WriteString("\ttesting.SetRealm(testing.NewCodeRealm(\"gno.land/r/test/caller\"))\n")
			} else {
				tests.WriteString("\ttesting.SetRealm(testing.NewUserRealm(alice))\n")
			}
		}
		if fn.Signals.ReadsOriginSend {
			if legacyStd {
				usesStd = true
				tests.WriteString("\ttesting.SetOriginSend(std.Coins{std.NewCoin(\"ugnot\", 1_000_000)}, nil)\n")
			} else {
				usesChain = true
				tests.WriteString("\ttesting.SetOriginSend(chain.Coins{chain.NewCoin(\"ugnot\", 1_000_000)}, nil)\n")
			}
		}

		callStmt, callUsesTestutils, callUsesChain, callUsesStd := buildCallExpr(fn, typeMap, "alice", legacyStd)
		usesTestutils = usesTestutils || callUsesTestutils
		usesChain = usesChain || callUsesChain
		usesStd = usesStd || callUsesStd

		writeResultCall(&tests, fn, callStmt)
		tests.WriteString("}\n\n")

		kind := "happy_path"
		if fn.IsCrossing {
			kind = "crossing_call"
		}
		cases = append(cases, TestCase{
			Name:       testName,
			Kind:       kind,
			TargetFunc: symbolName(fn),
			Assertion:  "Valid caller/inputs succeed without error or panic",
		})

		// 2. Auth / OriginCaller / Crossing negative test.
		if fn.Signals.ChecksCaller || fn.Signals.AssertsOriginCall || hasFinding(findingsByFunc[fn.Name], "origin_caller_without_assert", "unprotected_crossing_mutation") {
			authTest := "Test" + fnLabel + "_UnauthorizedCaller"
			usesUAssert = true
			usesTestutils = true
			authSig := "func " + authTest + "(t *testing.T)"
			if fn.IsCrossing {
				authSig = "func " + authTest + "(cur realm, t *testing.T)"
			}
			fmt.Fprintf(&tests, "%s {\n", authSig)
			tests.WriteString("\talice := testutils.TestAddress(\"alice\")\n")
			tests.WriteString("\tattacker := testutils.TestAddress(\"attacker\")\n")
			tests.WriteString("\t_ = alice\n")
			if fn.IsCrossing && !fn.Signals.AssertsOriginCall {
				tests.WriteString("\ttesting.SetRealm(testing.NewCodeRealm(\"gno.land/r/untrusted/caller\"))\n")
			} else {
				tests.WriteString("\ttesting.SetRealm(testing.NewUserRealm(attacker))\n")
			}
			panicMsg := firstMatchingPanic(fn.Signals.PanicMessages, "auth", "admin", "owner", "caller", "unauthorized", "permission", "origin")
			_, _, cChain, cStd := buildCallExpr(fn, typeMap, "alice", legacyStd)
			usesChain = usesChain || cChain
			usesStd = usesStd || cStd
			writePanicAssertion(&tests, callStmt, panicMsg, "Verify unauthorized caller is rejected")
			tests.WriteString("}\n\n")

			cases = append(cases, TestCase{
				Name:       authTest,
				Kind:       "auth_panic",
				TargetFunc: symbolName(fn),
				Assertion:  panicAssertionSummary(panicMsg, "Unauthorized caller panics"),
			})
		}

		// 3. Coin / amount guard negative tests.
		if fn.Signals.ReadsOriginSend || hasFinding(findingsByFunc[fn.Name], "unchecked_origin_send") {
			coinTest := "Test" + fnLabel + "_ZeroOrMissingCoins"
			usesUAssert = true
			coinSig := "func " + coinTest + "(t *testing.T)"
			if fn.IsCrossing {
				coinSig = "func " + coinTest + "(cur realm, t *testing.T)"
			}
			fmt.Fprintf(&tests, "%s {\n", coinSig)
			if fn.IsCrossing || fn.Signals.ChecksCaller || hasParamType(fn, "address") {
				usesTestutils = true
				tests.WriteString("\talice := testutils.TestAddress(\"alice\")\n")
				tests.WriteString("\ttesting.SetRealm(testing.NewUserRealm(alice))\n")
			}
			tests.WriteString("\ttesting.SetOriginSend(nil, nil)\n")
			coinPanic := firstMatchingPanic(fn.Signals.PanicMessages, "coin", "ugnot", "amount", "fund", "send", "deposit", "fee", "zero")
			writePanicAssertion(&tests, callStmt, coinPanic, "Verify missing/zero ugnot payment fails closed")
			tests.WriteString("}\n\n")

			cases = append(cases, TestCase{
				Name:       coinTest,
				Kind:       "coin_guard",
				TargetFunc: symbolName(fn),
				Assertion:  panicAssertionSummary(coinPanic, "Zero or missing attached coins is rejected"),
			})
		} else if hasFinding(findingsByFunc[fn.Name], "unvalidated_coin_amount") {
			amtTest := "Test" + fnLabel + "_ZeroAmountEdgeCase"
			usesUAssert = true
			amtSig := "func " + amtTest + "(t *testing.T)"
			if fn.IsCrossing {
				amtSig = "func " + amtTest + "(cur realm, t *testing.T)"
			}
			fmt.Fprintf(&tests, "%s {\n", amtSig)
			if fn.IsCrossing || fn.Signals.ChecksCaller || hasParamType(fn, "address") {
				usesTestutils = true
				tests.WriteString("\talice := testutils.TestAddress(\"alice\")\n")
				tests.WriteString("\ttesting.SetRealm(testing.NewUserRealm(alice))\n")
			}
			zeroCall := strings.ReplaceAll(callStmt, ", 1)", ", 0)")
			zeroCall = strings.ReplaceAll(zeroCall, ", 1,", ", 0,")
			amtPanic := firstMatchingPanic(fn.Signals.PanicMessages, "amount", "zero", "positive", "invalid", "balance")
			writePanicAssertion(&tests, zeroCall, amtPanic, "Verify zero/negative amount boundary is explicitly handled")
			tests.WriteString("}\n\n")

			cases = append(cases, TestCase{
				Name:       amtTest,
				Kind:       "coin_guard",
				TargetFunc: symbolName(fn),
				Assertion:  panicAssertionSummary(amtPanic, "Zero or negative amount boundary check"),
			})
		}

		// 4. Additional concrete panic message guards extracted from the function AST (up to 2).
		emittedPanics := make(map[string]bool)
		if p := firstMatchingPanic(fn.Signals.PanicMessages, "auth", "admin", "owner", "caller", "unauthorized", "permission", "origin"); p != "" {
			emittedPanics[p] = true
		}
		if p := firstMatchingPanic(fn.Signals.PanicMessages, "coin", "ugnot", "amount", "fund", "send", "deposit", "fee", "zero"); p != "" {
			emittedPanics[p] = true
		}
		extra := 0
		for _, msg := range fn.Signals.PanicMessages {
			if msg == "" || emittedPanics[msg] {
				continue
			}
			emittedPanics[msg] = true
			extra++
			if extra > 2 {
				break
			}
			guardTest := fmt.Sprintf("Test%s_PanicGuard_%d", fnLabel, extra)
			usesUAssert = true
			gSig := "func " + guardTest + "(t *testing.T)"
			if fn.IsCrossing {
				gSig = "func " + guardTest + "(cur realm, t *testing.T)"
			}
			fmt.Fprintf(&tests, "%s {\n", gSig)
			if fn.IsCrossing || fn.Signals.ChecksCaller || hasParamType(fn, "address") {
				usesTestutils = true
				tests.WriteString("\talice := testutils.TestAddress(\"alice\")\n")
				tests.WriteString("\ttesting.SetRealm(testing.NewUserRealm(alice))\n")
			}
			writePanicAssertion(&tests, callStmt, msg, "Adjust arguments to trigger this panic path")
			tests.WriteString("}\n\n")

			cases = append(cases, TestCase{
				Name:       guardTest,
				Kind:       "panic_guard",
				TargetFunc: symbolName(fn),
				Assertion:  fmt.Sprintf("Panics with %q under invalid precondition", msg),
			})
		}
	}

	if tests.Len() == 0 {
		usesUAssert = true
		tests.WriteString("func TestPackageSmoke(t *testing.T) {\n\tuassert.True(t, true, \"add assertions for package symbols\")\n}\n")
		cases = append(cases, TestCase{
			Name:       "TestPackageSmoke",
			Kind:       "happy_path",
			TargetFunc: pkg.Name,
			Assertion:  "Smoke test placeholder when no exported functions were detected",
		})
	}

	var hdr strings.Builder
	fmt.Fprintf(&hdr, "package %s\n\nimport (\n", pkgName)
	hdr.WriteString("\t\"testing\"\n")
	if usesChain {
		hdr.WriteString("\t\"chain\"\n")
	}
	if usesStd {
		hdr.WriteString("\t\"std\"\n")
	}
	if usesTestutils || usesUAssert {
		hdr.WriteByte('\n')
	}
	if usesTestutils {
		hdr.WriteString("\t\"gno.land/p/nt/testutils/v0\"\n")
	}
	if usesUAssert {
		hdr.WriteString("\t\"gno.land/p/nt/uassert/v0\"\n")
	}
	hdr.WriteString(")\n\n")
	hdr.WriteString(tests.String())

	return strings.TrimRight(hdr.String(), "\n") + "\n", cases
}

func buildFiletest(pkg *model.Package, funcs []model.FunctionDef) (string, []TestCase) {
	if pkg.Kind != model.KindRealm {
		return "", nil
	}

	var chosen []model.FunctionDef
	var hasRender bool
	var usesSend bool
	for _, fn := range funcs {
		if fn.Receiver != "" {
			continue
		}
		if fn.Signals.IsRender {
			hasRender = true
			continue
		}
		if len(chosen) < 2 {
			chosen = append(chosen, fn)
			if fn.Signals.ReadsOriginSend {
				usesSend = true
			}
		}
	}
	if len(chosen) == 0 && !hasRender {
		return "", nil
	}

	var b strings.Builder
	var cases []TestCase
	b.WriteString("package main\n\n")
	fmt.Fprintf(&b, "// PKGPATH: %s_filetest\n", pkg.PkgPath)
	if usesSend {
		b.WriteString("// SEND: 1000000ugnot\n")
	}
	b.WriteByte('\n')

	pkgAlias := pkg.Name
	if pkgAlias == "" {
		pkgAlias = path.Base(pkg.PkgPath)
	}
	b.WriteString("import (\n")
	fmt.Fprintf(&b, "\t%q\n", pkg.PkgPath)
	b.WriteString(")\n\n")

	typeMap := make(map[string]model.TypeDef)
	for _, td := range pkg.Types {
		typeMap[td.Name] = td
	}

	b.WriteString("func main() {\n")
	for _, fn := range chosen {
		callExpr, _, _, _ := buildCallExpr(fn, typeMap, "address(\"g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5\")", pkg.Era == model.EraLegacyStd)
		qualified := pkgAlias + "." + callExpr
		if len(fn.Results) == 0 {
			fmt.Fprintf(&b, "\t%s\n", qualified)
		} else {
			fmt.Fprintf(&b, "\tprintln(%s)\n", qualified)
		}
		cases = append(cases, TestCase{
			Name:       "filetest::" + fn.Name,
			Kind:       "crossing_call",
			TargetFunc: fn.Name,
			Assertion:  "Filetest executes on-chain realm entrypoint via cross/MsgCall flow",
		})
	}
	if hasRender {
		fmt.Fprintf(&b, "\tprintln(%s.Render(\"\"))\n", pkgAlias)
		cases = append(cases, TestCase{
			Name:       "filetest::Render",
			Kind:       "render_smoke",
			TargetFunc: "Render",
			Assertion:  "Verifies rendered realm state after filetest mutations",
		})
	}
	b.WriteString("}\n\n// Output:\n// (fill expected println output)\n")
	return b.String(), cases
}

func buildCallExpr(fn model.FunctionDef, typeMap map[string]model.TypeDef, addrVar string, legacyStd bool) (expr string, usesTestutils bool, usesChain bool, usesStd bool) {
	var args []string
	if fn.IsCrossing {
		args = append(args, "cross")
	}
	for _, p := range fn.Params {
		if p.Type == "realm" {
			continue
		}
		lit, uTU, uCh, uSt := sampleValueForType(p.Name, p.Type, typeMap, addrVar, legacyStd)
		usesTestutils = usesTestutils || uTU
		usesChain = usesChain || uCh
		usesStd = usesStd || uSt
		args = append(args, lit)
	}

	target := fn.Name
	if fn.Receiver != "" {
		recvType := strings.TrimPrefix(fn.Receiver, "*")
		target = fmt.Sprintf("(%s{}).%s", recvType, fn.Name)
	}
	return fmt.Sprintf("%s(%s)", target, strings.Join(args, ", ")), usesTestutils, usesChain, usesStd
}

func sampleValueForType(name, typ string, typeMap map[string]model.TypeDef, addrVar string, legacyStd bool) (lit string, usesTestutils, usesChain, usesStd bool) {
	t := strings.TrimSpace(typ)
	switch {
	case t == "string":
		if strings.Contains(strings.ToLower(name), "denom") {
			return `"ugnot"`, false, false, false
		}
		return `"example"`, false, false, false
	case t == "bool":
		return "true", false, false, false
	case t == "int" || t == "int64" || t == "int32" || t == "uint" || t == "uint64" || t == "uint32" || t == "uintptr":
		return "1", false, false, false
	case t == "float64" || t == "float32":
		return "1.0", false, false, false
	case t == "byte" || t == "uint8" || t == "rune":
		return "1", false, false, false
	case t == "[]byte":
		return `[]byte("test")`, false, false, false
	case t == "address" || strings.HasSuffix(t, ".Address"):
		return addrVar, false, false, false
	case t == "chain.Coins" || t == "Coins" && !legacyStd:
		return `chain.Coins{chain.NewCoin("ugnot", 1_000_000)}`, false, true, false
	case t == "std.Coins" || (t == "Coins" && legacyStd):
		return `std.Coins{std.NewCoin("ugnot", 1_000_000)}`, false, false, true
	case t == "chain.Coin":
		return `chain.NewCoin("ugnot", 1_000_000)`, false, true, false
	case t == "std.Coin":
		return `std.NewCoin("ugnot", 1_000_000)`, false, false, true
	case strings.HasPrefix(t, "[]"):
		return t + "{}", false, false, false
	case strings.HasPrefix(t, "map["):
		return t + "{}", false, false, false
	default:
		clean := strings.TrimPrefix(t, "*")
		if _, ok := typeMap[clean]; ok {
			if strings.HasPrefix(t, "*") {
				return "&" + clean + "{}", false, false, false
			}
			return clean + "{}", false, false, false
		}
		return "/* " + t + " */", false, false, false
	}
}

func writeResultCall(b *strings.Builder, fn model.FunctionDef, callStmt string) {
	if len(fn.Results) == 0 {
		fmt.Fprintf(b, "\t%s\n", callStmt)
		return
	}
	if len(fn.Results) == 1 {
		if fn.Results[0].Type == "error" {
			fmt.Fprintf(b, "\terr := %s\n", callStmt)
			b.WriteString("\tuassert.NoError(t, err)\n")
			return
		}
		fmt.Fprintf(b, "\tgot := %s\n", callStmt)
		b.WriteString("\t_ = got // TODO: assert expected return value\n")
		return
	}
	if fn.Results[len(fn.Results)-1].Type == "error" {
		var vars []string
		for i := 0; i < len(fn.Results)-1; i++ {
			vars = append(vars, fmt.Sprintf("v%d", i))
		}
		vars = append(vars, "err")
		fmt.Fprintf(b, "\t%s := %s\n", strings.Join(vars, ", "), callStmt)
		for i := 0; i < len(fn.Results)-1; i++ {
			fmt.Fprintf(b, "\t_ = v%d\n", i)
		}
		b.WriteString("\tuassert.NoError(t, err)\n")
		return
	}
	var vars []string
	for i := range fn.Results {
		vars = append(vars, fmt.Sprintf("v%d", i))
	}
	fmt.Fprintf(b, "\t%s := %s\n", strings.Join(vars, ", "), callStmt)
	fmt.Fprintf(b, "\t_, _ = %s\n", vars[0])
}

func writePanicAssertion(b *strings.Builder, callStmt, panicMsg, comment string) {
	if comment != "" {
		fmt.Fprintf(b, "\t// %s\n", comment)
	}
	if panicMsg != "" {
		fmt.Fprintf(b, "\tuassert.PanicsWithMessage(t, %q, func() {\n\t\t%s\n\t})\n", panicMsg, callStmt)
		return
	}
	fmt.Fprintf(b, "\tuassert.PanicsWithMessage(t, \"\", func() { // replace \"\" or switch to uassert.Aborts(t, func() { ... })\n\t\t%s\n\t})\n", callStmt)
}

func hasParamType(fn model.FunctionDef, typ string) bool {
	for _, p := range fn.Params {
		if strings.Contains(p.Type, typ) {
			return true
		}
	}
	return false
}

func hasFinding(findings []model.SecurityFinding, rules ...string) bool {
	for _, f := range findings {
		for _, r := range rules {
			if f.Rule == r {
				return true
			}
		}
	}
	return false
}

func firstMatchingPanic(msgs []string, keywords ...string) string {
	for _, m := range msgs {
		low := strings.ToLower(m)
		for _, kw := range keywords {
			if strings.Contains(low, kw) {
				return m
			}
		}
	}
	return ""
}

func symbolName(fn model.FunctionDef) string {
	if fn.Receiver != "" {
		return strings.TrimPrefix(fn.Receiver, "*") + "." + fn.Name
	}
	return fn.Name
}

func panicAssertionSummary(msg, fallback string) string {
	if msg != "" {
		return fmt.Sprintf("Asserts panic %q", msg)
	}
	return fallback
}
