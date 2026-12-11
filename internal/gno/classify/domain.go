package classify

import (
	"fmt"
	"sort"
	"strings"

	"gooseyard-indexer/internal/model"
)

func classifyDomainAndSecurity(pkg *model.Package) {
	scores := map[string]float64{}
	var evidence []string
	tags := make(map[string]struct{})
	standards := make(map[string]struct{})
	pkgCaps := make(map[string]struct{})

	add := func(domain string, pts float64, reason string) {
		scores[domain] += pts
		if reason != "" {
			evidence = append(evidence, reason)
		}
	}

	lowerPath := strings.ToLower(pkg.PkgPath)
	lowerDoc := strings.ToLower(pkg.Doc)

	// Import signals -> domain + standards
	for _, imp := range pkg.Imports {
		li := strings.ToLower(imp)
		tags[imp] = struct{}{}
		switch {
		case strings.Contains(li, "grc20"):
			add("token_fungible", 3.5, "imports "+imp)
			standards["IGRC20"] = struct{}{}
		case strings.Contains(li, "grc721"):
			add("token_nft", 3.5, "imports "+imp)
			standards["IGRC721"] = struct{}{}
		case strings.Contains(li, "grc1155"):
			add("token_multi", 3.5, "imports "+imp)
			standards["IGRC1155"] = struct{}{}
		case strings.Contains(li, "/dao") || strings.Contains(li, "/gov"):
			add("dao_governance", 3.0, "imports "+imp)
		case strings.Contains(li, "ownable"):
			standards["ownable"] = struct{}{}
		case strings.Contains(li, "pausable"):
			standards["pausable"] = struct{}{}
		case strings.Contains(li, "authz") || strings.Contains(li, "accesscontrol"):
			standards["access_control"] = struct{}{}
		case strings.Contains(li, "/avl"):
			standards["avl_storage"] = struct{}{}
		case strings.Contains(li, "/bptree"):
			standards["bptree_storage"] = struct{}{}
		case strings.Contains(li, "txlink"):
			standards["txlink_ui"] = struct{}{}
		case strings.Contains(li, "banker"):
			standards["banker_payments"] = struct{}{}
		case strings.Contains(li, "testutils") || strings.Contains(li, "uassert") || strings.Contains(li, "urequire") || strings.Contains(li, "/testing"):
			add("stdlib_testing", 2.8, "imports testing library "+imp)
		}
	}

	// Function-level & security-model aggregation
	funcNames := make(map[string]bool, len(pkg.Functions))
	hasRender, hasCrossing, hasPrevRealm, hasOriginCaller := false, false, false, false
	for _, fn := range pkg.Functions {
		funcNames[strings.ToLower(fn.Name)] = true
		if fn.Signals.IsRender {
			hasRender = true
			standards["gnoweb_render"] = struct{}{}
		}
		if fn.IsCrossing {
			hasCrossing = true
			tags["crossing"] = struct{}{}
		}
		if fn.Signals.EmitsEvents {
			standards["chain_events"] = struct{}{}
		}
		if fn.Signals.ChecksPreviousRealm {
			hasPrevRealm = true
		}
		if fn.Signals.ChecksOriginCaller {
			hasOriginCaller = true
		}
		for _, c := range fn.Signals.Capabilities {
			pkgCaps[c] = struct{}{}
		}
	}

	// Security model classification
	switch {
	case standards["ownable"] != struct{}{}:
		pkg.SecurityModel = "ownable_acl"
	case standards["access_control"] != struct{}{}:
		pkg.SecurityModel = "authz_acl"
	case hasPrevRealm && hasOriginCaller:
		pkg.SecurityModel = "mixed_acl"
	case hasPrevRealm:
		pkg.SecurityModel = "previous_realm_acl"
	case hasOriginCaller:
		pkg.SecurityModel = "origin_caller_acl"
	case pkg.Kind == model.KindPackage:
		pkg.SecurityModel = "stateless_library"
	default:
		pkg.SecurityModel = "public_no_auth"
	}

	// Interface satisfaction & structural domain rules
	if hasAll(funcNames, "transfer", "balanceof", "totalsupply") {
		add("token_fungible", 3.0, "implements GRC20 interface")
		standards["IGRC20"] = struct{}{}
	}
	if hasAll(funcNames, "ownerof", "balanceof") && hasAny(funcNames, "tokenuri", "transferfrom", "safetransferfrom") {
		add("token_nft", 3.0, "implements GRC721 interface")
		standards["IGRC721"] = struct{}{}
	}
	if hasAny(funcNames, "propose", "createproposal") && hasAny(funcNames, "vote", "castvote") {
		add("dao_governance", 2.8, "exposes propose + vote lifecycle")
	}
	if hasAny(funcNames, "swap", "addliquidity", "removeliquidity", "createpool") {
		add("defi_swap", 2.8, "exposes AMM/swap liquidity methods")
	}
	if hasAny(funcNames, "stake", "unstake", "delegate", "undelegate", "claimrewards") {
		add("defi_staking", 2.6, "exposes staking/delegation methods")
	}
	if hasAny(funcNames, "createthread", "createreply", "createpost", "newpost", "addcomment") {
		add("social_content", 2.5, "exposes forum/blog/post creation methods")
	}
	if hasAny(funcNames, "register", "resolve", "getuserbyname") && !hasAny(funcNames, "swap", "stake") {
		add("identity_registry", 2.0, "exposes name/registry resolution methods")
	}

	// Path & domain specialization (eliminates generic app_realm / stdlib_utility over-bucketing)
	switch {
	case strings.Contains(lowerPath, "/r/tests/"):
		add("testing_vm", 3.4, "on-chain VM test suite")
	case hasAnySubstring(lowerPath, "/r/sys/", "valoper", "validator", "params", "/sys/rewards"):
		add("system_core", 2.8, "system/validator path pattern")
	case hasAnySubstring(lowerPath, "/gov/", "dao", "treasury", "payroll", "reimbursement"):
		add("dao_governance", 2.4, "governance/treasury path pattern")
	case hasAnySubstring(lowerPath, "auction", "dutchauction", "englishauction"):
		add("defi_auction", 2.8, "auction mechanism pattern")
	case hasAnySubstring(lowerPath, "escrow", "splitter", "vesting", "netting", "invoice"):
		add("defi_escrow", 2.7, "escrow/vesting/settlement pattern")
	case hasAnySubstring(lowerPath, "crowdfund", "launchpad", "faucet", "grants"):
		add("defi_crowdfund", 2.6, "crowdfund/launchpad/distribution pattern")
	case hasAnySubstring(lowerPath, "swap", "dex", "pool", "lending", "loans", "vault", "amm"):
		add("defi_swap", 2.4, "DeFi/AMM/lending/vault path pattern")
	case hasAnySubstring(lowerPath, "chess", "dice", "coinflip", "rps", "connect4", "hangman", "bulls", "eightball", "guess", "game", "arena", "lottery", "raffle", "million"):
		add("gaming_puzzles", 2.7, "on-chain game/puzzle/raffle pattern")
	case hasAnySubstring(lowerPath, "board", "blog", "poll", "forum", "guestbook", "linktree", "social", "vouch", "reactions", "notes"):
		add("social_content", 2.4, "social/boards/content path pattern")
	case hasAnySubstring(lowerPath, "user", "name", "profile", "namereg", "badge"):
		add("identity_registry", 2.2, "identity/profile path pattern")
	case strings.HasSuffix(lowerPath, "demo") || strings.Contains(lowerPath, "demo/v"):
		add("showcase_demo", 2.3, "interactive demo realm")
	}

	if pkg.Kind == model.KindPackage {
		switch {
		case hasAnySubstring(lowerPath, "avl", "tree", "bptree", "seqid", "list", "heap", "bitset", "fifo", "bidimap", "flatmap", "disjointset", "addrset", "groups", "trie"):
			add("stdlib_data_structures", 2.8, "data-structure library")
		case hasAnySubstring(lowerPath, "txlink", "helplink", "realmpath", "mux", "router", "pager", "urlfilter"):
			add("stdlib_routing", 2.8, "URL/txlink routing & pagination library")
		case hasAnySubstring(lowerPath, "md", "markdown", "mdtable", "mdform", "svg", "art3d", "canvas", "table", "piechart", "kit/ui"):
			add("stdlib_ui_markdown", 2.7, "markdown/UI rendering library")
		case hasAnySubstring(lowerPath, "ufmt", "json", "cford32", "b58", "base32", "csv", "diff"):
			add("stdlib_encoding", 2.6, "encoding/formatting/serialization library")
		case hasAnySubstring(lowerPath, "panictoerr", "combinederr", "errors"):
			add("stdlib_error_handling", 2.7, "error handling library")
		case hasAnySubstring(lowerPath, "uassert", "urequire", "testutils", "expect"):
			add("stdlib_testing", 2.8, "testing/assertion library")
		case hasAnySubstring(lowerPath, "math", "uint256", "int256", "crypto", "merkle", "murmur", "crc32", "fraction", "twap", "curve"):
			add("stdlib_math_crypto", 2.7, "math/crypto/fixed-point library")
		case hasAnySubstring(lowerPath, "ownable", "pausable", "access", "authz", "once"):
			add("stdlib_access_control", 2.7, "access-control/lifecycle guard library")
		default:
			add("stdlib_utility", 1.2, "pure /p/ helper package")
		}
	} else {
		if strings.Contains(lowerDoc, "token") || strings.Contains(lowerDoc, "grc20") {
			add("token_fungible", 1.0, "doc mentions token")
		}
		if hasRender && !hasCrossing && len(scores) == 0 {
			add("showcase_demo", 1.1, "read-only gnoweb render realm")
		}
		if len(scores) == 0 {
			add("app_realm", 1.0, "general stateful realm")
		}
	}

	bestDomain, secondDomain, bestScore, totalScore := rankDomains(scores, pkg.Kind)
	conf := 0.5
	if totalScore > 0 {
		conf = bestScore / (bestScore + 1.5)
		if totalScore > bestScore {
			conf = (bestScore / totalScore) * (bestScore / (bestScore + 1.0))
		}
	}
	if conf > 0.99 {
		conf = 0.99
	}

	pkg.Domain = bestDomain
	pkg.SubDomain = secondDomain
	pkg.DomainConfidence = round2(conf)
	pkg.Standards = sortedKeys(standards)
	pkg.Capabilities = sortedKeys(pkgCaps)
	pkg.Evidence = uniqueSlice(evidence)

	tags[bestDomain] = struct{}{}
	if secondDomain != "" {
		tags[secondDomain] = struct{}{}
	}
	tags[string(pkg.Era)] = struct{}{}
	tags[pkg.SecurityModel] = struct{}{}
	for st := range standards {
		tags[st] = struct{}{}
	}
	pkg.Tags = sortedKeys(tags)
}

func rankDomains(scores map[string]float64, kind model.PackageKind) (best, second string, bestScore, total float64) {
	best = "app_realm"
	if kind == model.KindPackage {
		best = "stdlib_utility"
	}
	type pair struct {
		d string
		s float64
	}
	var ranked []pair
	for d, s := range scores {
		total += s
		ranked = append(ranked, pair{d, s})
	}
	if len(ranked) == 0 {
		return best, "", 0, 0
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].s == ranked[j].s {
			return ranked[i].d < ranked[j].d
		}
		return ranked[i].s > ranked[j].s
	})
	best = ranked[0].d
	bestScore = ranked[0].s
	if len(ranked) > 1 && ranked[1].s >= 1.5 {
		second = ranked[1].d
	}
	return best, second, bestScore, total
}

func buildPackageSummary(pkg *model.Package) string {
	exported, crossing := 0, 0
	for _, fn := range pkg.Functions {
		if fn.IsExported {
			exported++
		}
		if fn.IsCrossing {
			crossing++
		}
	}
	domainLabel := pkg.Domain
	if pkg.SubDomain != "" {
		domainLabel += "/" + pkg.SubDomain
	}
	summary := fmt.Sprintf("%s (%s, %s, era=%s, sec=%s): %d exported (%d crossing), %d vars/consts, %d types",
		pkg.PkgPath, pkg.Kind, domainLabel, pkg.Era, pkg.SecurityModel, exported, crossing, len(pkg.Values), len(pkg.Types))
	if len(pkg.Standards) > 0 {
		summary += " | std=" + strings.Join(pkg.Standards, ",")
	}
	if pkg.Doc != "" {
		doc := strings.ReplaceAll(strings.TrimSpace(pkg.Doc), "\n", " ")
		if len(doc) > 180 {
			doc = doc[:180] + "..."
		}
		summary += " | " + doc
	}
	return summary
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasAnySubstring(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasAll(set map[string]bool, keys ...string) bool {
	for _, k := range keys {
		if !set[k] {
			return false
		}
	}
	return true
}

func hasAny(set map[string]bool, keys ...string) bool {
	for _, k := range keys {
		if set[k] {
			return true
		}
	}
	return false
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func uniqueAppend(slice []string, val string) []string {
	if !containsStr(slice, val) {
		return append(slice, val)
	}
	return slice
}

func uniqueSlice(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok && s != "" {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func round2(v float64) float64 {
	return float64(int(v*100+0.5)) / 100
}
