package classify_test

import (
	"slices"
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/model"
)

func TestClassifyCallGraphCapabilitiesAndSecurity(t *testing.T) {
	src := `package mytoken

import (
	"chain"
	"chain/banker"
	"gno.land/p/nt/grc20/v0"
)

var (
	tok *grc20.Token
	adm *grc20.PrivateLedger
	owner address
)

func onlyOwner(cur realm) {
	if cur.Previous().Address() != owner {
		panic("not owner")
	}
}

func validateAndAuth(cur realm) {
	onlyOwner(cur)
}

func Mint(cur realm, to address, amount int64) {
	validateAndAuth(cur)
	adm.Mint(to, amount)
	chain.Emit("Mint")
}

func Transfer(cur realm, to address, amount int64) {
	_ = banker.OriginSend()
	adm.Transfer(cur.Previous().Address(), to, amount)
}

func BalanceOf(addr address) int64 {
	return tok.BalanceOf(addr)
}

func TotalSupply() int64 {
	return tok.TotalSupply()
}

func Render(path string) string {
	return renderTitle() + path
}

func renderTitle() string {
	return "# MyToken\n"
}
`

	pkg := gnoast.ParsePackage("gno.land/r/demo/mytoken", "mainnet", []model.SourceFile{
		{Filename: "token.gno", Content: src},
	}, nil)
	classify.Package(&pkg)

	if pkg.Domain != "token_fungible" {
		t.Fatalf("expected domain token_fungible, got %s (evidence: %v)", pkg.Domain, pkg.Evidence)
	}
	if pkg.SecurityModel != "previous_realm_acl" {
		t.Fatalf("expected security model previous_realm_acl, got %s", pkg.SecurityModel)
	}
	if !slices.Contains(pkg.Standards, "IGRC20") || !slices.Contains(pkg.Standards, "gnoweb_render") {
		t.Fatalf("expected IGRC20 and gnoweb_render standards, got %v", pkg.Standards)
	}

	byName := map[string]model.FunctionDef{}
	for _, fn := range pkg.Functions {
		byName[fn.Name] = fn
	}

	if byName["onlyOwner"].PrimaryRole != "auth_guard" {
		t.Errorf("expected onlyOwner role auth_guard, got %s", byName["onlyOwner"].PrimaryRole)
	}
	if !slices.Contains(byName["Mint"].Roles, "has_auth_guard") {
		t.Errorf("expected Mint to inherit has_auth_guard via 2-hop call graph, roles=%v", byName["Mint"].Roles)
	}
	if byName["Mint"].PrimaryRole != "token_mint_burn" {
		t.Errorf("expected Mint role token_mint_burn, got %s", byName["Mint"].PrimaryRole)
	}
	if byName["Transfer"].PrimaryRole != "coin_transfer" {
		t.Errorf("expected Transfer role coin_transfer, got %s", byName["Transfer"].PrimaryRole)
	}
	if !slices.Contains(byName["Transfer"].Signals.Capabilities, "reads_origin_send") {
		t.Errorf("expected Transfer capability reads_origin_send, got %v", byName["Transfer"].Signals.Capabilities)
	}
	if byName["BalanceOf"].PrimaryRole != "state_query" {
		t.Errorf("expected BalanceOf role state_query, got %s", byName["BalanceOf"].PrimaryRole)
	}
	if byName["Render"].PrimaryRole != "render_ui" {
		t.Errorf("expected Render role render_ui, got %s", byName["Render"].PrimaryRole)
	}
	if byName["renderTitle"].PrimaryRole != "view_helper" {
		t.Errorf("expected renderTitle role view_helper via Render caller propagation, got %s (callers=%v)",
			byName["renderTitle"].PrimaryRole, byName["renderTitle"].Callers)
	}
}
