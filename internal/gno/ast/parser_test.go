package ast_test

import (
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/model"
)

func TestParseModernRealmStateInvariantsAndTestLinks(t *testing.T) {
	contractSrc := `// Package token implements an example GRC20 realm.
package token

import (
	"chain"
	"chain/banker"
	"chain/runtime"
	"gno.land/p/nt/avl/v0"
)

const MinDeposit int64 = 1000

var (
	admin    address
	balances avl.Tree
)

func init() {
	admin = runtime.OriginCaller()
}

func assertAdmin(cur realm) {
	if cur.Previous().Address() != admin {
		panic("unauthorized")
	}
}

// Deposit wraps GNOT sent with the transaction.
func Deposit(cur realm) {
	assertAdmin(cur)
	sent := banker.OriginSend()
	if len(sent) > 0 {
		balances.Set(cur.Previous().Address().String(), sent[0].Amount)
		chain.Emit("Deposit")
	}
}

func BalanceOf(owner string) int64 {
	v, ok := balances.Get(owner)
	if !ok {
		return 0
	}
	return v.(int64)
}

func Render(path string) string {
	return formatHeader() + path
}

func formatHeader() string {
	return "# Token\n"
}
`

	testSrc := `package token

import "testing"

func TestDepositAndBalance(t *testing.T) {
	Deposit(cross)
	if got := BalanceOf("g1addr"); got < 0 {
		t.Fatal("unexpected balance")
	}
}
`

	pkg := gnoast.ParsePackage("gno.land/r/demo/token", "mainnet", []model.SourceFile{
		{Filename: "token.gno", Content: contractSrc},
		{Filename: "token_test.gno", IsTest: true, Content: testSrc},
		{Filename: "gnomod.toml", Content: `module = "gno.land/r/demo/token"`},
	}, nil)

	if pkg.Kind != model.KindRealm {
		t.Fatalf("expected realm kind, got %s", pkg.Kind)
	}
	if pkg.Era != model.EraModernInterrealm {
		t.Fatalf("expected modern_interrealm era, got %s", pkg.Era)
	}
	if len(pkg.Values) != 3 {
		t.Fatalf("expected 3 package values (1 const + 2 vars), got %+v", pkg.Values)
	}
	if len(pkg.Functions) != 6 {
		t.Fatalf("expected 6 functions, got %d", len(pkg.Functions))
	}

	byName := map[string]model.FunctionDef{}
	for _, fn := range pkg.Functions {
		byName[fn.Name] = fn
	}

	if byName["Deposit"].CallingConvention != "crossing_tx" {
		t.Errorf("expected Deposit calling convention crossing_tx, got %s", byName["Deposit"].CallingConvention)
	}
	if !byName["Deposit"].Signals.ReadsOriginSend || !byName["Deposit"].Signals.EmitsEvents {
		t.Errorf("expected Deposit OriginSend+event signals, got %+v", byName["Deposit"].Signals)
	}
	if len(byName["Deposit"].Signals.EmittedEvents) != 1 || byName["Deposit"].Signals.EmittedEvents[0] != "Deposit" {
		t.Errorf("expected emitted event Deposit, got %v", byName["Deposit"].Signals.EmittedEvents)
	}
	if !byName["assertAdmin"].Signals.ChecksPreviousRealm || len(byName["assertAdmin"].Signals.PanicMessages) != 1 {
		t.Errorf("expected assertAdmin previous-realm+panic message, got %+v", byName["assertAdmin"].Signals)
	}
	if byName["BalanceOf"].CallingConvention != "readonly_query" {
		t.Errorf("expected BalanceOf calling convention readonly_query, got %s", byName["BalanceOf"].CallingConvention)
	}
	if len(pkg.TestLinks) < 2 {
		t.Errorf("expected test links for Deposit and BalanceOf, got %+v", pkg.TestLinks)
	}
}

func TestCrossCallsExtraction(t *testing.T) {
	src := `package caller_demo

import "gno.land/r/gnoland/wugnot"

func CallDeposit(cur realm) {
	wugnot.Deposit(cross)
}
`
	pkg := gnoast.ParsePackage("gno.land/r/demo/caller_demo", "mainnet", []model.SourceFile{
		{Filename: "demo.gno", Content: src},
	}, nil)

	if len(pkg.CrossCalls) == 0 || pkg.CrossCalls[0].TargetPkg != "gno.land/r/gnoland/wugnot" {
		t.Fatalf("expected cross call snippet to wugnot, got %+v", pkg.CrossCalls)
	}
}
