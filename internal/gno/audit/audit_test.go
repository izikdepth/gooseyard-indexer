package audit_test

import (
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/model"
)

func TestAuditDetectsGnoFootgunsAndBuildsAttackSurface(t *testing.T) {
	src := `package vault

import (
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
	"gno.land/r/external/target"
)

var (
	tree  *avl.Tree
	total int64
)

func Deposit(cur realm, amount int64) {
	_ = unsafe.OriginCaller()
	_ = unsafe.OriginSend()
	target.Notify(cross)
	total += amount
}

func ListAll() {
	tree.Iterate("", "", func(k string, v any) bool { return false })
}

func SendPayout(cur realm, to address) {
	b := banker.NewBanker(banker.BankerTypeRealmSend)
	b.SendCoins(runtime.CurrentRealm().Address(), to, nil)
}

func GetTree() *avl.Tree {
	return tree
}
`
	pkg := gnoast.ParsePackage("gno.land/r/demo/vault", "mainnet", []model.SourceFile{
		{Filename: "vault.gno", Content: src},
	}, nil)
	classify.Package(&pkg)
	rep := audit.AnalyzePackage(&pkg)

	rules := map[string]bool{}
	for _, f := range rep.Findings {
		rules[f.Rule] = true
	}

	for _, want := range []string{
		"origin_caller_without_assert",
		"unchecked_origin_send",
		"unvalidated_coin_amount",
		"cross_realm_reentrancy_risk",
		"unbounded_iteration_dos",
		"unchecked_send_coins_error",
		"mutable_global_return",
	} {
		if !rules[want] {
			t.Errorf("expected audit rule %s, got findings: %+v", want, rep.Findings)
		}
	}
	if rep.RiskGrade != "CRITICAL" && rep.RiskGrade != "HIGH" {
		t.Errorf("expected HIGH or CRITICAL risk grade, got %s (%d)", rep.RiskGrade, rep.RiskScore)
	}
	if len(rep.AttackSurface) < 3 {
		t.Errorf("expected attack surface rows, got %+v", rep.AttackSurface)
	}
}
