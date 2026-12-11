package score_test

import (
	"context"
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func TestRecomputeScoresAndPriorityOrder(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	// High-reliability deployer ("g1trusted") with tests, docs, ACL, and dependents.
	lib := gnoast.ParsePackage("gno.land/p/trusted/avl/v0", "mainnet", []model.SourceFile{
		{Filename: "avl.gno", Content: "// Package avl provides ordered storage.\npackage avl\n// Tree stores keys.\ntype Tree struct{}\n// Set inserts a key.\nfunc (t *Tree) Set(k string) {}\n"},
		{Filename: "avl_test.gno", IsTest: true, Content: "package avl\nimport \"testing\"\nfunc TestSet(t *testing.T) { var tr Tree; tr.Set(\"a\") }\n"},
	}, nil)
	lib.Deployer = "g1trusted"
	classify.Package(&lib)

	realm := gnoast.ParsePackage("gno.land/r/trusted/vault", "mainnet", []model.SourceFile{
		{Filename: "vault.gno", Content: "// Package vault secures coins.\npackage vault\nimport (\n\"chain/runtime\"\n\"gno.land/p/trusted/avl/v0\"\n)\nvar owner address\nvar balances avl.Tree\n// Deposit locks coins.\nfunc Deposit(cur realm) {\nruntime.AssertOriginCall()\nif cur.Previous().Address() != owner { panic(\"unauth\") }\nbalances.Set(\"k\")\n}\n"},
		{Filename: "vault_test.gno", IsTest: true, Content: "package vault\nimport \"testing\"\nfunc TestDeposit(t *testing.T) { Deposit(cross) }\n"},
	}, nil)
	realm.Deployer = "g1trusted"
	classify.Package(&realm)

	// Low-reliability deployer ("g1probe") with a stub/probe package and no tests/docs.
	probe := gnoast.ParsePackage("gno.land/r/g1probe1111111111111111111111111111111111/probe1", "mainnet", []model.SourceFile{
		{Filename: "probe.gno", Content: "package probe1\nfunc Ping(cur realm) {}\n"},
	}, nil)
	probe.Deployer = "g1probe1111111111111111111111111111111111"
	classify.Package(&probe)

	if err := st.SavePackages(ctx, []model.Package{lib, realm, probe}); err != nil {
		t.Fatalf("save: %v", err)
	}

	deployers, err := score.RecomputeAll(ctx, st)
	if err != nil {
		t.Fatalf("RecomputeAll: %v", err)
	}
	if len(deployers) != 2 {
		t.Fatalf("expected 2 deployers, got %d", len(deployers))
	}
	if deployers[0].Deployer != "g1trusted" || deployers[0].PriorityRank != 1 {
		t.Fatalf("expected g1trusted ranked #1, got %+v", deployers[0])
	}
	if deployers[0].ReputationScore <= deployers[1].ReputationScore {
		t.Fatalf("expected g1trusted score (%.2f) > g1probe score (%.2f)",
			deployers[0].ReputationScore, deployers[1].ReputationScore)
	}

	prioMap, err := st.ListDeployerPriorityMap(ctx)
	if err != nil {
		t.Fatalf("ListDeployerPriorityMap: %v", err)
	}
	ordered := score.PrioritizePaths([]string{
		"gno.land/r/g1probe1111111111111111111111111111111111/probe2",
		"gno.land/r/trusted/newapp",
	}, prioMap)
	if ordered[0] != "gno.land/r/trusted/newapp" {
		t.Fatalf("expected trusted namespace prioritized first, got %v", ordered)
	}
}
