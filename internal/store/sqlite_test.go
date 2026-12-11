package store_test

import (
	"context"
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func TestStoreHybridSearchLineageAndCallers(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	v0 := gnoast.ParsePackage("gno.land/p/nt/grc20/v0", "mainnet", []model.SourceFile{
		{Filename: "grc20.gno", Content: "package grc20\ntype Token struct{}\nfunc (t *Token) BalanceOf(owner address) int64 { return 0 }\nfunc NewToken(name string) *Token { return nil }\n"},
	}, nil)
	v1 := gnoast.ParsePackage("gno.land/p/nt/grc20/v1", "mainnet", []model.SourceFile{
		{Filename: "grc20.gno", Content: "package grc20\ntype Token struct{}\nfunc (t *Token) BalanceOf(owner address) int64 { return 0 }\nfunc NewToken(name, sym string) *Token { return nil }\nfunc TotalSupply() int64 { return 0 }\n"},
	}, nil)
	realmPkg := gnoast.ParsePackage("gno.land/r/gnoland/wugnot", "mainnet", []model.SourceFile{
		{Filename: "wugnot.gno", Content: "package wugnot\nimport (\n\"chain/runtime/unsafe\"\n\"gno.land/p/nt/grc20/v0\"\n)\nvar tok *grc20.Token\nfunc Deposit(cur realm) {\n_ = unsafe.OriginSend()\n_ = grc20.NewToken(\"WUGNOT\")\n}\nfunc BalanceOf(owner address) int64 { return tok.BalanceOf(owner) }\n"},
	}, nil)

	classify.Package(&v0)
	classify.Package(&v1)
	classify.Package(&realmPkg)
	if err := st.SavePackages(ctx, []model.Package{v0, v1, realmPkg}); err != nil {
		t.Fatalf("save packages: %v", err)
	}

	fns, err := st.SearchFunctions(ctx, store.FunctionFilter{
		Query:        "OriginSend",
		Role:         "coin_transfer",
		CrossingOnly: true,
	})
	if err != nil || len(fns) != 1 || fns[0].Name != "Deposit" {
		t.Fatalf("expected Deposit hybrid match, got %+v (err=%v)", fns, err)
	}

	bundle, err := st.GetContractBundle(ctx, "gno.land/p/nt/grc20/v0", false)
	if err != nil {
		t.Fatalf("get bundle: %v", err)
	}
	if bundle.VersionLineage == nil || bundle.VersionLineage.Canonical != "gno.land/p/nt/grc20/v1" {
		t.Fatalf("expected canonical v1 in lineage, got %+v", bundle.VersionLineage)
	}
	if len(bundle.CallerExamples) == 0 || bundle.CallerExamples[0].CallerPkg != "gno.land/r/gnoland/wugnot" {
		t.Fatalf("expected caller snippet from wugnot, got %+v", bundle.CallerExamples)
	}
}
