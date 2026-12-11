package verify_test

import (
	"context"
	"testing"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/gno/verify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func TestVerifyStaticImportsSymbolsAndFootguns(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	dep := gnoast.ParsePackage("gno.land/p/nt/ufmt/v0", "mainnet", []model.SourceFile{
		{Filename: "ufmt.gno", Content: "package ufmt\nfunc Sprintf(f string, a ...any) string { return f }\n"},
	}, nil)
	classify.Package(&dep)
	if err := st.SavePackages(ctx, []model.Package{dep}); err != nil {
		t.Fatalf("save dep: %v", err)
	}

	// 1. Valid draft
	okRes := verify.Verify(ctx, st, verify.Request{
		PkgPath: "gno.land/r/demo/ok",
		Files: map[string]string{
			"ok.gno": "package ok\nimport \"gno.land/p/nt/ufmt/v0\"\nfunc Hello() string { return ufmt.Sprintf(\"hi\") }\n",
		},
	})
	if !okRes.Valid {
		t.Fatalf("expected valid result, got %+v", okRes)
	}

	// 2. Hallucinated import + hallucinated symbol + footgun
	badRes := verify.Verify(ctx, st, verify.Request{
		PkgPath: "gno.land/r/demo/bad",
		Files: map[string]string{
			"bad.gno": "package bad\nimport (\n\"chain/runtime/unsafe\"\n\"gno.land/p/nt/ufmt/v0\"\n\"gno.land/p/fake/nonexistent\"\n)\nfunc Bad(cur realm) string {\n_ = unsafe.OriginCaller()\nreturn ufmt.DoesNotExist()\n}\n",
		},
	})
	if badRes.Valid {
		t.Fatalf("expected invalid result for hallucinated import/symbol")
	}
	if len(badRes.ImportErrors) != 1 || len(badRes.SymbolErrors) != 1 || len(badRes.SecurityFindings) == 0 {
		t.Fatalf("expected import, symbol, and security errors, got %+v", badRes)
	}
}
