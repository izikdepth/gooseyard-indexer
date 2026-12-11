package testgen

import (
	"context"
	"strings"
	"testing"

	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

type stubReader struct {
	bundles map[string]*model.ContextBundle
	search  []model.Package
}

func (s *stubReader) SearchPackages(context.Context, store.PackageFilter) ([]model.Package, error) {
	return s.search, nil
}
func (s *stubReader) SearchFunctions(context.Context, store.FunctionFilter) ([]model.FunctionDef, error) {
	return nil, nil
}
func (s *stubReader) GetContractBundle(_ context.Context, pkgPath string, _ bool) (*model.ContextBundle, error) {
	if b, ok := s.bundles[pkgPath]; ok {
		return b, nil
	}
	return nil, context.DeadlineExceeded
}
func (s *stubReader) GetFunctionDetails(context.Context, string) (*model.FunctionDef, []model.TestLink, []model.CallerSnippet, error) {
	return nil, nil, nil, nil
}
func (s *stubReader) ListDeployers(context.Context, string, int) ([]model.DeployerProfile, error) {
	return nil, nil
}
func (s *stubReader) GetDeployerProfile(context.Context, string) (*model.DeployerProfile, []model.Package, error) {
	return nil, nil, nil
}
func (s *stubReader) Stats(context.Context) (*model.Stats, error) {
	return &model.Stats{}, nil
}

func TestGenerateFromDraftRealm(t *testing.T) {
	src := `package vault

import (
	"chain"
	"chain/runtime"
)

var admin address

func Deposit(cur realm, note string) {
	runtime.AssertOriginCall()
	sent := chain.OriginSend()
	if len(sent) == 0 {
		panic("must send coins")
	}
	if note == "" {
		panic("empty note")
	}
}

func Withdraw(cur realm, amount int64) {
	caller := runtime.OriginCaller()
	if caller != admin {
		panic("unauthorized caller")
	}
}

func Render(path string) string {
	return "# Vault"
}
`
	res, err := Generate(context.Background(), nil, Request{
		PkgPath: "gno.land/r/alice/vault",
		Files: map[string]string{
			"vault.gno": src,
		},
	})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if res.Era != model.EraModernInterrealm {
		t.Fatalf("expected EraModernInterrealm, got %q", res.Era)
	}

	checks := []string{
		"package vault",
		`"gno.land/p/nt/testutils/v0"`,
		`"gno.land/p/nt/uassert/v0"`,
		"func TestDeposit_HappyPath(cur realm, t *testing.T)",
		"Deposit(cross, ",
		"testing.SetOriginSend(",
		"func TestDeposit_ZeroOrMissingCoins(cur realm, t *testing.T)",
		`uassert.PanicsWithMessage(t, "must send coins"`,
		`uassert.PanicsWithMessage(t, "empty note"`,
		"func TestWithdraw_UnauthorizedCaller(cur realm, t *testing.T)",
		`uassert.PanicsWithMessage(t, "unauthorized caller"`,
		"func TestRender_Render(t *testing.T)",
	}
	for _, want := range checks {
		if !strings.Contains(res.UnitTestCode, want) {
			t.Errorf("UnitTestCode missing %q\n--- CODE ---\n%s", want, res.UnitTestCode)
		}
	}

	if !strings.Contains(res.FiletestCode, "// PKGPATH: gno.land/r/alice/vault_filetest") {
		t.Errorf("FiletestCode missing PKGPATH header:\n%s", res.FiletestCode)
	}
	if !strings.Contains(res.FiletestCode, "// SEND: 1000000ugnot") {
		t.Errorf("FiletestCode missing SEND header:\n%s", res.FiletestCode)
	}
	if !strings.Contains(res.FiletestCode, `vault.Render("")`) {
		t.Errorf("FiletestCode missing Render call:\n%s", res.FiletestCode)
	}
}

func TestGenerateFromIndexedPackageAndReferenceTests(t *testing.T) {
	reader := &stubReader{
		bundles: map[string]*model.ContextBundle{
			"gno.land/r/test/token": {
				Package: model.Package{
					PkgPath: "gno.land/r/test/token",
					Network: "gnoland1",
					Kind:    model.KindRealm,
					Name:    "token",
					Era:     model.EraModernInterrealm,
					Domain:  "defi-token",
					Functions: []model.FunctionDef{
						{
							Name:              "Transfer",
							IsExported:        true,
							IsCrossing:        true,
							CallingConvention: "crossing",
							Params: []model.ParamDef{
								{Name: "cur", Type: "realm"},
								{Name: "to", Type: "address"},
								{Name: "amount", Type: "int64"},
							},
							Results: []model.ParamDef{{Type: "error"}},
							Signals: model.ASTSignals{
								ChecksCaller:  true,
								PanicMessages: []string{"insufficient balance"},
							},
						},
					},
				},
			},
			"gno.land/r/gnoland/wugnot": {
				Package: model.Package{
					PkgPath: "gno.land/r/gnoland/wugnot",
					TestLinks: []model.TestLink{
						{
							PkgPath:      "gno.land/r/gnoland/wugnot",
							TestFile:     "wugnot_test.gno",
							TestFunc:     "TestTransfer",
							TargetSymbol: "Transfer",
							Snippet:      `uassert.NoError(t, wugnot.Transfer(cross, bob, 100))`,
						},
					},
				},
			},
		},
		search: []model.Package{
			{PkgPath: "gno.land/r/gnoland/wugnot", Domain: "defi-token", Kind: model.KindRealm},
		},
	}

	res, err := Generate(context.Background(), reader, Request{
		PkgPath: "gno.land/r/test/token",
	})
	if err != nil {
		t.Fatalf("Generate from store failed: %v", err)
	}
	if len(res.ReferenceTests) != 1 || res.ReferenceTests[0].PkgPath != "gno.land/r/gnoland/wugnot" {
		t.Fatalf("expected 1 reference test from sibling package, got %+v", res.ReferenceTests)
	}
	md := FormatMarkdown(res)
	if !strings.Contains(md, "## Reference Mainnet Tests") || !strings.Contains(md, "TestTransfer") {
		t.Errorf("FormatMarkdown missing reference test section:\n%s", md)
	}
}
