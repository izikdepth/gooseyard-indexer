package mcpserver_test

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/mcpserver"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func TestMCPServerTools(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	pkg := gnoast.ParsePackage("gno.land/r/demo/counter", "mainnet", []model.SourceFile{
		{
			Filename: "counter.gno",
			Content: `package counter

var count int

func Increment(cur realm) {
	count++
}

func Get() int {
	return count
}
`,
		},
	}, nil)
	classify.Package(&pkg)
	if err := st.SavePackages(ctx, []model.Package{pkg}); err != nil {
		t.Fatalf("save: %v", err)
	}

	srv := mcpserver.NewServer(st)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
	t1, t2 := mcp.NewInMemoryTransports()

	ss, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = ss.Close() }()

	cs, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "search_gno_functions",
		Arguments: map[string]any{"query": "Increment", "crossing_only": true},
	})
	if err != nil {
		t.Fatalf("call search_gno_functions: %v", err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("expected non-empty content")
	}

	ctxRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_contract_context",
		Arguments: map[string]any{"pkg_path": "gno.land/r/demo/counter"},
	})
	if err != nil {
		t.Fatalf("call get_contract_context: %v", err)
	}
	if len(ctxRes.Content) == 0 {
		t.Fatalf("expected non-empty bundle content")
	}

	auditRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "audit_gno_contract",
		Arguments: map[string]any{"pkg_path": "gno.land/r/demo/counter"},
	})
	if err != nil || len(auditRes.Content) == 0 {
		t.Fatalf("call audit_gno_contract failed: err=%v len=%d", err, len(auditRes.Content))
	}

	testgenRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "generate_gno_tests",
		Arguments: map[string]any{"pkg_path": "gno.land/r/demo/counter"},
	})
	if err != nil || len(testgenRes.Content) == 0 {
		t.Fatalf("call generate_gno_tests failed: err=%v len=%d", err, len(testgenRes.Content))
	}
}
