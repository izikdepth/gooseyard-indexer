package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"gooseyard-indexer/internal/api"
	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/mcpserver"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func TestAPIAndConnectedMCP(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	pkg := gnoast.ParsePackage("gno.land/r/gnoland/wugnot", "mainnet", []model.SourceFile{
		{
			Filename: "wugnot.gno",
			Content: `package wugnot
import "chain/banker"
func Deposit(cur realm) { _ = banker.OriginSend() }
func TotalSupply() int64 { return 100 }
`,
		},
	}, nil)
	classify.Package(&pkg)
	if err := st.SavePackages(ctx, []model.Package{pkg}); err != nil {
		t.Fatalf("save: %v", err)
	}

	apiSrv := api.NewServer(st, api.ServerConfig{})
	httpSrv := httptest.NewServer(apiSrv.Handler())
	defer httpSrv.Close()

	// 1. Verify REST /api/v1/stats
	resp, err := http.Get(httpSrv.URL + "/api/v1/stats")
	if err != nil {
		t.Fatalf("GET /api/v1/stats: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var stats model.Stats
	if err := json.NewDecoder(resp.Body).Decode(&stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.TotalPackages != 1 || stats.TotalFunctions != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// 2. Verify api.Client backing mcpserver (for `gooseyard mcp --api ...`)
	apiClient := api.NewClient(httpSrv.URL)
	mcpSrv := mcpserver.NewServer(apiClient)
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0.1"}, nil)
	t1, t2 := mcp.NewInMemoryTransports()

	ss, err := mcpSrv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("mcp server connect: %v", err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcpClient.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("mcp client connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	toolRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "search_gno_functions",
		Arguments: map[string]any{"query": "Deposit", "role": "coin_transfer"},
	})
	if err != nil {
		t.Fatalf("CallTool via API client: %v", err)
	}
	if len(toolRes.Content) == 0 {
		t.Fatalf("expected content from MCP via API client")
	}

	// 3. Verify Streamable HTTP MCP mounted directly at /mcp
	httpMCPClient := mcp.NewClient(&mcp.Implementation{Name: "http-test", Version: "0.1"}, nil)
	httpSession, err := httpMCPClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: httpSrv.URL + "/mcp",
	}, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport connect: %v", err)
	}
	defer func() { _ = httpSession.Close() }()

	bundleRes, err := httpSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_contract_context",
		Arguments: map[string]any{"pkg_path": "gno.land/r/gnoland/wugnot"},
	})
	if err != nil {
		t.Fatalf("CallTool over /mcp HTTP: %v", err)
	}
	if len(bundleRes.Content) == 0 {
		t.Fatalf("expected non-empty bundle over /mcp HTTP")
	}

	// 4. Verify Web UI at / and POST /api/v1/verify
	uiResp, err := http.Get(httpSrv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	uiBytes, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiBytes), "Gooseyard") {
		t.Fatalf("expected HTML dashboard at /, status=%d", uiResp.StatusCode)
	}

	vResp, err := http.Post(httpSrv.URL+"/api/v1/verify", "application/json",
		bytes.NewBufferString(`{"pkg_path":"gno.land/r/demo/check","files":{"a.gno":"package check\nfunc Ok() int { return 1 }\n"}}`))
	if err != nil {
		t.Fatalf("POST /api/v1/verify: %v", err)
	}
	defer func() { _ = vResp.Body.Close() }()
	var vr struct {
		Valid bool `json:"valid"`
	}
	if err := json.NewDecoder(vResp.Body).Decode(&vr); err != nil || !vr.Valid {
		t.Fatalf("expected valid=true from /api/v1/verify, got %+v (err=%v)", vr, err)
	}

	// 5. Verify GET /api/v1/audit and GET /api/v1/testgen + POST format=md
	aResp, err := http.Get(httpSrv.URL + "/api/v1/audit?pkg=gno.land/r/gnoland/wugnot")
	if err != nil {
		t.Fatalf("GET /api/v1/audit: %v", err)
	}
	defer func() { _ = aResp.Body.Close() }()
	if aResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /api/v1/audit, got %d", aResp.StatusCode)
	}
	var auditOut struct {
		RiskGrade string `json:"risk_grade"`
		Findings  []any  `json:"findings"`
	}
	if err := json.NewDecoder(aResp.Body).Decode(&auditOut); err != nil || len(auditOut.Findings) == 0 {
		t.Fatalf("expected security findings from /api/v1/audit, got %+v (err=%v)", auditOut, err)
	}

	tgResp, err := http.Get(httpSrv.URL + "/api/v1/testgen?pkg=gno.land/r/gnoland/wugnot&format=md")
	if err != nil {
		t.Fatalf("GET /api/v1/testgen: %v", err)
	}
	tgBytes, _ := io.ReadAll(tgResp.Body)
	_ = tgResp.Body.Close()
	if tgResp.StatusCode != http.StatusOK || !strings.Contains(string(tgBytes), "TestDeposit") {
		t.Fatalf("expected generated unit tests from /api/v1/testgen, status=%d", tgResp.StatusCode)
	}
}
