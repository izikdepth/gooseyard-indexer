package scheduler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gooseyard-indexer/internal/gno/ingest"
	"gooseyard-indexer/internal/scheduler"
	"gooseyard-indexer/internal/store"
)

func TestScannerRunOnceAndAutoScore(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()

	gqlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"getTransactions": []map[string]any{
					{
						"block_height": 10,
						"index":        0,
						"messages": []map[string]any{
							{
								"typeUrl": "add_package",
								"value": map[string]any{
									"creator": "g1schedulercreator11111111111111111111111",
									"package": map[string]any{
										"name": "vault",
										"path": "gno.land/r/alice/vault",
										"files": []map[string]any{
											{"name": "vault.gno", "body": "package vault\nimport \"chain/runtime\"\nvar owner address\nfunc Ping(cur realm) { if cur.Previous().Address() != owner { panic(\"no\") } }\n"},
										},
									},
								},
							},
						},
					},
				},
			},
		})
	}))
	defer gqlSrv.Close()

	sc := scheduler.New(st, scheduler.Config{
		Interval: 30 * time.Minute,
		Source:   "graphql",
		Endpoint: gqlSrv.URL,
		Network:  "mainnet",
	})

	rec, started := sc.RunOnce(ctx, "manual", ingest.SyncOptions{})
	if !started {
		t.Fatalf("expected scan to start")
	}
	if rec.NewPackages != 1 || rec.TotalDeployers != 1 || rec.ErrorMsg != "" {
		t.Fatalf("unexpected scan record: %+v", rec)
	}

	status := sc.Status()
	if !status.Enabled || status.TotalScans != 1 || status.LastScan == nil {
		t.Fatalf("unexpected scheduler status: %+v", status)
	}
}
