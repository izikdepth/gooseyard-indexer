package ingest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"gooseyard-indexer/internal/gno/ingest"
)

func TestGraphQLIngestorPagination(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var txs []map[string]any
		switch calls {
		case 1:
			txs = []map[string]any{
				{
					"block_height": 0,
					"index":        0,
					"messages": []map[string]any{
						{
							"typeUrl": "add_package",
							"value": map[string]any{
								"package": map[string]any{
									"name": "ufmt",
									"path": "gno.land/p/nt/ufmt/v0",
									"files": []map[string]any{
										{"name": "ufmt.gno", "body": "package ufmt\nfunc Sprintf(f string, a ...any) string { return f }\n"},
									},
								},
							},
						},
					},
				},
			}
		case 2:
			txs = nil
		case 3:
			txs = []map[string]any{
				{
					"block_height": 100,
					"index":        0,
					"messages": []map[string]any{
						{
							"typeUrl": "add_package",
							"value": map[string]any{
								"package": map[string]any{
									"name": "wugnot",
									"path": "gno.land/r/gnoland/wugnot",
									"files": []map[string]any{
										{"name": "wugnot.gno", "body": "package wugnot\nimport \"chain/banker\"\nfunc Deposit(cur realm) { _ = banker.OriginSend() }\n"},
									},
								},
							},
						},
					},
				},
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"getTransactions": txs},
		})
	}))
	defer srv.Close()

	pkgs, err := ingest.IngestGraphQL(context.Background(), ingest.GraphQLOptions{
		Endpoint:  srv.URL,
		Network:   "mainnet",
		BatchSize: 1,
	})
	if err != nil {
		t.Fatalf("IngestGraphQL: %v", err)
	}
	if len(pkgs) != 2 {
		t.Fatalf("expected 2 packages across pages, got %d", len(pkgs))
	}
	if pkgs[1].PkgPath != "gno.land/r/gnoland/wugnot" {
		t.Fatalf("unexpected second package: %s", pkgs[1].PkgPath)
	}
}
