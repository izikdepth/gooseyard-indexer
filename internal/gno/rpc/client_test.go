package rpc_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gooseyard-indexer/internal/gno/rpc"
)

func TestABCIQueryAndListPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Params struct {
				Path string `json:"path"`
				Data string `json:"data"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		decoded, err := base64.StdEncoding.DecodeString(req.Params.Data)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		var out string
		switch req.Params.Path {
		case "vm/qpaths":
			if string(decoded) == "gno.land/r/" {
				out = "gno.land/r/gnoland/wugnot\ngno.land/r/gnoland/blog\n"
			}
		case "vm/qfile":
			if string(decoded) == "gno.land/r/gnoland/wugnot" {
				out = "gnomod.toml\nwugnot.gno\n"
			} else if string(decoded) == "gno.land/r/gnoland/wugnot/wugnot.gno" {
				out = "package wugnot\n"
			}
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"response": map[string]any{
					"ResponseBase": map[string]any{
						"Error": nil,
						"Data":  base64.StdEncoding.EncodeToString([]byte(out)),
					},
				},
			},
		})
	}))
	defer srv.Close()

	c := rpc.NewClient(srv.URL)
	ctx := context.Background()

	paths, err := c.ListPaths(ctx, "gno.land/r/")
	if err != nil {
		t.Fatalf("ListPaths: %v", err)
	}
	if len(paths) != 2 || paths[0] != "gno.land/r/gnoland/blog" {
		t.Fatalf("unexpected paths: %v", paths)
	}

	files, err := c.ListFiles(ctx, "gno.land/r/gnoland/wugnot")
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("unexpected files: %v", files)
	}

	src, err := c.GetFile(ctx, "gno.land/r/gnoland/wugnot", "wugnot.gno")
	if err != nil {
		t.Fatalf("GetFile: %v", err)
	}
	if !strings.Contains(src, "package wugnot") {
		t.Fatalf("unexpected file content: %q", src)
	}
}
