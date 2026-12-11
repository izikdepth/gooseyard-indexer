package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/model"
)

const (
	DefaultMainnetGraphQL = "https://indexer.gno.land/graphql/query"
	DefaultTestnetGraphQL = "https://indexer.onyx.testnets.gno.land/graphql/query"
)

// GraphQLOptions configures bulk ingestion from a Gno tx-indexer GraphQL endpoint.
type GraphQLOptions struct {
	Endpoint    string
	Network     string
	Prefixes    []string
	BatchSize   int
	MaxPackages int
	SkipPaths   map[string]struct{}
	OnBatch     func(batch []model.Package) error
	OnProgress  func(done int, pkgPath string)
}

type memPackage struct {
	Name  string    `json:"name"`
	Path  string    `json:"path"`
	Files []RawFile `json:"files"`
}

type gqlTx struct {
	BlockHeight int `json:"block_height"`
	Index       int `json:"index"`
	Messages    []struct {
		TypeUrl string `json:"typeUrl"`
		Value   struct {
			Creator string      `json:"creator"`
			Package *memPackage `json:"package"`
		} `json:"value"`
	} `json:"messages"`
}

// IngestGraphQL paginates through all successful MsgAddPackage transactions and classifies every matching package.
func IngestGraphQL(ctx context.Context, opts GraphQLOptions) ([]model.Package, error) {
	if opts.Endpoint == "" {
		opts.Endpoint = DefaultMainnetGraphQL
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 50
	}
	if opts.Network == "" {
		opts.Network = "mainnet"
	}
	if len(opts.Prefixes) == 0 {
		opts.Prefixes = []string{"gno.land/r/", "gno.land/p/"}
	}

	const query = `
query FetchAddPackages($where: FilterTransaction!, $limit: Int!) {
  getTransactions(where: $where, order: { heightAndIndex: ASC }, limit: $limit) {
    block_height
    index
    messages {
      typeUrl
      value {
        ... on MsgAddPackage {
          creator
          package {
            name
            path
            files {
              name
              body
            }
          }
        }
      }
    }
  }
}`

	httpClient := rpc.NewHTTPClient(45 * time.Second)
	endpoint := strings.TrimRight(opts.Endpoint, "/")

	seenPkg := make(map[string]struct{})
	seenTx := make(map[string]struct{})
	var allPkgs []model.Package
	pending := make([]model.Package, 0, opts.BatchSize)

	minHeight := 0
	drainBlockIdx := -1

	flush := func() error {
		if len(pending) == 0 || opts.OnBatch == nil {
			pending = pending[:0]
			return nil
		}
		if err := opts.OnBatch(pending); err != nil {
			return err
		}
		pending = pending[:0]
		return nil
	}

	for {
		if ctx.Err() != nil {
			return allPkgs, ctx.Err()
		}

		rawTxs, err := fetchRawGraphQLPage(ctx, httpClient, endpoint, query, buildAddPackageWhere(minHeight, drainBlockIdx), opts.BatchSize)
		if err != nil {
			return allPkgs, err
		}
		var txs []gqlTx
		if err := json.Unmarshal(rawTxs, &txs); err != nil {
			return allPkgs, fmt.Errorf("decode txs: %w", err)
		}
		if len(txs) == 0 {
			if drainBlockIdx >= 0 {
				minHeight++
				drainBlockIdx = -1
				continue
			}
			break
		}

		firstH := txs[0].BlockHeight
		lastH := txs[len(txs)-1].BlockHeight
		lastI := txs[len(txs)-1].Index

		for _, tx := range txs {
			txKey := fmt.Sprintf("%d:%d", tx.BlockHeight, tx.Index)
			if _, ok := seenTx[txKey]; ok {
				continue
			}
			seenTx[txKey] = struct{}{}

			for _, msg := range tx.Messages {
				if msg.TypeUrl != "add_package" || msg.Value.Package == nil {
					continue
				}
				mp := msg.Value.Package
				if !hasAnyPrefix(mp.Path, opts.Prefixes) {
					continue
				}
				if _, skip := opts.SkipPaths[mp.Path]; skip {
					continue
				}
				if _, dup := seenPkg[mp.Path]; dup {
					continue
				}
				seenPkg[mp.Path] = struct{}{}

				pkg := BuildPackage(mp.Path, opts.Network, msg.Value.Creator, tx.BlockHeight, mp.Files, nil)
				if pkg.Name == "" && mp.Name != "" {
					pkg.Name = mp.Name
				}

				allPkgs = append(allPkgs, pkg)
				pending = append(pending, pkg)
				if opts.OnProgress != nil {
					opts.OnProgress(len(allPkgs), mp.Path)
				}
				if len(pending) >= opts.BatchSize {
					if err := flush(); err != nil {
						return allPkgs, err
					}
				}
				if opts.MaxPackages > 0 && len(allPkgs) >= opts.MaxPackages {
					if err := flush(); err != nil {
						return allPkgs, err
					}
					return allPkgs, nil
				}
			}
		}

		if len(txs) < opts.BatchSize {
			if drainBlockIdx >= 0 {
				minHeight++
				drainBlockIdx = -1
				continue
			}
			break
		}

		// Avoid _or in GraphQL cursor because tx-indexer ignores mixed block_height/index branches.
		if drainBlockIdx >= 0 {
			drainBlockIdx = lastI
		} else if firstH == lastH {
			minHeight = lastH
			drainBlockIdx = lastI
		} else {
			minHeight = lastH
		}
	}

	if err := flush(); err != nil {
		return allPkgs, err
	}
	return allPkgs, nil
}

func buildAddPackageWhere(minHeight, drainBlockIdx int) map[string]any {
	base := []any{
		map[string]any{"success": map[string]any{"eq": true}},
		map[string]any{"messages": map[string]any{"typeUrl": map[string]any{"eq": "add_package"}}},
	}
	if drainBlockIdx >= 0 {
		base = append(base,
			map[string]any{"block_height": map[string]any{"eq": minHeight}},
			map[string]any{"index": map[string]any{"gt": drainBlockIdx}},
		)
	} else if minHeight > 0 {
		base = append(base,
			map[string]any{"block_height": map[string]any{"gt": minHeight - 1}},
		)
	}
	return map[string]any{"_and": base}
}

type gqlRawResponse struct {
	Data *struct {
		GetTransactions json.RawMessage `json:"getTransactions"`
	} `json:"data"`
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

func fetchRawGraphQLPage(ctx context.Context, httpClient *http.Client, endpoint, query string, where map[string]any, limit int) (json.RawMessage, error) {
	payload, err := json.Marshal(map[string]any{
		"query": query,
		"variables": map[string]any{
			"where": where,
			"limit": limit,
		},
	})
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("graphql status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("graphql status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var parsed gqlRawResponse
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("decode graphql: %w", err)
		}
		if len(parsed.Errors) > 0 {
			return nil, fmt.Errorf("graphql error: %s", parsed.Errors[0].Message)
		}
		if parsed.Data == nil {
			return nil, nil
		}
		return parsed.Data.GetTransactions, nil
	}
	return nil, lastErr
}

// IngestGenesisFile extracts initial vm.m_addpkg packages from a Gno genesis.json file.
func IngestGenesisFile(genesisPath, network string, prefixes []string) ([]model.Package, error) {
	raw, err := os.ReadFile(genesisPath)
	if err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		prefixes = []string{"gno.land/r/", "gno.land/p/"}
	}
	if network == "" {
		network = "mainnet"
	}

	var genesis struct {
		AppState struct {
			Txs []struct {
				Msgs []struct {
					Package *memPackage `json:"package"`
				} `json:"msg"`
			} `json:"txs"`
		} `json:"app_state"`
	}
	if err := json.Unmarshal(raw, &genesis); err != nil {
		return nil, fmt.Errorf("parse genesis json: %w", err)
	}

	var pkgs []model.Package
	for _, tx := range genesis.AppState.Txs {
		for _, m := range tx.Msgs {
			if m.Package == nil || !hasAnyPrefix(m.Package.Path, prefixes) {
				continue
			}
			pkgs = append(pkgs, BuildPackage(m.Package.Path, network, "", 0, m.Package.Files, nil))
		}
	}
	return pkgs, nil
}
