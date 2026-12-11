package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/store"
)

const msgCallCursorKey = "msg_call_last_height"

type msgCallTx struct {
	BlockHeight int `json:"block_height"`
	Index       int `json:"index"`
	Messages    []struct {
		TypeUrl string `json:"typeUrl"`
		Value   struct {
			PkgPath string `json:"pkg_path"`
			Func    string `json:"func"`
			Caller  string `json:"caller"`
		} `json:"value"`
	} `json:"messages"`
}

// SyncMsgCallMetrics pulls incremental MsgCall (typeUrl="exec") traffic from tx-indexer GraphQL
// and updates package/function execution counts in SQLite.
func SyncMsgCallMetrics(ctx context.Context, st *store.Store, endpoint string, maxPages int) (int, error) {
	if endpoint == "" {
		endpoint = DefaultMainnetGraphQL
	}
	if maxPages <= 0 {
		maxPages = 20 // cap per scan so huge chains sync cleanly without stalling
	}

	lastStr, _ := st.GetMeta(ctx, msgCallCursorKey)
	minHeight := 0
	if lastStr != "" {
		if v, err := strconv.Atoi(lastStr); err == nil && v > 0 {
			minHeight = v + 1
		}
	}

	const query = `
query FetchMsgCalls($where: FilterTransaction!, $limit: Int!) {
  getTransactions(where: $where, order: { heightAndIndex: ASC }, limit: $limit) {
    block_height
    index
    messages {
      typeUrl
      value {
        ... on MsgCall {
          pkg_path
          func
          caller
        }
      }
    }
  }
}`

	httpClient := rpc.NewHTTPClient(30 * time.Second)
	endpoint = strings.TrimRight(endpoint, "/")

	type pkgAccum struct {
		calls   int
		callers map[string]struct{}
	}
	pkgMap := make(map[string]*pkgAccum)
	fnCounts := make(map[string]int)
	seenTx := make(map[string]struct{})

	const pageSize = 200
	drainBlockIdx := -1
	highestBlock := minHeight - 1
	totalCalls := 0

	for page := 0; page < maxPages; page++ {
		if ctx.Err() != nil {
			break
		}
		where := buildExecWhere(minHeight, drainBlockIdx)
		rawTxs, err := fetchRawGraphQLPage(ctx, httpClient, endpoint, query, where, pageSize)
		if err != nil {
			return totalCalls, err
		}
		var txs []msgCallTx
		if err := json.Unmarshal(rawTxs, &txs); err != nil {
			return totalCalls, fmt.Errorf("decode msgcalls: %w", err)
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
		if lastH > highestBlock {
			highestBlock = lastH
		}

		for _, tx := range txs {
			txKey := fmt.Sprintf("%d:%d", tx.BlockHeight, tx.Index)
			if _, ok := seenTx[txKey]; ok {
				continue
			}
			seenTx[txKey] = struct{}{}

			for _, msg := range tx.Messages {
				if msg.TypeUrl != "exec" || msg.Value.PkgPath == "" {
					continue
				}
				acc, ok := pkgMap[msg.Value.PkgPath]
				if !ok {
					acc = &pkgAccum{callers: make(map[string]struct{})}
					pkgMap[msg.Value.PkgPath] = acc
				}
				acc.calls++
				if msg.Value.Caller != "" {
					acc.callers[msg.Value.Caller] = struct{}{}
				}
				if msg.Value.Func != "" {
					fnCounts[msg.Value.PkgPath+"#"+msg.Value.Func]++
				}
				totalCalls++
			}
		}

		if len(txs) < pageSize {
			if drainBlockIdx >= 0 {
				minHeight++
				drainBlockIdx = -1
				continue
			}
			break
		}
		if drainBlockIdx >= 0 {
			drainBlockIdx = lastI
		} else if firstH == lastH {
			minHeight = lastH
			drainBlockIdx = lastI
		} else {
			minHeight = lastH
		}
	}

	if totalCalls > 0 {
		stats := make([]store.MsgCallStat, 0, len(pkgMap))
		for p, acc := range pkgMap {
			stats = append(stats, store.MsgCallStat{
				PkgPath:       p,
				TotalCalls:    acc.calls,
				UniqueCallers: len(acc.callers),
			})
		}
		if err := st.ApplyMsgCallMetrics(ctx, stats, fnCounts); err != nil {
			return totalCalls, err
		}
	}
	if highestBlock >= minHeight {
		_ = st.SetMeta(ctx, msgCallCursorKey, strconv.Itoa(highestBlock))
	}
	return totalCalls, nil
}

func buildExecWhere(minHeight, drainBlockIdx int) map[string]any {
	base := []any{
		map[string]any{"success": map[string]any{"eq": true}},
		map[string]any{"messages": map[string]any{"typeUrl": map[string]any{"eq": "exec"}}},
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
