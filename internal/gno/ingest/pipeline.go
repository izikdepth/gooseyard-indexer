package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// RawFile holds an unparsed filename and body from any ingestion source.
type RawFile struct {
	Name string `json:"name"`
	Body string `json:"body"`
}

// BuildPackage hashes, parses, classifies, and security-audits raw files into a ready-to-store Package.
func BuildPackage(pkgPath, network, explicitCreator string, blockHeight int, rawFiles []RawFile, qdoc *rpc.QDocResponse) model.Package {
	files := make([]model.SourceFile, 0, len(rawFiles))
	for _, rf := range rawFiles {
		sum := sha256.Sum256([]byte(rf.Body))
		files = append(files, model.SourceFile{
			Filename: rf.Name,
			IsTest:   isTestFilename(rf.Name),
			Content:  rf.Body,
			SHA256:   hex.EncodeToString(sum[:]),
		})
	}
	pkg := gnoast.ParsePackage(pkgPath, network, files, qdoc)
	pkg.BlockHeight = blockHeight
	if explicitCreator != "" {
		pkg.Deployer = gnoast.ResolveDeployer(pkgPath, pkg.Namespace, pkg.GnoMod, explicitCreator)
	}
	pkg.UpdatedAt = time.Now().UTC()
	classify.Package(&pkg)
	audit.AnalyzePackage(&pkg)
	return pkg
}

// SyncOptions configures a unified crawl/ingest run into a store.Store.
type SyncOptions struct {
	Source       string // "graphql" (default), "rpc", or "local"
	Endpoint     string
	Network      string
	Prefixes     []string
	Concurrency  int
	RPS          float64
	MaxRetryWait time.Duration
	FetchQDoc    bool
	GenesisFile  string
	LocalDir     string
	Refresh      bool
	Limit        int
	OnProgress   func(done, total int, pkgPath string, err error)
}

// SyncResult summarizes an ingestion run.
type SyncResult struct {
	Indexed         int
	SkippedExisting int
	Genesis         int
	MsgCallsSynced  int
	Errors          []error
}

// Sync runs the selected ingestion source (and optional genesis file) and saves batches into st.
func Sync(ctx context.Context, st *store.Store, opts SyncOptions) (SyncResult, error) {
	if opts.LocalDir != "" {
		opts.Source = "local"
	}
	if opts.Source == "" {
		opts.Source = "graphql"
	}
	if opts.Network == "" {
		opts.Network = "mainnet"
	}
	if len(opts.Prefixes) == 0 {
		opts.Prefixes = []string{"gno.land/r/", "gno.land/p/"}
	}

	var res SyncResult
	if opts.GenesisFile != "" {
		gPkgs, err := IngestGenesisFile(opts.GenesisFile, opts.Network, opts.Prefixes)
		if err != nil {
			return res, err
		}
		if len(gPkgs) > 0 {
			if err := st.SavePackages(ctx, gPkgs); err != nil {
				return res, err
			}
		}
		res.Genesis = len(gPkgs)
	}

	var skipPaths map[string]struct{}
	if !opts.Refresh {
		var err error
		skipPaths, err = st.ListIndexedPaths(ctx)
		if err != nil {
			return res, err
		}
		res.SkippedExisting = len(skipPaths)
	}

	saveBatch := func(batch []model.Package) error {
		return st.SavePackages(ctx, batch)
	}

	switch opts.Source {
	case "local":
		if opts.LocalDir == "" {
			return res, fmt.Errorf("local_dir is required for local ingestion")
		}
		pkgs, err := CrawlLocalDir(ctx, opts.LocalDir, opts.Network)
		if err != nil {
			return res, err
		}
		if len(pkgs) > 0 {
			if err := st.SavePackages(ctx, pkgs); err != nil {
				return res, err
			}
		}
		res.Indexed = len(pkgs)

	case "graphql":
		ep := opts.Endpoint
		if ep == "" {
			ep = DefaultMainnetGraphQL
		}
		pkgs, err := IngestGraphQL(ctx, GraphQLOptions{
			Endpoint:    ep,
			Network:     opts.Network,
			Prefixes:    opts.Prefixes,
			BatchSize:   50,
			MaxPackages: opts.Limit,
			SkipPaths:   skipPaths,
			OnBatch:     saveBatch,
			OnProgress: func(done int, pkgPath string) {
				if opts.OnProgress != nil {
					opts.OnProgress(done, 0, pkgPath, nil)
				}
			},
		})
		res.Indexed = len(pkgs)
		if err != nil {
			return res, err
		}
		if n, mErr := SyncMsgCallMetrics(ctx, st, ep, 15); mErr == nil {
			res.MsgCallsSynced = n
		}

	case "rpc":
		ep := opts.Endpoint
		if ep == "" {
			ep = rpc.DefaultMainnetRPC
		}
		client := rpc.NewClient(ep)
		if opts.RPS > 0 {
			client.SetRateLimit(opts.RPS)
		}
		if opts.MaxRetryWait > 0 {
			client.SetMaxRetryWait(opts.MaxRetryWait)
		}
		prioMap, _ := st.ListDeployerPriorityMap(ctx)
		pkgs, errs := CrawlRPC(ctx, client, RPCOptions{
			Network:     opts.Network,
			Prefixes:    opts.Prefixes,
			Concurrency: opts.Concurrency,
			MaxPackages: opts.Limit,
			SkipPaths:   skipPaths,
			PriorityMap: prioMap,
			FetchQDoc:   opts.FetchQDoc,
			BatchSize:   20,
			OnBatch:     saveBatch,
			OnProgress:  opts.OnProgress,
		})
		res.Indexed = len(pkgs)
		res.Errors = errs

	default:
		return res, fmt.Errorf("unknown source %q (use graphql, rpc, or local)", opts.Source)
	}

	if res.Indexed > 0 || res.Genesis > 0 || res.MsgCallsSynced > 0 {
		if _, err := score.RecomputeAll(ctx, st); err != nil {
			return res, fmt.Errorf("recompute scores: %w", err)
		}
	}
	return res, nil
}

func isTestFilename(name string) bool {
	return strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno")
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
