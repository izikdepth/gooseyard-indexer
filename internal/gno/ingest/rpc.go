package ingest

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/model"
)

// RPCOptions configures direct ABCI RPC crawling.
type RPCOptions struct {
	Network     string
	Prefixes    []string
	Concurrency int
	MaxPackages int
	SkipPaths   map[string]struct{}
	PriorityMap map[string]float64
	FetchQDoc   bool
	BatchSize   int
	OnBatch     func(batch []model.Package) error
	OnProgress  func(done, total int, pkgPath string, err error)
}

// CrawlRPC discovers and downloads packages from a Gno ABCI RPC node.
func CrawlRPC(ctx context.Context, client *rpc.Client, opts RPCOptions) ([]model.Package, []error) {
	if len(opts.Prefixes) == 0 {
		opts.Prefixes = []string{"gno.land/r/", "gno.land/p/"}
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 2
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 20
	}
	if opts.Network == "" {
		opts.Network = "mainnet"
	}

	pathSet := make(map[string]struct{})
	var allPaths []string
	for _, prefix := range opts.Prefixes {
		paths, err := client.ListPaths(ctx, prefix)
		if err != nil {
			return nil, []error{fmt.Errorf("discover paths %s: %w", prefix, err)}
		}
		for _, p := range paths {
			if _, skip := opts.SkipPaths[p]; skip {
				continue
			}
			if _, ok := pathSet[p]; !ok {
				pathSet[p] = struct{}{}
				allPaths = append(allPaths, p)
			}
		}
	}

	allPaths = score.PrioritizePaths(allPaths, opts.PriorityMap)
	if opts.MaxPackages > 0 && len(allPaths) > opts.MaxPackages {
		allPaths = allPaths[:opts.MaxPackages]
	}

	total := len(allPaths)
	if total == 0 {
		return nil, nil
	}
	jobs := make(chan string, total)
	for _, p := range allPaths {
		jobs <- p
	}
	close(jobs)

	var (
		mu      sync.Mutex
		pkgs    = make([]model.Package, 0, total)
		pending = make([]model.Package, 0, opts.BatchSize)
		errs    []error
		doneCnt atomic.Int64
		wg      sync.WaitGroup
	)

	flushLocked := func() {
		if len(pending) == 0 || opts.OnBatch == nil {
			pending = pending[:0]
			return
		}
		batch := make([]model.Package, len(pending))
		copy(batch, pending)
		pending = pending[:0]
		mu.Unlock()
		if err := opts.OnBatch(batch); err != nil {
			mu.Lock()
			errs = append(errs, fmt.Errorf("save batch: %w", err))
			return
		}
		mu.Lock()
	}

	workers := min(opts.Concurrency, total)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pkgPath := range jobs {
				if ctx.Err() != nil {
					return
				}
				pkg, err := fetchRPCPackage(ctx, client, opts.Network, pkgPath, opts.FetchQDoc)
				n := int(doneCnt.Add(1))
				mu.Lock()
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %w", pkgPath, err))
				} else {
					pkgs = append(pkgs, pkg)
					pending = append(pending, pkg)
					if len(pending) >= opts.BatchSize {
						flushLocked()
					}
				}
				mu.Unlock()
				if opts.OnProgress != nil {
					opts.OnProgress(n, total, pkgPath, err)
				}
			}
		}()
	}
	wg.Wait()

	mu.Lock()
	flushLocked()
	mu.Unlock()
	return pkgs, errs
}

func fetchRPCPackage(ctx context.Context, client *rpc.Client, network, pkgPath string, fetchQDoc bool) (model.Package, error) {
	filenames, err := client.ListFiles(ctx, pkgPath)
	if err != nil {
		return model.Package{}, err
	}

	rawFiles := make([]RawFile, 0, len(filenames))
	for _, name := range filenames {
		content, err := client.GetFile(ctx, pkgPath, name)
		if err != nil {
			return model.Package{}, err
		}
		rawFiles = append(rawFiles, RawFile{Name: name, Body: content})
	}

	var qdoc *rpc.QDocResponse
	if fetchQDoc {
		qdoc, _ = client.GetDoc(ctx, pkgPath)
	}
	return BuildPackage(pkgPath, network, "", 0, rawFiles, qdoc), nil
}
