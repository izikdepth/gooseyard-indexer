package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gooseyard-indexer/internal/api"
	"gooseyard-indexer/internal/export"
	gnoast "gooseyard-indexer/internal/gno/ast"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/classify"
	"gooseyard-indexer/internal/gno/ingest"
	"gooseyard-indexer/internal/gno/rpc"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/gno/testgen"
	"gooseyard-indexer/internal/mcpserver"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

func runCrawl(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("crawl", flag.ExitOnError)
	source := fs.String("source", "graphql", "Ingestion source: graphql (tx-indexer bulk), rpc (abci_query), or local")
	gqlURL := fs.String("graphql", ingest.DefaultMainnetGraphQL, "Gno tx-indexer GraphQL endpoint")
	rpcURL := fs.String("rpc", rpc.DefaultMainnetRPC, "Gno Tendermint2 JSON-RPC endpoint")
	network := fs.String("network", "mainnet", "Logical network label stored in index")
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	prefixes := fs.String("prefix", "gno.land/r/,gno.land/p/", "Comma-separated path prefixes to crawl")
	concurrency := fs.Int("concurrency", 2, "Concurrent package fetch workers (rpc mode)")
	rps := fs.Float64("rps", 4, "Max RPC requests per second across workers (rpc mode)")
	maxRetryWait := fs.Duration("max-retry-wait", 30*time.Second, "Max Retry-After wait before failing fast on HTTP 429")
	fetchQDoc := fs.Bool("qdoc", false, "Also fetch vm/qdoc JSON in addition to AST parsing (rpc mode)")
	genesisFile := fs.String("genesis", "", "Optional genesis.json file to ingest initial packages before crawling")
	localDir := fs.String("local-dir", "", "Local directory of Gno packages (sets --source local if provided)")
	refresh := fs.Bool("refresh", false, "Re-crawl packages already present in the database")
	limit := fs.Int("limit", 0, "Optional max number of packages to crawl (0 = all)")
	exportDir := fs.String("export", "", "Optional directory to export Markdown/JSON bundles after crawling")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	var prefixList []string
	for _, p := range strings.Split(*prefixes, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			prefixList = append(prefixList, trimmed)
		}
	}

	endpoint := *gqlURL
	if *source == "rpc" {
		endpoint = *rpcURL
	}

	res, err := ingest.Sync(ctx, st, ingest.SyncOptions{
		Source:       *source,
		Endpoint:     endpoint,
		Network:      *network,
		Prefixes:     prefixList,
		Concurrency:  *concurrency,
		RPS:          *rps,
		MaxRetryWait: *maxRetryWait,
		FetchQDoc:    *fetchQDoc,
		GenesisFile:  *genesisFile,
		LocalDir:     *localDir,
		Refresh:      *refresh,
		Limit:        *limit,
		OnProgress: func(done, total int, pkgPath string, pErr error) {
			if pErr != nil {
				fmt.Fprintf(os.Stderr, "[%d/%d] ERR %s: %v\n", done, total, pkgPath, pErr)
			} else if total > 0 && (done%25 == 0 || done == total) {
				fmt.Fprintf(os.Stderr, "[%d/%d] indexed %s\n", done, total, pkgPath)
			} else if total == 0 && done%50 == 0 {
				fmt.Fprintf(os.Stderr, "[%d] indexed %s\n", done, pkgPath)
			}
		},
	})
	if err != nil {
		return err
	}

	fmt.Printf("Indexed %d new packages (%d already in db, %d genesis, %d errors) into %s\n",
		res.Indexed, res.SkippedExisting, res.Genesis, len(res.Errors), *dbPath)
	if res.Indexed == 0 && res.SkippedExisting > 0 && !*refresh {
		fmt.Println("All discovered packages are already indexed (pass --refresh to re-crawl).")
	}
	for _, e := range res.Errors {
		fmt.Fprintf(os.Stderr, "warn: %v\n", e)
	}

	if *exportDir != "" {
		n, err := export.ExportAll(ctx, st, *exportDir)
		if err != nil {
			return err
		}
		fmt.Printf("Exported %d bundles to %s\n", n, *exportDir)
	}
	return nil
}

func runReindex(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("reindex", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	exportDir := fs.String("export", "", "Optional directory to export Markdown/JSON bundles after reindexing")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	paths, err := st.ListAllPackagePaths(ctx)
	if err != nil {
		return err
	}

	batch := make([]model.Package, 0, 50)
	reindexed := 0
	for _, p := range paths {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		network, deployer, blockHeight, files, err := st.LoadPackageSources(ctx, p)
		if err != nil {
			return err
		}
		pkg := gnoast.ParsePackage(p, network, files, nil)
		if deployer != "" {
			pkg.Deployer = gnoast.ResolveDeployer(p, pkg.Namespace, pkg.GnoMod, deployer)
		}
		pkg.BlockHeight = blockHeight
		pkg.UpdatedAt = time.Now().UTC()
		classify.Package(&pkg)
		audit.AnalyzePackage(&pkg)
		batch = append(batch, pkg)
		reindexed++
		if len(batch) >= 50 {
			if err := st.SavePackages(ctx, batch); err != nil {
				return err
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := st.SavePackages(ctx, batch); err != nil {
			return err
		}
	}
	deployers, err := score.RecomputeAll(ctx, st)
	if err != nil {
		return err
	}
	fmt.Printf("Reindexed %d packages and scored %d deployers in %s\n", reindexed, len(deployers), *dbPath)
	if *exportDir != "" {
		n, err := export.ExportAll(ctx, st, *exportDir)
		if err != nil {
			return err
		}
		fmt.Printf("Exported %d bundles to %s\n", n, *exportDir)
	}
	return nil
}

func runScore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("score", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	deployers, err := score.RecomputeAll(ctx, st)
	if err != nil {
		return err
	}
	fmt.Printf("Computed reliability scores for %d deployers in %s\n", len(deployers), *dbPath)
	return nil
}

func runDeployers(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("deployers", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	tier := fs.String("tier", "", "Optional tier filter (S, A, B, C, D)")
	limit := fs.Int("limit", 25, "Max deployers to display")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	deployers, err := st.ListDeployers(ctx, *tier, *limit)
	if err != nil {
		return err
	}
	fmt.Printf("%-4s  %-4s  %-6s  %-44s  %-5s  %-5s  %-4s  %s\n",
		"RANK", "TIER", "SCORE", "DEPLOYER", "PKGS", "DEPS", "TEST", "NAMESPACES")
	for _, d := range deployers {
		fmt.Printf("#%-3d  %-4s  %-6.2f  %-44s  %-5d  %-5d  %-4d  %s\n",
			d.PriorityRank, d.Tier, d.ReputationScore, d.Deployer,
			d.PackageCount, d.TotalDependents, d.TestedPackages, strings.Join(d.Namespaces, ","))
	}
	return nil
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:1111", "HTTP listen address")
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	scanInterval := fs.Duration("scan-interval", 30*time.Minute, "Periodic blockchain scan + auto-sort interval (0 disables)")
	scanOnStart := fs.Bool("scan-on-start", false, "Run an immediate blockchain scan + sort when starting serve")
	autoExport := fs.String("auto-export", "", "Optional export directory refreshed after scans with new packages")
	gqlURL := fs.String("graphql", ingest.DefaultMainnetGraphQL, "Default GraphQL indexer endpoint for scans")
	rpcURL := fs.String("rpc", rpc.DefaultMainnetRPC, "Default RPC endpoint for scans")
	network := fs.String("network", "mainnet", "Default logical network label")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	srv := api.NewServer(st, api.ServerConfig{
		DefaultGraphQL: *gqlURL,
		DefaultRPC:     *rpcURL,
		DefaultNetwork: *network,
		ScanInterval:   *scanInterval,
		ScanOnStart:    *scanOnStart,
		ExportDir:      *autoExport,
	})
	fmt.Fprintf(os.Stderr, "gooseyard API + MCP + scheduler listening on http://%s (scan=%s, REST: /api/v1/*, MCP: /mcp)\n",
		*addr, *scanInterval)
	return api.ListenAndServe(ctx, *addr, srv)
}

func runSearch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	searchType := fs.String("type", "funcs", "Search target: funcs or pkgs")
	query := fs.String("query", "", "Full-text search query")
	role := fs.String("role", "", "Function role filter")
	capFlag := fs.String("cap", "", "Function capability filter (e.g. reads_origin_send, mutates_avl)")
	conv := fs.String("conv", "", "Calling convention filter (crossing_tx, readonly_query, gnoweb_render)")
	domain := fs.String("domain", "", "Package domain filter")
	era := fs.String("era", "", "Gno era filter")
	standard := fs.String("standard", "", "Package standard filter (e.g. IGRC20, gnoweb_render)")
	secModel := fs.String("sec", "", "Package security model filter (e.g. previous_realm_acl)")
	deployer := fs.String("deployer", "", "Package deployer address or namespace filter")
	kind := fs.String("kind", "", "Package kind filter (realm or package)")
	crossing := fs.Bool("crossing", false, "Only crossing functions")
	limit := fs.Int("limit", 20, "Max results")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if *searchType == "pkgs" {
		pkgs, err := st.SearchPackages(ctx, store.PackageFilter{
			Query: *query, Kind: *kind, Domain: *domain, Era: *era,
			Standard: *standard, SecurityModel: *secModel, Deployer: *deployer, Limit: *limit,
		})
		if err != nil {
			return err
		}
		for _, p := range pkgs {
			fmt.Printf("[%s %5.1f] %-46s  %-20s  %-18s  %s\n",
				p.DeployerTier, p.PackageScore, p.PkgPath, p.Domain, p.SecurityModel, p.Summary)
		}
		return nil
	}

	fns, err := st.SearchFunctions(ctx, store.FunctionFilter{
		Query: *query, Role: *role, Capability: *capFlag, CallingConvention: *conv,
		Domain: *domain, Era: *era, CrossingOnly: *crossing, Limit: *limit,
	})
	if err != nil {
		return err
	}
	for _, fn := range fns {
		fmt.Printf("[%s %.2f] %s\n  %s\n  evidence: %s\n\n",
			fn.PrimaryRole, fn.RoleConfidence, fn.ID, fn.Signature, strings.Join(fn.Evidence, "; "))
	}
	return nil
}

func runBundle(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("bundle", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	pkgPath := fs.String("pkg", "", "Package path (required)")
	format := fs.String("format", "md", "Output format: md or json")
	includeFiles := fs.Bool("files", false, "Include raw file contents in JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pkgPath == "" {
		return fmt.Errorf("--pkg is required")
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	b, err := st.GetContractBundle(ctx, *pkgPath, *includeFiles)
	if err != nil {
		return err
	}
	if *format == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(b)
	}
	fmt.Print(export.FormatBundleMarkdown(b))
	return nil
}

func runExport(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	outDir := fs.String("out", "data/exports", "Output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	n, err := export.ExportAll(ctx, st, *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("Exported %d package bundles to %s\n", n, *outDir)
	return nil
}

func runStats(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	stats, err := st.Stats(ctx)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(stats)
}

func runMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path (when --api is unset)")
	apiURL := fs.String("api", "", "Connect stdio MCP to a running gooseyard API server (e.g. http://127.0.0.1:1111)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *apiURL != "" {
		c := api.NewClient(*apiURL)
		return mcpserver.RunStdio(ctx, c, c.VerifyCode)
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	return mcpserver.RunStdio(ctx, st)
}

func runAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	pkgPath := fs.String("pkg", "", "Indexed package path or draft pkg_path")
	dir := fs.String("dir", "", "Optional local directory of .gno files to audit")
	format := fs.String("format", "md", "Output format: md or json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	req, st, cleanup, err := preparePkgOrDirRequest(*dbPath, *pkgPath, *dir)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	rep, err := audit.Run(ctx, st, req)
	if err != nil {
		return err
	}
	if strings.EqualFold(*format, "json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	fmt.Print(audit.FormatMarkdown(rep))
	return nil
}

func runTestgen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("testgen", flag.ExitOnError)
	dbPath := fs.String("db", defaultDBPath, "SQLite database path")
	pkgPath := fs.String("pkg", "", "Indexed package path or draft pkg_path")
	dir := fs.String("dir", "", "Optional local directory of .gno files")
	format := fs.String("format", "md", "Output format: md, json, unit, or filetest")
	if err := fs.Parse(args); err != nil {
		return err
	}

	req, st, cleanup, err := preparePkgOrDirRequest(*dbPath, *pkgPath, *dir)
	if err != nil {
		return err
	}
	if cleanup != nil {
		defer cleanup()
	}

	res, err := testgen.Generate(ctx, st, testgen.Request{
		PkgPath: req.PkgPath,
		Files:   req.Files,
	})
	if err != nil {
		return err
	}
	switch strings.ToLower(*format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	case "unit":
		fmt.Print(res.UnitTestCode)
	case "filetest":
		fmt.Print(res.FiletestCode)
	default:
		fmt.Print(testgen.FormatMarkdown(res))
	}
	return nil
}

func preparePkgOrDirRequest(dbPath, pkgPath, dir string) (audit.Request, store.IndexReader, func(), error) {
	req := audit.Request{PkgPath: strings.TrimSpace(pkgPath)}
	if strings.TrimSpace(dir) != "" {
		files, err := readGnoDir(dir)
		if err != nil {
			return audit.Request{}, nil, nil, err
		}
		req.Files = files
		if req.PkgPath == "" {
			req.PkgPath = "gno.land/r/draft/" + filepath.Base(filepath.Clean(dir))
		}
	} else if req.PkgPath == "" {
		return audit.Request{}, nil, nil, fmt.Errorf("--pkg or --dir is required")
	}

	if _, err := os.Stat(dbPath); err == nil {
		st, err := store.Open(dbPath)
		if err != nil {
			return audit.Request{}, nil, nil, err
		}
		return req, st, func() { _ = st.Close() }, nil
	} else if len(req.Files) == 0 {
		return audit.Request{}, nil, nil, fmt.Errorf("database %s not found and --dir was not specified", dbPath)
	}
	return req, nil, nil, nil
}

func readGnoDir(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	files := make(map[string]string)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".gno") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		files[e.Name()] = string(raw)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no .gno files found in %s", dir)
	}
	return files, nil
}
