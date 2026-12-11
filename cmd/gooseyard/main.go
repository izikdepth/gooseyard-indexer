package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const defaultDBPath = "data/gno-index.db"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "crawl":
		err = runCrawl(ctx, os.Args[2:])
	case "reindex":
		err = runReindex(ctx, os.Args[2:])
	case "score":
		err = runScore(ctx, os.Args[2:])
	case "deployers":
		err = runDeployers(ctx, os.Args[2:])
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "search":
		err = runSearch(ctx, os.Args[2:])
	case "bundle":
		err = runBundle(ctx, os.Args[2:])
	case "audit":
		err = runAudit(ctx, os.Args[2:])
	case "testgen":
		err = runTestgen(ctx, os.Args[2:])
	case "export":
		err = runExport(ctx, os.Args[2:])
	case "stats":
		err = runStats(ctx, os.Args[2:])
	case "mcp":
		err = runMCP(ctx, os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`gooseyard - Gno.land smart-contract indexer, REST API, and MCP server

Usage:
  gooseyard crawl     [--source graphql|rpc|local] [--graphql URL] [--rpc URL] [--network NAME] [--db PATH] [--prefix gno.land/r/,gno.land/p/] [--limit 0] [--refresh] [--genesis FILE] [--local-dir DIR] [--export DIR]
  gooseyard reindex   [--db PATH] [--export DIR]
  gooseyard score     [--db PATH]
  gooseyard deployers [--db PATH] [--tier S|A|B|C|D] [--limit 25]
  gooseyard serve     [--addr 127.0.0.1:1111] [--db PATH] [--scan-interval 30m] [--scan-on-start] [--auto-export DIR] [--graphql URL] [--rpc URL] [--network NAME]
  gooseyard search    [--db PATH] [--type funcs|pkgs] [--query TEXT] [--role ROLE] [--cap CAP] [--conv CONV] [--domain DOMAIN] [--era ERA] [--standard STD] [--sec MODEL] [--deployer ID] [--crossing] [--limit 20]
  gooseyard bundle    [--db PATH] --pkg PKG_PATH [--format md|json] [--files]
  gooseyard audit     [--db PATH] (--pkg PKG_PATH | --dir DIR) [--format md|json]
  gooseyard testgen   [--db PATH] (--pkg PKG_PATH | --dir DIR) [--format md|json|unit|filetest]
  gooseyard export    [--db PATH] [--out data/exports]
  gooseyard stats     [--db PATH]
  gooseyard mcp       [--db PATH | --api http://127.0.0.1:1111]
`)
}
