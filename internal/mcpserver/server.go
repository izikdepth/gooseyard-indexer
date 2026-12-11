package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"gooseyard-indexer/internal/export"
	"gooseyard-indexer/internal/gno/audit"
	"gooseyard-indexer/internal/gno/testgen"
	"gooseyard-indexer/internal/gno/verify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// Verifier optionally validates draft Gno code against the index and `gno test`.
type Verifier func(ctx context.Context, req verify.Request) (verify.Result, error)

// NewServer constructs an MCP server exposing Gno smart-contract search, blueprints, deployers, and code verification.
func NewServer(st store.IndexReader, verifier ...Verifier) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    "gooseyard-gno-indexer",
		Version: "0.4.0",
	}, nil)

	registerSearchFunctions(s, st)
	registerSearchPackages(s, st)
	registerGetContractContext(s, st)
	registerGetFunctionDetails(s, st)
	registerAuditContract(s, st)
	registerGenerateTests(s, st)
	registerListDeployers(s, st)
	registerGetDeployerProfile(s, st)
	registerTaxonomy(s, st)

	var fn Verifier
	if len(verifier) > 0 && verifier[0] != nil {
		fn = verifier[0]
	} else if concrete, ok := st.(*store.Store); ok {
		fn = func(ctx context.Context, req verify.Request) (verify.Result, error) {
			return verify.Verify(ctx, concrete, req), nil
		}
	}
	if fn != nil {
		registerVerifyCode(s, fn)
	}
	return s
}

// RunStdio runs the MCP server over stdin/stdout until ctx is canceled or EOF.
func RunStdio(ctx context.Context, st store.IndexReader, verifier ...Verifier) error {
	return NewServer(st, verifier...).Run(ctx, &mcp.StdioTransport{})
}

type searchFunctionsIn struct {
	Query             string `json:"query,omitempty" jsonschema:"Hybrid semantic + full-text query (e.g. 'vesting schedule cliff', 'OriginSend', 'auth guard')"`
	Role              string `json:"role,omitempty" jsonschema:"Filter by role: auth_guard, coin_transfer, token_mint_burn, cross_realm_call, state_mutation, storage_crud, state_query, render_ui, view_helper, init_setup, event_emit, codec_parse, math_calc, helper_pure"`
	Capability        string `json:"capability,omitempty" jsonschema:"Filter by mechanical capability: checks_previous_realm, checks_origin_caller, asserts_origin_call, reads_origin_send, sends_coins, mutates_avl, reads_avl, emits_chain_event, cross_realm_tx, panics_with_guard, formats_markdown, parses_route"`
	CallingConvention string `json:"calling_convention,omitempty" jsonschema:"Filter by invocation pattern: crossing_tx, readonly_query, gnoweb_render, exported_method, lifecycle_init, internal_helper"`
	Domain            string `json:"domain,omitempty" jsonschema:"Filter by domain"`
	Era               string `json:"era,omitempty" jsonschema:"Filter by Gno syntax era: modern_interrealm, legacy_std, pure_library"`
	CrossingOnly      bool   `json:"crossing_only,omitempty" jsonschema:"If true, return only crossing entrypoints (cur realm)"`
	ExportedOnly      bool   `json:"exported_only,omitempty" jsonschema:"If true, return only exported functions/methods"`
	Limit             int    `json:"limit,omitempty" jsonschema:"Maximum results (default 20, max 100)"`
}

type searchFunctionsOut struct {
	Functions []model.FunctionDef `json:"functions"`
}

func registerSearchFunctions(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "search_gno_functions",
		Description: "Hybrid semantic + BM25 search over indexed Gno smart-contract functions and methods, ranked by relevance and reliability.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in searchFunctionsIn) (*mcp.CallToolResult, searchFunctionsOut, error) {
		if in.Limit <= 0 {
			in.Limit = 20
		}
		fns, err := st.SearchFunctions(ctx, store.FunctionFilter{
			Query:             in.Query,
			Role:              in.Role,
			Capability:        in.Capability,
			CallingConvention: in.CallingConvention,
			Domain:            in.Domain,
			Era:               in.Era,
			CrossingOnly:      in.CrossingOnly,
			ExportedOnly:      in.ExportedOnly,
			Limit:             in.Limit,
		})
		if err != nil {
			return nil, searchFunctionsOut{}, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Found %d functions:\n\n", len(fns))
		for _, fn := range fns {
			fmt.Fprintf(&sb, "- **%s** (`%s` | `%s`, confidence %.2f)\n  - Signature: `%s`\n  - ID: `%s`\n",
				fn.Name, fn.PrimaryRole, fn.CallingConvention, fn.RoleConfidence, fn.Signature, fn.ID)
			if len(fn.Signals.SecurityWarnings) > 0 {
				fmt.Fprintf(&sb, "  - Footgun Warnings: `%s`\n", strings.Join(fn.Signals.SecurityWarnings, "`, `"))
			}
			if len(fn.Signals.Capabilities) > 0 {
				fmt.Fprintf(&sb, "  - Capabilities: %s\n", strings.Join(fn.Signals.Capabilities, ", "))
			}
			if len(fn.Signals.PanicMessages) > 0 {
				fmt.Fprintf(&sb, "  - Guards: `%s`\n", strings.Join(fn.Signals.PanicMessages, "`, `"))
			}
		}
		compact := make([]model.FunctionDef, len(fns))
		for i, fn := range fns {
			fn.Body = ""
			compact[i] = fn
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, searchFunctionsOut{Functions: compact}, nil
	})
}

type searchPackagesIn struct {
	Query         string  `json:"query,omitempty" jsonschema:"Hybrid semantic + full-text query across package paths, docs, imports, standards, and summaries"`
	Kind          string  `json:"kind,omitempty" jsonschema:"Filter by kind: realm (/r/) or package (/p/)"`
	Domain        string  `json:"domain,omitempty" jsonschema:"Filter by domain or sub-domain"`
	Era           string  `json:"era,omitempty" jsonschema:"Filter by era (modern_interrealm, legacy_std, pure_library)"`
	Standard      string  `json:"standard,omitempty" jsonschema:"Filter by standard/pattern: IGRC20, IGRC721, IGRC1155, gnoweb_render, avl_storage, ownable, pausable, txlink_ui, banker_payments"`
	SecurityModel string  `json:"security_model,omitempty" jsonschema:"Filter by ACL model: previous_realm_acl, origin_caller_acl, ownable_acl, authz_acl, mixed_acl, public_no_auth, stateless_library"`
	Deployer      string  `json:"deployer,omitempty" jsonschema:"Filter by deployer address or namespace"`
	MinScore      float64 `json:"min_score,omitempty" jsonschema:"Minimum package reliability score (0-100)"`
	Limit         int     `json:"limit,omitempty" jsonschema:"Maximum results (default 20, max 100)"`
}

type searchPackagesOut struct {
	Packages []model.Package `json:"packages"`
}

func registerSearchPackages(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "search_gno_packages",
		Description: "Hybrid semantic + BM25 search for Gno realms and pure packages sorted by reliability score, domain, standards, and relevance.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in searchPackagesIn) (*mcp.CallToolResult, searchPackagesOut, error) {
		if in.Limit <= 0 {
			in.Limit = 20
		}
		pkgs, err := st.SearchPackages(ctx, store.PackageFilter{
			Query:         in.Query,
			Kind:          in.Kind,
			Domain:        in.Domain,
			Era:           in.Era,
			Standard:      in.Standard,
			SecurityModel: in.SecurityModel,
			Deployer:      in.Deployer,
			MinScore:      in.MinScore,
			Limit:         in.Limit,
		})
		if err != nil {
			return nil, searchPackagesOut{}, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Found %d packages (ranked by relevance & reliability):\n\n", len(pkgs))
		for _, p := range pkgs {
			fmt.Fprintf(&sb, "- `%s` [score=%.1f | deployer=%s (%s) | calls=%d | %s | sec=%s]\n  %s\n",
				p.PkgPath, p.PackageScore, p.Deployer, p.DeployerTier, p.MsgCallCount, p.Domain, p.SecurityModel, p.Summary)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, searchPackagesOut{Packages: pkgs}, nil
	})
}

type getContractContextIn struct {
	PkgPath      string `json:"pkg_path" jsonschema:"Exact on-chain package path, e.g. gno.land/r/gnoland/wugnot"`
	IncludeFiles bool   `json:"include_files,omitempty" jsonschema:"Include full raw source file contents in structured JSON"`
}

type getContractContextOut struct {
	Bundle *model.ContextBundle `json:"bundle"`
}

func registerGetContractContext(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_contract_context",
		Description: "Get an anti-hallucination AI blueprint: security warnings, version lineage/diff, state schema, functions by role, resolved dependency APIs, caller snippets, and tests.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getContractContextIn) (*mcp.CallToolResult, getContractContextOut, error) {
		bundle, err := st.GetContractBundle(ctx, in.PkgPath, in.IncludeFiles)
		if err != nil {
			return nil, getContractContextOut{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: export.FormatBundleMarkdown(bundle)}},
		}, getContractContextOut{Bundle: bundle}, nil
	})
}

type getFunctionDetailsIn struct {
	ID string `json:"id" jsonschema:"Function ID as returned by search_gno_functions, e.g. gno.land/r/gnoland/wugnot#Deposit"`
}

type getFunctionDetailsOut struct {
	Function       *model.FunctionDef    `json:"function"`
	TestLinks      []model.TestLink      `json:"test_links,omitempty"`
	CallerExamples []model.CallerSnippet `json:"caller_examples,omitempty"`
}

func registerGetFunctionDetails(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_function_details",
		Description: "Retrieve full source body, calling convention, capabilities, security warnings, panic guards, real caller snippets, and linked test usages.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getFunctionDetailsIn) (*mcp.CallToolResult, getFunctionDetailsOut, error) {
		fn, links, callers, err := st.GetFunctionDetails(ctx, in.ID)
		if err != nil {
			return nil, getFunctionDetailsOut{}, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "# `%s`\n\n- **Package**: `%s`\n- **Calling Convention**: `%s`\n- **Primary Role**: `%s` (%.2f)\n- **Location**: `%s:%d`\n",
			fn.Signature, fn.PkgPath, fn.CallingConvention, fn.PrimaryRole, fn.RoleConfidence, fn.File, fn.Line)
		if fn.CallCount > 0 {
			fmt.Fprintf(&sb, "- **On-Chain Calls**: %d\n", fn.CallCount)
		}
		if len(fn.Signals.SecurityWarnings) > 0 {
			fmt.Fprintf(&sb, "- **Security Warnings**: `%s`\n", strings.Join(fn.Signals.SecurityWarnings, "`, `"))
		}
		if len(fn.Signals.Capabilities) > 0 {
			fmt.Fprintf(&sb, "- **Capabilities**: %s\n", strings.Join(fn.Signals.Capabilities, ", "))
		}
		if len(fn.Signals.PanicMessages) > 0 {
			fmt.Fprintf(&sb, "- **Panic Guards**: `%s`\n", strings.Join(fn.Signals.PanicMessages, "`, `"))
		}
		fmt.Fprintf(&sb, "\n```go\n%s\n```\n", fn.Body)
		if len(callers) > 0 {
			sb.WriteString("\n## Real-World Caller Examples\n\n")
			for _, cc := range callers {
				fmt.Fprintf(&sb, "### `%s.%s` (`%s:%d`)\n```go\n%s\n```\n\n", cc.CallerPkg, cc.CallerFunc, cc.File, cc.Line, cc.Snippet)
			}
		}
		if len(links) > 0 {
			sb.WriteString("\n## Test Examples\n\n")
			for _, tl := range links {
				fmt.Fprintf(&sb, "### `%s` (%s)\n```go\n%s\n```\n\n", tl.TestFunc, tl.TestFile, tl.Snippet)
			}
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, getFunctionDetailsOut{Function: fn, TestLinks: links, CallerExamples: callers}, nil
	})
}

func registerVerifyCode(s *mcp.Server, fn Verifier) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "verify_gno_code",
		Description: "Verify draft Gno code against indexed packages (syntax, imports, exported symbols, security footguns) and optionally hydrate dependencies to run `gno test`.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in verify.Request) (*mcp.CallToolResult, verify.Result, error) {
		res, err := fn(ctx, in)
		if err != nil {
			return nil, res, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Verification for `%s`: **valid=%v**\n", res.PkgPath, res.Valid)
		if len(res.SyntaxErrors) > 0 {
			fmt.Fprintf(&sb, "\n### Syntax Errors\n- %s\n", strings.Join(res.SyntaxErrors, "\n- "))
		}
		if len(res.ImportErrors) > 0 {
			fmt.Fprintf(&sb, "\n### Import Errors\n- %s\n", strings.Join(res.ImportErrors, "\n- "))
		}
		if len(res.SymbolErrors) > 0 {
			fmt.Fprintf(&sb, "\n### Symbol Errors\n- %s\n", strings.Join(res.SymbolErrors, "\n- "))
		}
		if len(res.SecurityFindings) > 0 {
			sb.WriteString("\n### Security Footguns\n")
			for _, f := range res.SecurityFindings {
				fmt.Fprintf(&sb, "- [%s] `%s` (%s:%d): %s\n", f.Severity, f.Rule, f.Function, f.Line, f.Message)
			}
		}
		if res.GnoTestOutput != "" {
			fmt.Fprintf(&sb, "\n### gno test\n```\n%s\n```\n", res.GnoTestOutput)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, res, nil
	})
}

type listDeployersIn struct {
	Tier  string `json:"tier,omitempty" jsonschema:"Optional tier filter: S, A, B, C, or D"`
	Limit int    `json:"limit,omitempty" jsonschema:"Maximum deployers to return (default 20)"`
}

type listDeployersOut struct {
	Deployers []model.DeployerProfile `json:"deployers"`
}

func registerListDeployers(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_top_deployers",
		Description: "List Gno.land contract deployers ranked by Bayesian reliability score, ecosystem dependents, MsgCall traffic, and check priority.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listDeployersIn) (*mcp.CallToolResult, listDeployersOut, error) {
		if in.Limit <= 0 {
			in.Limit = 20
		}
		deps, err := st.ListDeployers(ctx, in.Tier, in.Limit)
		if err != nil {
			return nil, listDeployersOut{}, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "Top %d deployers:\n\n", len(deps))
		for _, d := range deps {
			fmt.Fprintf(&sb, "- #%d **%s** [Tier %s | score=%.1f | pkgs=%d | deps=%d | calls=%d | namespaces=%s]\n",
				d.PriorityRank, d.Deployer, d.Tier, d.ReputationScore, d.PackageCount, d.TotalDependents, d.TotalMsgCalls, strings.Join(d.Namespaces, ","))
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, listDeployersOut{Deployers: deps}, nil
	})
}

type getDeployerProfileIn struct {
	ID string `json:"id" jsonschema:"Deployer address (g1...) or namespace (e.g. moul, gnoswap, nt)"`
}

type getDeployerProfileOut struct {
	Deployer *model.DeployerProfile `json:"deployer"`
	Packages []model.Package        `json:"packages"`
}

func registerGetDeployerProfile(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "get_deployer_profile",
		Description: "Inspect a deployer's reliability score, tier, priority rank, and their packages sorted by quality.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in getDeployerProfileIn) (*mcp.CallToolResult, getDeployerProfileOut, error) {
		dp, pkgs, err := st.GetDeployerProfile(ctx, in.ID)
		if err != nil {
			return nil, getDeployerProfileOut{}, err
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "# Deployer `%s` (Tier %s, Rank #%d, Score %.2f)\n\n- Namespaces: %s\n- Packages: %d (%d realms, %d libs, %d tested)\n- Total Dependents: %d | MsgCalls: %d\n\n## Top Packages\n\n",
			dp.Deployer, dp.Tier, dp.PriorityRank, dp.ReputationScore, strings.Join(dp.Namespaces, ", "),
			dp.PackageCount, dp.RealmCount, dp.LibraryCount, dp.TestedPackages, dp.TotalDependents, dp.TotalMsgCalls)
		for _, p := range pkgs {
			fmt.Fprintf(&sb, "- `%s` (score=%.1f, %s)\n", p.PkgPath, p.PackageScore, p.Domain)
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: sb.String()}},
		}, getDeployerProfileOut{Deployer: dp, Packages: pkgs}, nil
	})
}

type listTaxonomyIn struct{}

type listTaxonomyOut struct {
	Stats *model.Stats `json:"stats"`
}

func registerTaxonomy(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_gno_taxonomy",
		Description: "Return indexed counts broken down by kind, era, domain, security model, deployer tier, security findings, and function role.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ listTaxonomyIn) (*mcp.CallToolResult, listTaxonomyOut, error) {
		stStats, err := st.Stats(ctx)
		if err != nil {
			return nil, listTaxonomyOut{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Indexed %d packages, %d functions, %d files, %d deployers, %d security findings, %d MsgCalls.\n",
				stStats.TotalPackages, stStats.TotalFunctions, stStats.TotalFiles, stStats.TotalDeployers, stStats.TotalFindings, stStats.TotalMsgCalls)}},
		}, listTaxonomyOut{Stats: stStats}, nil
	})
}

func registerAuditContract(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "audit_gno_contract",
		Description: "Run a Gno-specific security audit on an indexed pkg_path or draft source files map: computes risk score/grade, attack surface matrix, 8 Gno vulnerability checks (OriginCaller spoofing, unchecked OriginSend, unprotected crossing mutations, cross-realm reentrancy, unbounded AVL iteration, ignored SendCoins error, mutable global getters), and a tailored audit checklist.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in audit.Request) (*mcp.CallToolResult, audit.Report, error) {
		rep, err := audit.Run(ctx, st, in)
		if err != nil {
			return nil, audit.Report{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: audit.FormatMarkdown(rep)}},
		}, rep, nil
	})
}

func registerGenerateTests(s *mcp.Server, st store.IndexReader) {
	mcp.AddTool(s, &mcp.Tool{
		Name:        "generate_gno_tests",
		Description: "Generate idiomatic Gno unit tests (*_test.gno) and filetest scaffolds (*_filetest.gno) for an indexed pkg_path or draft source files, using real signatures, panic assertions, realm/OriginSend setup, and Mainnet reference test examples.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in testgen.Request) (*mcp.CallToolResult, testgen.Result, error) {
		res, err := testgen.Generate(ctx, st, in)
		if err != nil {
			return nil, testgen.Result{}, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{&mcp.TextContent{Text: testgen.FormatMarkdown(res)}},
		}, res, nil
	})
}
