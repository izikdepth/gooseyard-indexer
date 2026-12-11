package model

import "time"

// PackageKind distinguishes stateful realms (/r/) from pure packages (/p/).
type PackageKind string

const (
	KindRealm   PackageKind = "realm"
	KindPackage PackageKind = "package"
)

// EraTag identifies which Gno VM / language generation a contract targets.
type EraTag string

const (
	EraModernInterrealm EraTag = "modern_interrealm" // cur realm / cross(cur) / chain/*
	EraLegacyStd        EraTag = "legacy_std"        // std.* / pre-interrealm patterns
	EraPureLibrary      EraTag = "pure_library"      // stateless p/ package without chain runtime
	EraUnknown          EraTag = "unknown"
)

// SourceFile stores a raw file downloaded from an on-chain package.
type SourceFile struct {
	Filename string `json:"filename"`
	IsTest   bool   `json:"is_test"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256"`
}

// TypeDef represents a type declaration in a package.
type TypeDef struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // struct, interface, alias, other
	Decl string `json:"decl"`
	Doc  string `json:"doc,omitempty"`
	File string `json:"file"`
	Line int    `json:"line"`
}

// ValueDef represents a package-level const or persistent var state declaration.
type ValueDef struct {
	Name    string `json:"name"`
	IsConst bool   `json:"is_const"`
	Type    string `json:"type,omitempty"`
	Value   string `json:"value,omitempty"`
	Doc     string `json:"doc,omitempty"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}

// ParamDef represents a typed function parameter or return value.
type ParamDef struct {
	Name string `json:"name,omitempty"`
	Type string `json:"type"`
}

// SecurityFinding flags a concrete Gno security anti-pattern or footgun in a package/function.
type SecurityFinding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // high, medium, low
	Function string `json:"function,omitempty"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// CallerSnippet captures a real cross-package or cross-realm call site.
type CallerSnippet struct {
	CallerPkg    string `json:"caller_pkg"`
	CallerFunc   string `json:"caller_func"`
	TargetPkg    string `json:"target_pkg"`
	TargetSymbol string `json:"target_symbol"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	Snippet      string `json:"snippet"`
}

// VersionDiff compares the current package version against an adjacent version in the same family.
type VersionDiff struct {
	BaseFamily  string   `json:"base_family"`
	Version     string   `json:"version"`
	Canonical   string   `json:"canonical_pkg"`
	AllVersions []string `json:"all_versions"`
	ComparedTo  string   `json:"compared_to,omitempty"`
	Added       []string `json:"added,omitempty"`
	Removed     []string `json:"removed,omitempty"`
}

// ASTSignals captures deterministic behavioral facts extracted from AST + imports.
type ASTSignals struct {
	MutatesGlobals      bool     `json:"mutates_globals,omitempty"`
	MutatesReceiver     bool     `json:"mutates_receiver,omitempty"`
	ChecksCaller        bool     `json:"checks_caller,omitempty"`
	ChecksPreviousRealm bool     `json:"checks_previous_realm,omitempty"`
	ChecksOriginCaller  bool     `json:"checks_origin_caller,omitempty"`
	AssertsOriginCall   bool     `json:"asserts_origin_call,omitempty"`
	UsesBanker          bool     `json:"uses_banker,omitempty"`
	ReadsOriginSend     bool     `json:"reads_origin_send,omitempty"`
	SendsCoins          bool     `json:"sends_coins,omitempty"`
	UsesAVL             bool     `json:"uses_avl,omitempty"`
	EmitsEvents         bool     `json:"emits_events,omitempty"`
	CallsCross          bool     `json:"calls_cross,omitempty"`
	CanPanic            bool     `json:"can_panic,omitempty"`
	IsRender            bool     `json:"is_render,omitempty"`
	IsInit              bool     `json:"is_init,omitempty"`
	PanicMessages       []string `json:"panic_messages,omitempty"`
	EmittedEvents       []string `json:"emitted_events,omitempty"`
	ExternalCalls       []string `json:"external_calls,omitempty"`
	LocalCalls          []string `json:"local_calls,omitempty"`
	AccessedGlobals     []string `json:"accessed_globals,omitempty"`
	Capabilities        []string `json:"capabilities,omitempty"`
	SecurityWarnings    []string `json:"security_warnings,omitempty"`
}

// FunctionDef represents a function or method extracted from a Gno package.
type FunctionDef struct {
	ID                string     `json:"id"` // pkg_path#Receiver.Name or pkg_path#Name
	PkgPath           string     `json:"pkg_path"`
	Name              string     `json:"name"`
	Receiver          string     `json:"receiver,omitempty"`
	Signature         string     `json:"signature"`
	Params            []ParamDef `json:"params,omitempty"`
	Results           []ParamDef `json:"results,omitempty"`
	CallingConvention string     `json:"calling_convention"`
	IsExported        bool       `json:"is_exported"`
	IsCrossing        bool       `json:"is_crossing"`
	IsTest            bool       `json:"is_test"`
	Doc               string     `json:"doc,omitempty"`
	Body              string     `json:"body,omitempty"`
	File              string     `json:"file"`
	Line              int        `json:"line"`
	Signals           ASTSignals `json:"signals"`
	Callers           []string   `json:"callers,omitempty"`
	PrimaryRole       string     `json:"primary_role"`
	RoleConfidence    float64    `json:"role_confidence"`
	Roles             []string   `json:"roles"`
	Evidence          []string   `json:"evidence,omitempty"`
	CallCount         int        `json:"call_count,omitempty"`
	Summary           string     `json:"summary"`
}

// TestLink maps a test function or filetest to symbols/functions it exercises.
type TestLink struct {
	PkgPath      string `json:"pkg_path"`
	TestFile     string `json:"test_file"`
	TestFunc     string `json:"test_func"`
	TargetSymbol string `json:"target_symbol"`
	Snippet      string `json:"snippet,omitempty"`
}

// ScoreBreakdown explains how a package's 0-100 reliability score was computed.
type ScoreBreakdown struct {
	Tests     float64 `json:"tests"`
	Docs      float64 `json:"docs"`
	Security  float64 `json:"security"`
	Modernity float64 `json:"modernity"`
	Adoption  float64 `json:"adoption"`
	Substance float64 `json:"substance"`
	Total     float64 `json:"total"`
}

// DeployerProfile aggregates reliability and check-priority metrics for a contract deployer.
type DeployerProfile struct {
	Deployer        string    `json:"deployer"`
	Namespaces      []string  `json:"namespaces,omitempty"`
	Tier            string    `json:"tier"` // S, A, B, C, D
	ReputationScore float64   `json:"reputation_score"`
	PriorityRank    int       `json:"priority_rank"`
	PackageCount    int       `json:"package_count"`
	RealmCount      int       `json:"realm_count"`
	LibraryCount    int       `json:"library_count"`
	TestedPackages  int       `json:"tested_packages"`
	TotalDependents int       `json:"total_dependents"`
	TotalMsgCalls   int       `json:"total_msg_calls"`
	AvgPackageScore float64   `json:"avg_package_score"`
	TopPackages     []string  `json:"top_packages,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// Package represents a full indexed Gno realm or pure package.
type Package struct {
	PkgPath          string            `json:"pkg_path"`
	Network          string            `json:"network"`
	Kind             PackageKind       `json:"kind"`
	Name             string            `json:"name"`
	Namespace        string            `json:"namespace,omitempty"`
	Deployer         string            `json:"deployer,omitempty"`
	BlockHeight      int               `json:"block_height,omitempty"`
	Doc              string            `json:"doc,omitempty"`
	GnoMod           string            `json:"gnomod_toml,omitempty"`
	Imports          []string          `json:"imports"`
	Files            []SourceFile      `json:"files,omitempty"`
	Types            []TypeDef         `json:"types,omitempty"`
	Values           []ValueDef        `json:"values,omitempty"`
	Functions        []FunctionDef     `json:"functions,omitempty"`
	TestLinks        []TestLink        `json:"test_links,omitempty"`
	CrossCalls       []CallerSnippet   `json:"cross_calls,omitempty"`
	SecurityFindings []SecurityFinding `json:"security_findings,omitempty"`
	Era              EraTag            `json:"era"`
	Domain           string            `json:"domain"`
	SubDomain        string            `json:"sub_domain,omitempty"`
	DomainConfidence float64           `json:"domain_confidence"`
	SecurityModel    string            `json:"security_model,omitempty"`
	Standards        []string          `json:"standards,omitempty"`
	Capabilities     []string          `json:"capabilities,omitempty"`
	Tags             []string          `json:"tags"`
	Evidence         []string          `json:"evidence,omitempty"`
	PackageScore     float64           `json:"package_score"`
	DeployerScore    float64           `json:"deployer_score"`
	DeployerTier     string            `json:"deployer_tier,omitempty"`
	MsgCallCount     int               `json:"msg_call_count,omitempty"`
	UniqueCallers    int               `json:"unique_callers,omitempty"`
	Summary          string            `json:"summary"`
	UpdatedAt        time.Time         `json:"updated_at"`
}

// DependencyAPI summarizes an imported on-chain dependency for anti-hallucination context.
type DependencyAPI struct {
	PkgPath   string        `json:"pkg_path"`
	Kind      PackageKind   `json:"kind"`
	Era       EraTag        `json:"era"`
	Domain    string        `json:"domain"`
	Doc       string        `json:"doc,omitempty"`
	Types     []TypeDef     `json:"types,omitempty"`
	Values    []ValueDef    `json:"values,omitempty"`
	Functions []FunctionDef `json:"functions,omitempty"`
}

// ContextBundle is the complete, hallucination-resistant context payload for an AI coder.
type ContextBundle struct {
	Package         Package          `json:"package"`
	DeployerProfile *DeployerProfile `json:"deployer_profile,omitempty"`
	Dependencies    []DependencyAPI  `json:"dependencies,omitempty"`
	UsedBy          []string         `json:"used_by,omitempty"`
	CallerExamples  []CallerSnippet  `json:"caller_examples,omitempty"`
	VersionLineage  *VersionDiff     `json:"version_lineage,omitempty"`
}

// Stats summarizes the contents of the index.
type Stats struct {
	TotalPackages  int            `json:"total_packages"`
	TotalFunctions int            `json:"total_functions"`
	TotalFiles     int            `json:"total_files"`
	TotalDeployers int            `json:"total_deployers"`
	TotalFindings  int            `json:"total_findings"`
	TotalMsgCalls  int            `json:"total_msg_calls"`
	ByKind         map[string]int `json:"by_kind"`
	ByEra          map[string]int `json:"by_era"`
	ByDomain       map[string]int `json:"by_domain"`
	ByRole         map[string]int `json:"by_role"`
	BySecurity     map[string]int `json:"by_security,omitempty"`
	ByDeployerTier map[string]int `json:"by_deployer_tier,omitempty"`
}
