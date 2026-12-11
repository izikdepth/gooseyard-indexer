package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"gooseyard-indexer/internal/model"
)

const (
	packageColumns = `pkg_path, network, kind, name, namespace, deployer, block_height, doc, gnomod_toml,
		imports_json, values_json, security_findings_json, era, domain, sub_domain, domain_confidence, security_model,
		standards_json, capabilities_json, tags_json, evidence_json,
		package_score, deployer_score, deployer_tier, msg_call_count, unique_callers, summary, updated_at`
	functionColumns = `id, pkg_path, name, receiver, signature, params_json, results_json, calling_convention,
		is_exported, is_crossing, is_test, doc, body, file, line, signals_json, callers_json,
		primary_role, role_confidence, roles_json, evidence_json, call_count, summary`
	deployerColumns = `deployer, namespaces_json, tier, reputation_score, priority_rank,
		package_count, realm_count, library_count, tested_packages, total_dependents,
		total_msg_calls, avg_package_score, top_packages_json, updated_at`
)

// Store persists indexed Gno packages, deployers, functions, embeddings, and FTS5 indexes in SQLite.
type Store struct {
	db       *sql.DB
	embedder Embedder
}

// FunctionFilter constrains function search queries.
type FunctionFilter struct {
	Query             string
	Role              string
	Capability        string
	CallingConvention string
	Domain            string
	Era               string
	PkgPath           string
	CrossingOnly      bool
	ExportedOnly      bool
	Limit             int
}

// PackageFilter constrains package search queries.
type PackageFilter struct {
	Query         string
	Kind          string
	Domain        string
	Era           string
	Standard      string
	SecurityModel string
	Deployer      string
	MinScore      float64
	Limit         int
}

// PackageScoringRow holds lightweight metrics needed to score a package without reading file bodies.
type PackageScoringRow struct {
	PkgPath         string
	Kind            model.PackageKind
	Namespace       string
	Deployer        string
	BlockHeight     int
	Doc             string
	Era             model.EraTag
	SecurityModel   string
	Standards       []string
	ValuesCount     int
	TypesCount      int
	ExportedFuncs   int
	DocumentedExp   int
	CrossingFuncs   int
	HasTests        bool
	TestedSymbols   int
	UsedByCount     int
	MsgCallCount    int
	UniqueCallers   int
	HasAssertOrig   bool
	HasPanicGuards  bool
	HighSecFindings int
	StubOrProbe     bool
}

// MsgCallStat updates live on-chain call counts for a realm or function.
type MsgCallStat struct {
	PkgPath       string
	Func          string
	TotalCalls    int
	UniqueCallers int
}

// Open opens (or creates) a SQLite index database at dbPath and initializes the schema.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)

	s := &Store{db: db, embedder: HashEmbedder{}}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// SetEmbedder overrides the default HashEmbedder (e.g. with an Ollama/HTTP embedder).
func (s *Store) SetEmbedder(e Embedder) {
	if e != nil {
		s.embedder = e
	}
}

// Close closes the database handle.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) initSchema() error {
	for _, p := range []string{
		`PRAGMA busy_timeout=5000;`,
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA foreign_keys=ON;`,
		`PRAGMA synchronous=NORMAL;`,
	} {
		if _, err := s.db.Exec(p); err != nil {
			return fmt.Errorf("exec %s: %w", p, err)
		}
	}
	if _, err := s.db.Exec(sqliteSchemaDDL); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	return s.ensureMigrations()
}

func (s *Store) ensureMigrations() error {
	alters := []struct {
		table string
		col   string
		def   string
	}{
		{"packages", "namespace", "TEXT NOT NULL DEFAULT ''"},
		{"packages", "deployer", "TEXT NOT NULL DEFAULT ''"},
		{"packages", "block_height", "INTEGER NOT NULL DEFAULT 0"},
		{"packages", "values_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"packages", "security_findings_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"packages", "sub_domain", "TEXT NOT NULL DEFAULT ''"},
		{"packages", "security_model", "TEXT NOT NULL DEFAULT ''"},
		{"packages", "standards_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"packages", "capabilities_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"packages", "package_score", "REAL NOT NULL DEFAULT 0"},
		{"packages", "deployer_score", "REAL NOT NULL DEFAULT 0"},
		{"packages", "deployer_tier", "TEXT NOT NULL DEFAULT ''"},
		{"packages", "msg_call_count", "INTEGER NOT NULL DEFAULT 0"},
		{"packages", "unique_callers", "INTEGER NOT NULL DEFAULT 0"},
		{"packages", "embedding", "BLOB"},
		{"deployers", "total_msg_calls", "INTEGER NOT NULL DEFAULT 0"},
		{"functions", "params_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"functions", "results_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"functions", "calling_convention", "TEXT NOT NULL DEFAULT ''"},
		{"functions", "call_count", "INTEGER NOT NULL DEFAULT 0"},
		{"functions", "embedding", "BLOB"},
	}
	for _, a := range alters {
		if !s.columnExists(a.table, a.col) {
			if _, err := s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, a.table, a.col, a.def)); err != nil {
				return fmt.Errorf("migrate %s.%s: %w", a.table, a.col, err)
			}
		}
	}
	for _, idx := range []string{
		`CREATE INDEX IF NOT EXISTS idx_packages_security ON packages(security_model)`,
		`CREATE INDEX IF NOT EXISTS idx_packages_deployer ON packages(deployer)`,
		`CREATE INDEX IF NOT EXISTS idx_packages_score ON packages(package_score DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_deployers_priority ON deployers(priority_rank ASC, reputation_score DESC)`,
	} {
		if _, err := s.db.Exec(idx); err != nil {
			return fmt.Errorf("create index: %w", err)
		}
	}
	return nil
}

func (s *Store) columnExists(table, col string) bool {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false
	}
	defer func() { _ = rows.Close() }()
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err == nil && name == col {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return false
	}
	return found
}

// GetMeta / SetMeta persist incremental crawler cursors (e.g. msg_call_last_height).
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO meta (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value
	`, key, value)
	return err
}

// SavePackages upserts a batch of packages, their embeddings, cross-calls, and FTS entries in one transaction.
func (s *Store) SavePackages(ctx context.Context, pkgs []model.Package) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for i := range pkgs {
		if err := upsertPackageTx(ctx, tx, s.embedder, &pkgs[i]); err != nil {
			return fmt.Errorf("save %s: %w", pkgs[i].PkgPath, err)
		}
	}
	return tx.Commit()
}

func upsertPackageTx(ctx context.Context, tx *sql.Tx, embedder Embedder, pkg *model.Package) error {
	if pkg.UpdatedAt.IsZero() {
		pkg.UpdatedAt = time.Now().UTC()
	}

	// Preserve existing live MsgCall counts if reindexing offline.
	var prevCalls, prevUnique int
	_ = tx.QueryRowContext(ctx, `SELECT msg_call_count, unique_callers FROM packages WHERE pkg_path = ?`, pkg.PkgPath).
		Scan(&prevCalls, &prevUnique)
	if pkg.MsgCallCount == 0 && prevCalls > 0 {
		pkg.MsgCallCount = prevCalls
		pkg.UniqueCallers = prevUnique
	}
	prevFnCalls := map[string]int{}
	if rows, err := tx.QueryContext(ctx, `SELECT id, call_count FROM functions WHERE pkg_path = ? AND call_count > 0`, pkg.PkgPath); err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var id string
			var cnt int
			if rows.Scan(&id, &cnt) == nil {
				prevFnCalls[id] = cnt
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}

	for _, q := range []string{
		`DELETE FROM packages_fts WHERE pkg_path = ?`,
		`DELETE FROM functions_fts WHERE pkg_path = ?`,
		`DELETE FROM packages WHERE pkg_path = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, pkg.PkgPath); err != nil {
			return err
		}
	}

	pkgVec, _ := embedder.Embed(ctx, pkg.PkgPath+" "+pkg.Domain+" "+pkg.SubDomain+" "+pkg.Doc+" "+strings.Join(pkg.Imports, " ")+" "+pkg.Summary)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO packages (
			pkg_path, network, kind, name, namespace, deployer, block_height, doc, gnomod_toml,
			imports_json, values_json, security_findings_json, era, domain, sub_domain, domain_confidence, security_model,
			standards_json, capabilities_json, tags_json, evidence_json,
			package_score, deployer_score, deployer_tier, msg_call_count, unique_callers, embedding, summary, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, pkg.PkgPath, pkg.Network, string(pkg.Kind), pkg.Name, pkg.Namespace, pkg.Deployer, pkg.BlockHeight,
		pkg.Doc, pkg.GnoMod, mustJSON(pkg.Imports), mustJSON(pkg.Values), mustJSON(pkg.SecurityFindings),
		string(pkg.Era), pkg.Domain, pkg.SubDomain, pkg.DomainConfidence, pkg.SecurityModel,
		mustJSON(pkg.Standards), mustJSON(pkg.Capabilities), mustJSON(pkg.Tags), mustJSON(pkg.Evidence),
		pkg.PackageScore, pkg.DeployerScore, pkg.DeployerTier, pkg.MsgCallCount, pkg.UniqueCallers,
		encodeVec(pkgVec), pkg.Summary, pkg.UpdatedAt.Format(time.RFC3339)); err != nil {
		return err
	}

	ftsTags := strings.Join(append(append([]string{}, pkg.Tags...), pkg.Standards...), " ")
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO packages_fts (pkg_path, domain, doc, imports, tags, summary)
		VALUES (?, ?, ?, ?, ?, ?)
	`, pkg.PkgPath, pkg.Domain+" "+pkg.SubDomain+" "+pkg.Deployer, pkg.Doc, strings.Join(pkg.Imports, " "), ftsTags, pkg.Summary); err != nil {
		return err
	}

	for _, f := range pkg.Files {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO files (pkg_path, filename, is_test, content, sha256) VALUES (?, ?, ?, ?, ?)
		`, pkg.PkgPath, f.Filename, boolInt(f.IsTest), f.Content, f.SHA256); err != nil {
			return err
		}
	}
	for _, t := range pkg.Types {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO types (pkg_path, name, kind, decl, doc, file, line) VALUES (?, ?, ?, ?, ?, ?, ?)
		`, pkg.PkgPath, t.Name, t.Kind, t.Decl, t.Doc, t.File, t.Line); err != nil {
			return err
		}
	}
	for _, imp := range pkg.Imports {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO dependencies (pkg_path, import_path) VALUES (?, ?)
		`, pkg.PkgPath, imp); err != nil {
			return err
		}
	}
	for _, tl := range pkg.TestLinks {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO test_links (pkg_path, test_file, test_func, target_symbol, snippet) VALUES (?, ?, ?, ?, ?)
		`, pkg.PkgPath, tl.TestFile, tl.TestFunc, tl.TargetSymbol, tl.Snippet); err != nil {
			return err
		}
	}
	for _, cc := range pkg.CrossCalls {
		if _, err := tx.ExecContext(ctx, `
			INSERT OR IGNORE INTO cross_calls (caller_pkg, caller_func, target_pkg, target_symbol, file, line, snippet)
			VALUES (?, ?, ?, ?, ?, ?, ?)
		`, cc.CallerPkg, cc.CallerFunc, cc.TargetPkg, cc.TargetSymbol, cc.File, cc.Line, cc.Snippet); err != nil {
			return err
		}
	}
	for _, fn := range pkg.Functions {
		callCount := fn.CallCount
		if callCount == 0 {
			callCount = prevFnCalls[fn.ID]
		}
		fnVec, _ := embedder.Embed(ctx, fn.Name+" "+fn.Receiver+" "+fn.PrimaryRole+" "+strings.Join(fn.Roles, " ")+" "+strings.Join(fn.Signals.Capabilities, " ")+" "+fn.Doc+" "+fn.Summary)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO functions (
				id, pkg_path, name, receiver, signature, params_json, results_json, calling_convention,
				is_exported, is_crossing, is_test, doc, body, file, line, signals_json, callers_json,
				primary_role, role_confidence, roles_json, evidence_json, call_count, embedding, summary
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, fn.ID, fn.PkgPath, fn.Name, fn.Receiver, fn.Signature,
			mustJSON(fn.Params), mustJSON(fn.Results), fn.CallingConvention,
			boolInt(fn.IsExported), boolInt(fn.IsCrossing), boolInt(fn.IsTest),
			fn.Doc, fn.Body, fn.File, fn.Line, mustJSON(fn.Signals), mustJSON(fn.Callers),
			fn.PrimaryRole, fn.RoleConfidence, mustJSON(fn.Roles), mustJSON(fn.Evidence),
			callCount, encodeVec(fnVec), fn.Summary); err != nil {
			return err
		}
		ftsRoles := strings.Join(append(append([]string{}, fn.Roles...), fn.Signals.Capabilities...), " ")
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO functions_fts (id, pkg_path, name, receiver, signature, primary_role, roles, doc, summary, body)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, fn.ID, fn.PkgPath, fn.Name, fn.Receiver, fn.Signature, fn.PrimaryRole,
			ftsRoles, fn.Doc, fn.Summary, fn.Body); err != nil {
			return err
		}
	}
	return nil
}

// SearchPackages finds packages using hybrid BM25 + semantic vector Reciprocal Rank Fusion + reliability score.
func (s *Store) SearchPackages(ctx context.Context, f PackageFilter) ([]model.Package, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 20
	}

	where, args := buildPackageWhere(f)
	if strings.TrimSpace(f.Query) == "" {
		args = append(args, f.Limit)
		query := fmt.Sprintf(`
			SELECT %s FROM packages p %s
			ORDER BY p.package_score DESC, p.deployer_score DESC, p.domain_confidence DESC, p.pkg_path ASC
			LIMIT ?
		`, prefixColumns("p.", packageColumns), whereClause(where))
		return s.queryPackages(ctx, query, args...)
	}

	// 1. BM25 ranked IDs
	bm25Rank := map[string]int{}
	if q := sanitizeFTSQuery(f.Query); q != "" {
		ftsWhere := append([]string{"packages_fts MATCH ?"}, where...)
		ftsArgs := append([]any{q}, args...)
		ftsArgs = append(ftsArgs, 80)
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
			SELECT p.pkg_path FROM packages p JOIN packages_fts fts ON fts.pkg_path = p.pkg_path
			%s ORDER BY bm25(packages_fts) ASC LIMIT ?
		`, whereClause(ftsWhere)), ftsArgs...)
		if err == nil {
			func() {
				defer func() { _ = rows.Close() }()
				rank := 1
				for rows.Next() {
					var p string
					if rows.Scan(&p) == nil {
						bm25Rank[p] = rank
						rank++
					}
				}
				_ = rows.Err()
			}()
		}
	}

	// 2. Semantic vector cosine similarity across filtered packages
	qVec, _ := s.embedder.Embed(ctx, f.Query)
	type vecCand struct {
		path  string
		sim   float64
		score float64
	}
	var cands []vecCand
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT p.pkg_path, p.embedding, p.package_score FROM packages p %s
	`, whereClause(where)), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var p string
		var blob []byte
		var pkgScore float64
		if rows.Scan(&p, &blob, &pkgScore) == nil {
			sim := cosineSim(qVec, decodeVec(blob))
			if sim > 0.05 || bm25Rank[p] > 0 {
				cands = append(cands, vecCand{path: p, sim: sim, score: pkgScore})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	sort.Slice(cands, func(i, j int) bool { return cands[i].sim > cands[j].sim })
	vecRank := make(map[string]int, len(cands))
	for i, c := range cands {
		vecRank[c.path] = i + 1
	}

	// 3. Reciprocal Rank Fusion + reliability score bonus
	type rrfItem struct {
		path string
		rrf  float64
	}
	fused := make([]rrfItem, 0, len(cands))
	for _, c := range cands {
		score := c.score * 0.0001
		if r := bm25Rank[c.path]; r > 0 {
			score += 1.2 / float64(40+r)
		}
		if r := vecRank[c.path]; r > 0 && c.sim > 0.05 {
			score += 1.0 / float64(40+r)
		}
		fused = append(fused, rrfItem{path: c.path, rrf: score})
	}
	sort.Slice(fused, func(i, j int) bool {
		if fused[i].rrf == fused[j].rrf {
			return fused[i].path < fused[j].path
		}
		return fused[i].rrf > fused[j].rrf
	})
	if len(fused) > f.Limit {
		fused = fused[:f.Limit]
	}

	out := make([]model.Package, 0, len(fused))
	for _, item := range fused {
		row := s.db.QueryRowContext(ctx, `SELECT `+packageColumns+` FROM packages WHERE pkg_path = ?`, item.path)
		if pkg, err := scanPackageRow(row); err == nil {
			out = append(out, pkg)
		}
	}
	return out, nil
}

// SearchFunctions finds functions using hybrid BM25 + semantic vector RRF + package reliability score.
func (s *Store) SearchFunctions(ctx context.Context, f FunctionFilter) ([]model.FunctionDef, error) {
	if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 25
	}

	where, args := buildFunctionWhere(f)
	if strings.TrimSpace(f.Query) == "" {
		args = append(args, f.Limit)
		query := fmt.Sprintf(`
			SELECT %s FROM functions fn JOIN packages p ON p.pkg_path = fn.pkg_path %s
			ORDER BY (fn.role_confidence * 50 + p.package_score * 0.35 + p.deployer_score * 0.15) DESC, fn.pkg_path ASC, fn.line ASC
			LIMIT ?
		`, prefixColumns("fn.", functionColumns), whereClause(where))
		return s.queryFunctions(ctx, query, args...)
	}

	// 1. BM25 candidates
	bm25Rank := map[string]int{}
	if q := sanitizeFTSQuery(f.Query); q != "" {
		ftsWhere := append([]string{"functions_fts MATCH ?"}, where...)
		ftsArgs := append([]any{q}, args...)
		ftsArgs = append(ftsArgs, 120)
		rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
			SELECT fn.id FROM functions fn JOIN packages p ON p.pkg_path = fn.pkg_path
			JOIN functions_fts fts ON fts.id = fn.id %s
			ORDER BY bm25(functions_fts) ASC LIMIT ?
		`, whereClause(ftsWhere)), ftsArgs...)
		if err == nil {
			func() {
				defer func() { _ = rows.Close() }()
				rank := 1
				for rows.Next() {
					var id string
					if rows.Scan(&id) == nil {
						bm25Rank[id] = rank
						rank++
					}
				}
				_ = rows.Err()
			}()
		}
	}

	// 2. Semantic vector similarity across top filtered candidates
	qVec, _ := s.embedder.Embed(ctx, f.Query)
	type vecCand struct {
		id    string
		sim   float64
		score float64
	}
	var cands []vecCand
	vecArgs := append(append([]any{}, args...), 600)
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT fn.id, fn.embedding, p.package_score FROM functions fn
		JOIN packages p ON p.pkg_path = fn.pkg_path %s
		ORDER BY (fn.role_confidence * 50 + p.package_score * 0.35) DESC LIMIT ?
	`, whereClause(where)), vecArgs...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	seenID := make(map[string]struct{})
	for rows.Next() {
		var id string
		var blob []byte
		var pkgScore float64
		if rows.Scan(&id, &blob, &pkgScore) == nil {
			seenID[id] = struct{}{}
			sim := cosineSim(qVec, decodeVec(blob))
			if sim > 0.08 || bm25Rank[id] > 0 {
				cands = append(cands, vecCand{id: id, sim: sim, score: pkgScore})
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Ensure any BM25 hit outside the top 600 also gets scored.
	for id := range bm25Rank {
		if _, ok := seenID[id]; ok {
			continue
		}
		var blob []byte
		var pkgScore float64
		if s.db.QueryRowContext(ctx, `
			SELECT fn.embedding, p.package_score FROM functions fn JOIN packages p ON p.pkg_path = fn.pkg_path WHERE fn.id = ?
		`, id).Scan(&blob, &pkgScore) == nil {
			cands = append(cands, vecCand{id: id, sim: cosineSim(qVec, decodeVec(blob)), score: pkgScore})
		}
	}

	sort.Slice(cands, func(i, j int) bool { return cands[i].sim > cands[j].sim })
	vecRank := make(map[string]int, len(cands))
	for i, c := range cands {
		vecRank[c.id] = i + 1
	}

	type rrfItem struct {
		id  string
		rrf float64
	}
	fused := make([]rrfItem, 0, len(cands))
	for _, c := range cands {
		score := c.score * 0.0001
		if r := bm25Rank[c.id]; r > 0 {
			score += 1.2 / float64(40+r)
		}
		if r := vecRank[c.id]; r > 0 && c.sim > 0.08 {
			score += 1.0 / float64(40+r)
		}
		fused = append(fused, rrfItem{id: c.id, rrf: score})
	}
	sort.Slice(fused, func(i, j int) bool {
		if fused[i].rrf == fused[j].rrf {
			return fused[i].id < fused[j].id
		}
		return fused[i].rrf > fused[j].rrf
	})
	if len(fused) > f.Limit {
		fused = fused[:f.Limit]
	}

	out := make([]model.FunctionDef, 0, len(fused))
	for _, item := range fused {
		row := s.db.QueryRowContext(ctx, `SELECT `+functionColumns+` FROM functions WHERE id = ?`, item.id)
		if fn, err := scanFunctionRow(row); err == nil {
			out = append(out, fn)
		}
	}
	return out, nil
}

// GetContractBundle builds a complete anti-hallucination context bundle for pkgPath.
func (s *Store) GetContractBundle(ctx context.Context, pkgPath string, includeFiles bool) (*model.ContextBundle, error) {
	pkg, err := s.getPackageFull(ctx, pkgPath, includeFiles)
	if err != nil {
		return nil, err
	}
	bundle := &model.ContextBundle{Package: *pkg}

	if pkg.Deployer != "" {
		if dp, err := s.getDeployerRow(ctx, pkg.Deployer); err == nil {
			bundle.DeployerProfile = dp
		}
	}

	for _, imp := range pkg.Imports {
		if !strings.HasPrefix(imp, "gno.land/") {
			continue
		}
		depPkg, err := s.getPackageFull(ctx, imp, false)
		if err != nil {
			continue
		}
		exportedFuncs := make([]model.FunctionDef, 0, len(depPkg.Functions))
		for _, fn := range depPkg.Functions {
			if fn.IsExported {
				fn.Body = ""
				exportedFuncs = append(exportedFuncs, fn)
			}
		}
		exportedVals := make([]model.ValueDef, 0, len(depPkg.Values))
		for _, v := range depPkg.Values {
			if ast.IsExported(v.Name) {
				exportedVals = append(exportedVals, v)
			}
		}
		bundle.Dependencies = append(bundle.Dependencies, model.DependencyAPI{
			PkgPath:   depPkg.PkgPath,
			Kind:      depPkg.Kind,
			Era:       depPkg.Era,
			Domain:    depPkg.Domain,
			Doc:       depPkg.Doc,
			Types:     depPkg.Types,
			Values:    exportedVals,
			Functions: exportedFuncs,
		})
	}

	if rows, err := s.db.QueryContext(ctx, `SELECT pkg_path FROM dependencies WHERE import_path = ? ORDER BY pkg_path LIMIT 30`, pkgPath); err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var caller string
			if rows.Scan(&caller) == nil {
				bundle.UsedBy = append(bundle.UsedBy, caller)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	bundle.CallerExamples = s.getCallerSnippetsForPkg(ctx, pkgPath, 10)
	bundle.VersionLineage = s.buildVersionLineage(ctx, pkg)
	return bundle, nil
}

// GetFunctionDetails returns a function, its package test links, and real cross-package caller examples.
func (s *Store) GetFunctionDetails(ctx context.Context, fnID string) (*model.FunctionDef, []model.TestLink, []model.CallerSnippet, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+functionColumns+` FROM functions WHERE id = ?`, fnID)
	fn, err := scanFunctionRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, fmt.Errorf("function not found: %s", fnID)
		}
		return nil, nil, nil, err
	}

	var links []model.TestLink
	if rows, err := s.db.QueryContext(ctx, `
		SELECT pkg_path, test_file, test_func, target_symbol, snippet
		FROM test_links WHERE pkg_path = ? AND target_symbol = ?
	`, fn.PkgPath, fn.Name); err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var tl model.TestLink
			if rows.Scan(&tl.PkgPath, &tl.TestFile, &tl.TestFunc, &tl.TargetSymbol, &tl.Snippet) == nil {
				links = append(links, tl)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, nil, nil, err
		}
	}

	var callers []model.CallerSnippet
	if rows, err := s.db.QueryContext(ctx, `
		SELECT caller_pkg, caller_func, target_pkg, target_symbol, file, line, snippet
		FROM cross_calls WHERE target_pkg = ? AND target_symbol = ? LIMIT 8
	`, fn.PkgPath, fn.Name); err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var cc model.CallerSnippet
			if rows.Scan(&cc.CallerPkg, &cc.CallerFunc, &cc.TargetPkg, &cc.TargetSymbol, &cc.File, &cc.Line, &cc.Snippet) == nil {
				callers = append(callers, cc)
			}
		}
		if err := rows.Err(); err != nil {
			return nil, nil, nil, err
		}
	}

	return &fn, links, callers, nil
}

func (s *Store) getCallerSnippetsForPkg(ctx context.Context, targetPkg string, limit int) []model.CallerSnippet {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cc.caller_pkg, cc.caller_func, cc.target_pkg, cc.target_symbol, cc.file, cc.line, cc.snippet
		FROM cross_calls cc
		JOIN packages p ON p.pkg_path = cc.caller_pkg
		WHERE cc.target_pkg = ?
		ORDER BY p.package_score DESC, cc.caller_pkg ASC
		LIMIT ?
	`, targetPkg, limit)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []model.CallerSnippet
	for rows.Next() {
		var cc model.CallerSnippet
		if rows.Scan(&cc.CallerPkg, &cc.CallerFunc, &cc.TargetPkg, &cc.TargetSymbol, &cc.File, &cc.Line, &cc.Snippet) == nil {
			out = append(out, cc)
		}
	}
	_ = rows.Err()
	return out
}

var versionSuffixRe = regexp.MustCompile(`^(.*?)/(v[0-9]+)$`)

func splitVersionPath(pkgPath string) (base, ver string, num int) {
	if m := versionSuffixRe.FindStringSubmatch(pkgPath); len(m) == 3 {
		n, _ := strconv.Atoi(strings.TrimPrefix(m[2], "v"))
		return m[1], m[2], n
	}
	return pkgPath, "", -1
}

func (s *Store) buildVersionLineage(ctx context.Context, pkg *model.Package) *model.VersionDiff {
	base, ver, _ := splitVersionPath(pkg.PkgPath)
	rows, err := s.db.QueryContext(ctx, `
		SELECT pkg_path, package_score FROM packages
		WHERE pkg_path = ? OR pkg_path LIKE ?
	`, base, base+"/v%")
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()

	type verEntry struct {
		path  string
		num   int
		score float64
	}
	var siblings []verEntry
	for rows.Next() {
		var p string
		var sc float64
		if rows.Scan(&p, &sc) == nil {
			b, _, n := splitVersionPath(p)
			if b == base {
				siblings = append(siblings, verEntry{path: p, num: n, score: sc})
			}
		}
	}
	if err := rows.Err(); err != nil || len(siblings) <= 1 {
		return nil
	}

	sort.Slice(siblings, func(i, j int) bool {
		if siblings[i].num == siblings[j].num {
			return siblings[i].path < siblings[j].path
		}
		return siblings[i].num < siblings[j].num
	})

	all := make([]string, len(siblings))
	canonical := siblings[len(siblings)-1].path
	bestNum := siblings[len(siblings)-1].num
	bestScore := siblings[len(siblings)-1].score
	curIdx := -1
	for i, sb := range siblings {
		all[i] = sb.path
		if sb.path == pkg.PkgPath {
			curIdx = i
		}
		if sb.num > bestNum || (sb.num == bestNum && sb.score > bestScore) {
			canonical = sb.path
			bestNum = sb.num
			bestScore = sb.score
		}
	}

	diff := &model.VersionDiff{
		BaseFamily:  base,
		Version:     ver,
		Canonical:   canonical,
		AllVersions: all,
	}

	// Compare current version against the preceding sibling (or next sibling if current is first).
	compareIdx := curIdx - 1
	if curIdx == 0 && len(siblings) > 1 {
		compareIdx = 1
	}
	if compareIdx >= 0 && compareIdx < len(siblings) {
		otherPath := siblings[compareIdx].path
		diff.ComparedTo = otherPath
		curSigs := s.loadExportedSignatures(ctx, pkg.PkgPath)
		otherSigs := s.loadExportedSignatures(ctx, otherPath)
		if compareIdx < curIdx {
			diff.Added, diff.Removed = diffSigSets(curSigs, otherSigs)
		} else {
			diff.Added, diff.Removed = diffSigSets(otherSigs, curSigs)
		}
	}
	return diff
}

func (s *Store) loadExportedSignatures(ctx context.Context, pkgPath string) map[string]string {
	out := make(map[string]string)
	rows, err := s.db.QueryContext(ctx, `SELECT name, receiver, signature FROM functions WHERE pkg_path = ? AND is_exported = 1`, pkgPath)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, recv, sig string
		if rows.Scan(&name, &recv, &sig) == nil {
			key := name
			if recv != "" {
				key = recv + "." + name
			}
			out[key] = sig
		}
	}
	_ = rows.Err()
	return out
}

func diffSigSets(newer, older map[string]string) (added, removed []string) {
	for k, sig := range newer {
		if oldSig, ok := older[k]; !ok || oldSig != sig {
			added = append(added, sig)
		}
	}
	for k, oldSig := range older {
		if newSig, ok := newer[k]; !ok || newSig != oldSig {
			removed = append(removed, oldSig)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// ApplyMsgCallMetrics accumulates MsgCall execution traffic into packages and functions.
func (s *Store) ApplyMsgCallMetrics(ctx context.Context, pkgStats []MsgCallStat, fnCounts map[string]int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	pStmt, err := tx.PrepareContext(ctx, `
		UPDATE packages SET msg_call_count = msg_call_count + ?, unique_callers = MAX(unique_callers, ?) WHERE pkg_path = ?
	`)
	if err != nil {
		return err
	}
	defer func() { _ = pStmt.Close() }()
	for _, ps := range pkgStats {
		if _, err := pStmt.ExecContext(ctx, ps.TotalCalls, ps.UniqueCallers, ps.PkgPath); err != nil {
			return err
		}
	}

	fStmt, err := tx.PrepareContext(ctx, `UPDATE functions SET call_count = call_count + ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = fStmt.Close() }()
	for fnID, cnt := range fnCounts {
		if _, err := fStmt.ExecContext(ctx, cnt, fnID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListDeployers returns top deployers ordered by priority rank and reputation score.
func (s *Store) ListDeployers(ctx context.Context, tier string, limit int) ([]model.DeployerProfile, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	var args []any
	where := ""
	if tier != "" {
		where = "WHERE tier = ?"
		args = append(args, strings.ToUpper(tier))
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
		SELECT %s FROM deployers %s ORDER BY priority_rank ASC, reputation_score DESC LIMIT ?
	`, deployerColumns, where), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []model.DeployerProfile
	for rows.Next() {
		dp, err := scanDeployerRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dp)
	}
	return out, rows.Err()
}

// GetDeployerProfile looks up a deployer by exact address or by namespace, returning their profile and packages.
func (s *Store) GetDeployerProfile(ctx context.Context, deployerOrNamespace string) (*model.DeployerProfile, []model.Package, error) {
	dp, err := s.getDeployerRow(ctx, deployerOrNamespace)
	if err != nil {
		row := s.db.QueryRowContext(ctx, `
			SELECT `+deployerColumns+` FROM deployers WHERE namespaces_json LIKE ? ORDER BY reputation_score DESC LIMIT 1
		`, `%"`+deployerOrNamespace+`"%`)
		found, err2 := scanDeployerRow(row)
		if err2 != nil {
			return nil, nil, fmt.Errorf("deployer not found: %s", deployerOrNamespace)
		}
		dp = &found
	}
	pkgs, err := s.SearchPackages(ctx, PackageFilter{Deployer: dp.Deployer, Limit: 100})
	if err != nil {
		return dp, nil, err
	}
	return dp, pkgs, nil
}

// ListDeployerPriorityMap maps both deployer addresses and namespaces to reputation scores for crawl prioritization.
func (s *Store) ListDeployerPriorityMap(ctx context.Context) (map[string]float64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT deployer, namespaces_json, reputation_score FROM deployers`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]float64)
	for rows.Next() {
		var dep, nsJSON string
		var score float64
		if err := rows.Scan(&dep, &nsJSON, &score); err != nil {
			return nil, err
		}
		if dep != "" {
			out[dep] = score
		}
		var nss []string
		if json.Unmarshal([]byte(nsJSON), &nss) == nil {
			for _, ns := range nss {
				if existing, ok := out[ns]; !ok || score > existing {
					out[ns] = score
				}
			}
		}
	}
	return out, rows.Err()
}

// LoadPackageScoringRows loads lightweight scoring inputs for all packages in SQLite.
func (s *Store) LoadPackageScoringRows(ctx context.Context) ([]PackageScoringRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT p.pkg_path, p.kind, p.namespace, p.deployer, p.block_height, p.doc,
		       p.era, p.security_model, p.standards_json, p.values_json, p.security_findings_json,
		       p.msg_call_count, p.unique_callers,
		       (SELECT COUNT(*) FROM types t WHERE t.pkg_path = p.pkg_path) AS types_cnt,
		       (SELECT COUNT(*) FROM dependencies d WHERE d.import_path = p.pkg_path) AS used_by_cnt,
		       (SELECT COUNT(*) FROM files f WHERE f.pkg_path = p.pkg_path AND f.is_test = 1) AS test_files_cnt,
		       (SELECT COUNT(DISTINCT tl.target_symbol) FROM test_links tl WHERE tl.pkg_path = p.pkg_path) AS tested_syms
		FROM packages p
		ORDER BY p.pkg_path
	`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []PackageScoringRow
	idxByPath := make(map[string]int)
	for rows.Next() {
		var r PackageScoringRow
		var kindStr, eraStr, standardsJSON, valuesJSON, findingsJSON string
		var testFilesCnt int
		if err := rows.Scan(
			&r.PkgPath, &kindStr, &r.Namespace, &r.Deployer, &r.BlockHeight, &r.Doc,
			&eraStr, &r.SecurityModel, &standardsJSON, &valuesJSON, &findingsJSON,
			&r.MsgCallCount, &r.UniqueCallers,
			&r.TypesCount, &r.UsedByCount, &testFilesCnt, &r.TestedSymbols,
		); err != nil {
			return nil, err
		}
		r.Kind = model.PackageKind(kindStr)
		r.Era = model.EraTag(eraStr)
		r.HasTests = testFilesCnt > 0
		_ = json.Unmarshal([]byte(standardsJSON), &r.Standards)
		var vals []model.ValueDef
		_ = json.Unmarshal([]byte(valuesJSON), &vals)
		r.ValuesCount = len(vals)
		var findings []model.SecurityFinding
		_ = json.Unmarshal([]byte(findingsJSON), &findings)
		for _, f := range findings {
			if f.Severity == "high" {
				r.HighSecFindings++
			}
		}

		lower := strings.ToLower(r.PkgPath)
		if strings.Contains(lower, "probe") || strings.Contains(lower, "/tests/") {
			r.StubOrProbe = true
		}

		idxByPath[r.PkgPath] = len(out)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	fnRows, err := s.db.QueryContext(ctx, `SELECT pkg_path, is_exported, is_crossing, doc, signals_json FROM functions`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fnRows.Close() }()

	for fnRows.Next() {
		var pkgPath, doc, sigJSON string
		var isExp, isCross int
		if err := fnRows.Scan(&pkgPath, &isExp, &isCross, &doc, &sigJSON); err != nil {
			return nil, err
		}
		idx, ok := idxByPath[pkgPath]
		if !ok {
			continue
		}
		r := &out[idx]
		if isExp == 1 {
			r.ExportedFuncs++
			if strings.TrimSpace(doc) != "" {
				r.DocumentedExp++
			}
		}
		if isCross == 1 {
			r.CrossingFuncs++
		}
		var sig model.ASTSignals
		_ = json.Unmarshal([]byte(sigJSON), &sig)
		if sig.AssertsOriginCall {
			r.HasAssertOrig = true
		}
		if len(sig.PanicMessages) > 0 || sig.CanPanic {
			r.HasPanicGuards = true
		}
	}
	return out, fnRows.Err()
}

// PackageScoreUpdate updates a single package's computed reliability fields.
type PackageScoreUpdate struct {
	PkgPath       string
	PackageScore  float64
	DeployerScore float64
	DeployerTier  string
}

// ApplyScores writes recomputed package scores and deployer profiles in one transaction.
func (s *Store) ApplyScores(ctx context.Context, pkgUpdates []PackageScoreUpdate, deployers []model.DeployerProfile) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		UPDATE packages SET package_score = ?, deployer_score = ?, deployer_tier = ? WHERE pkg_path = ?
	`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, u := range pkgUpdates {
		if _, err := stmt.ExecContext(ctx, u.PackageScore, u.DeployerScore, u.DeployerTier, u.PkgPath); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM deployers`); err != nil {
		return err
	}
	depStmt, err := tx.PrepareContext(ctx, `
		INSERT INTO deployers (`+deployerColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer func() { _ = depStmt.Close() }()

	for _, d := range deployers {
		if _, err := depStmt.ExecContext(ctx,
			d.Deployer, mustJSON(d.Namespaces), d.Tier, d.ReputationScore, d.PriorityRank,
			d.PackageCount, d.RealmCount, d.LibraryCount, d.TestedPackages, d.TotalDependents,
			d.TotalMsgCalls, d.AvgPackageScore, mustJSON(d.TopPackages), d.UpdatedAt.Format(time.RFC3339),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LoadPackageSources returns the network label, deployer, block height, and stored raw files for pkgPath.
func (s *Store) LoadPackageSources(ctx context.Context, pkgPath string) (network, deployer string, blockHeight int, files []model.SourceFile, err error) {
	if err = s.db.QueryRowContext(ctx, `SELECT network, deployer, block_height FROM packages WHERE pkg_path = ?`, pkgPath).
		Scan(&network, &deployer, &blockHeight); err != nil {
		return "", "", 0, nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT filename, is_test, content, sha256 FROM files WHERE pkg_path = ? ORDER BY filename`, pkgPath)
	if err != nil {
		return "", "", 0, nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sf model.SourceFile
		var isTest int
		if err := rows.Scan(&sf.Filename, &isTest, &sf.Content, &sf.SHA256); err != nil {
			return "", "", 0, nil, err
		}
		sf.IsTest = isTest == 1
		files = append(files, sf)
	}
	return network, deployer, blockHeight, files, rows.Err()
}

// GetExportedSymbols returns exported function, type, and value names for an indexed package.
func (s *Store) GetExportedSymbols(ctx context.Context, pkgPath string) (map[string]bool, bool) {
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM packages WHERE pkg_path = ?`, pkgPath).Scan(&exists); err != nil {
		return nil, false
	}
	syms := make(map[string]bool)
	if rows, err := s.db.QueryContext(ctx, `SELECT name FROM functions WHERE pkg_path = ? AND is_exported = 1 AND receiver = ''`, pkgPath); err == nil {
		func() {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var n string
				if rows.Scan(&n) == nil {
					syms[n] = true
				}
			}
			_ = rows.Err()
		}()
	}
	if rows, err := s.db.QueryContext(ctx, `SELECT name FROM types WHERE pkg_path = ?`, pkgPath); err == nil {
		func() {
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var n string
				if rows.Scan(&n) == nil && ast.IsExported(n) {
					syms[n] = true
				}
			}
			_ = rows.Err()
		}()
	}
	var valsJSON string
	if s.db.QueryRowContext(ctx, `SELECT values_json FROM packages WHERE pkg_path = ?`, pkgPath).Scan(&valsJSON) == nil {
		var vals []model.ValueDef
		if json.Unmarshal([]byte(valsJSON), &vals) == nil {
			for _, v := range vals {
				if ast.IsExported(v.Name) {
					syms[v.Name] = true
				}
			}
		}
	}
	return syms, true
}

// ListIndexedPaths returns the set of package paths already present in the database.
func (s *Store) ListIndexedPaths(ctx context.Context) (map[string]struct{}, error) {
	paths, err := s.ListAllPackagePaths(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		out[p] = struct{}{}
	}
	return out, nil
}

// ListAllPackagePaths returns every indexed package path in sorted order.
func (s *Store) ListAllPackagePaths(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT pkg_path FROM packages ORDER BY pkg_path`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, rows.Err()
}

// Stats returns aggregate counts across packages, deployers, findings, MsgCalls, kinds, eras, domains, security, and roles.
func (s *Store) Stats(ctx context.Context) (*model.Stats, error) {
	st := &model.Stats{
		ByKind:         map[string]int{},
		ByEra:          map[string]int{},
		ByDomain:       map[string]int{},
		ByRole:         map[string]int{},
		BySecurity:     map[string]int{},
		ByDeployerTier: map[string]int{},
	}
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM packages`).Scan(&st.TotalPackages)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM functions`).Scan(&st.TotalFunctions)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files`).Scan(&st.TotalFiles)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM deployers`).Scan(&st.TotalDeployers)
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(msg_call_count), 0) FROM packages`).Scan(&st.TotalMsgCalls)

	rows, err := s.db.QueryContext(ctx, `SELECT security_findings_json FROM packages WHERE security_findings_json != '[]'`)
	if err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var raw string
			if rows.Scan(&raw) == nil {
				var fs []model.SecurityFinding
				if json.Unmarshal([]byte(raw), &fs) == nil {
					st.TotalFindings += len(fs)
				}
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	fillGroupCounts(ctx, s.db, `SELECT kind, COUNT(*) FROM packages GROUP BY kind`, st.ByKind)
	fillGroupCounts(ctx, s.db, `SELECT era, COUNT(*) FROM packages GROUP BY era`, st.ByEra)
	fillGroupCounts(ctx, s.db, `SELECT domain, COUNT(*) FROM packages GROUP BY domain`, st.ByDomain)
	fillGroupCounts(ctx, s.db, `SELECT security_model, COUNT(*) FROM packages WHERE security_model != '' GROUP BY security_model`, st.BySecurity)
	fillGroupCounts(ctx, s.db, `SELECT primary_role, COUNT(*) FROM functions GROUP BY primary_role`, st.ByRole)
	fillGroupCounts(ctx, s.db, `SELECT tier, COUNT(*) FROM deployers GROUP BY tier`, st.ByDeployerTier)
	return st, nil
}

func (s *Store) getDeployerRow(ctx context.Context, deployer string) (*model.DeployerProfile, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+deployerColumns+` FROM deployers WHERE deployer = ?`, deployer)
	dp, err := scanDeployerRow(row)
	if err != nil {
		return nil, err
	}
	return &dp, nil
}

func (s *Store) getPackageFull(ctx context.Context, pkgPath string, includeFiles bool) (*model.Package, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+packageColumns+` FROM packages WHERE pkg_path = ?`, pkgPath)
	pkg, err := scanPackageRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("package not indexed: %s", pkgPath)
		}
		return nil, err
	}

	if includeFiles {
		if frows, err := s.db.QueryContext(ctx, `SELECT filename, is_test, content, sha256 FROM files WHERE pkg_path = ? ORDER BY filename`, pkgPath); err == nil {
			defer func() { _ = frows.Close() }()
			for frows.Next() {
				var sf model.SourceFile
				var isTest int
				if frows.Scan(&sf.Filename, &isTest, &sf.Content, &sf.SHA256) == nil {
					sf.IsTest = isTest == 1
					pkg.Files = append(pkg.Files, sf)
				}
			}
			if err := frows.Err(); err != nil {
				return nil, err
			}
		}
	}

	if trows, err := s.db.QueryContext(ctx, `SELECT name, kind, decl, doc, file, line FROM types WHERE pkg_path = ? ORDER BY file, line`, pkgPath); err == nil {
		defer func() { _ = trows.Close() }()
		for trows.Next() {
			var td model.TypeDef
			if trows.Scan(&td.Name, &td.Kind, &td.Decl, &td.Doc, &td.File, &td.Line) == nil {
				pkg.Types = append(pkg.Types, td)
			}
		}
		if err := trows.Err(); err != nil {
			return nil, err
		}
	}

	if fnrows, err := s.db.QueryContext(ctx, `SELECT `+functionColumns+` FROM functions WHERE pkg_path = ? ORDER BY file, line`, pkgPath); err == nil {
		defer func() { _ = fnrows.Close() }()
		for fnrows.Next() {
			if fn, err := scanFunctionRow(fnrows); err == nil {
				pkg.Functions = append(pkg.Functions, fn)
			}
		}
		if err := fnrows.Err(); err != nil {
			return nil, err
		}
	}

	if tlrows, err := s.db.QueryContext(ctx, `SELECT pkg_path, test_file, test_func, target_symbol, snippet FROM test_links WHERE pkg_path = ? ORDER BY test_file, test_func`, pkgPath); err == nil {
		defer func() { _ = tlrows.Close() }()
		for tlrows.Next() {
			var tl model.TestLink
			if tlrows.Scan(&tl.PkgPath, &tl.TestFile, &tl.TestFunc, &tl.TargetSymbol, &tl.Snippet) == nil {
				pkg.TestLinks = append(pkg.TestLinks, tl)
			}
		}
		if err := tlrows.Err(); err != nil {
			return nil, err
		}
	}

	return &pkg, nil
}

func (s *Store) queryPackages(ctx context.Context, query string, args ...any) ([]model.Package, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []model.Package
	for rows.Next() {
		pkg, err := scanPackageRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pkg)
	}
	return out, rows.Err()
}

func (s *Store) queryFunctions(ctx context.Context, query string, args ...any) ([]model.FunctionDef, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []model.FunctionDef
	for rows.Next() {
		fn, err := scanFunctionRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, fn)
	}
	return out, rows.Err()
}

func buildPackageWhere(f PackageFilter) ([]string, []any) {
	var where []string
	var args []any
	if f.Kind != "" {
		where = append(where, "p.kind = ?")
		args = append(args, f.Kind)
	}
	if f.Domain != "" {
		where = append(where, "(p.domain = ? OR p.sub_domain = ?)")
		args = append(args, f.Domain, f.Domain)
	}
	if f.Era != "" {
		where = append(where, "p.era = ?")
		args = append(args, f.Era)
	}
	if f.Standard != "" {
		where = append(where, "p.standards_json LIKE ?")
		args = append(args, `%"`+f.Standard+`"%`)
	}
	if f.SecurityModel != "" {
		where = append(where, "p.security_model = ?")
		args = append(args, f.SecurityModel)
	}
	if f.Deployer != "" {
		where = append(where, "(p.deployer = ? OR p.namespace = ?)")
		args = append(args, f.Deployer, f.Deployer)
	}
	if f.MinScore > 0 {
		where = append(where, "p.package_score >= ?")
		args = append(args, f.MinScore)
	}
	return where, args
}

func buildFunctionWhere(f FunctionFilter) ([]string, []any) {
	var where []string
	var args []any
	if f.Role != "" {
		where = append(where, "(fn.primary_role = ? OR fn.roles_json LIKE ?)")
		args = append(args, f.Role, `%"`+f.Role+`"%`)
	}
	if f.Capability != "" {
		where = append(where, "fn.signals_json LIKE ?")
		args = append(args, `%"`+f.Capability+`"%`)
	}
	if f.CallingConvention != "" {
		where = append(where, "fn.calling_convention = ?")
		args = append(args, f.CallingConvention)
	}
	if f.Domain != "" {
		where = append(where, "(p.domain = ? OR p.sub_domain = ?)")
		args = append(args, f.Domain, f.Domain)
	}
	if f.Era != "" {
		where = append(where, "p.era = ?")
		args = append(args, f.Era)
	}
	if f.PkgPath != "" {
		where = append(where, "fn.pkg_path = ?")
		args = append(args, f.PkgPath)
	}
	if f.CrossingOnly {
		where = append(where, "fn.is_crossing = 1")
	}
	if f.ExportedOnly {
		where = append(where, "fn.is_exported = 1")
	}
	return where, args
}

type scanner interface {
	Scan(dest ...any) error
}

func scanPackageRow(r scanner) (model.Package, error) {
	var pkg model.Package
	var kindStr, eraStr, importsJSON, valuesJSON, findingsJSON, standardsJSON, capsJSON, tagsJSON, evidenceJSON, updatedStr string
	err := r.Scan(
		&pkg.PkgPath, &pkg.Network, &kindStr, &pkg.Name, &pkg.Namespace, &pkg.Deployer, &pkg.BlockHeight,
		&pkg.Doc, &pkg.GnoMod, &importsJSON, &valuesJSON, &findingsJSON,
		&eraStr, &pkg.Domain, &pkg.SubDomain, &pkg.DomainConfidence, &pkg.SecurityModel,
		&standardsJSON, &capsJSON, &tagsJSON, &evidenceJSON,
		&pkg.PackageScore, &pkg.DeployerScore, &pkg.DeployerTier,
		&pkg.MsgCallCount, &pkg.UniqueCallers, &pkg.Summary, &updatedStr,
	)
	if err != nil {
		return model.Package{}, err
	}
	pkg.Kind = model.PackageKind(kindStr)
	pkg.Era = model.EraTag(eraStr)
	_ = json.Unmarshal([]byte(importsJSON), &pkg.Imports)
	_ = json.Unmarshal([]byte(valuesJSON), &pkg.Values)
	_ = json.Unmarshal([]byte(findingsJSON), &pkg.SecurityFindings)
	_ = json.Unmarshal([]byte(standardsJSON), &pkg.Standards)
	_ = json.Unmarshal([]byte(capsJSON), &pkg.Capabilities)
	_ = json.Unmarshal([]byte(tagsJSON), &pkg.Tags)
	_ = json.Unmarshal([]byte(evidenceJSON), &pkg.Evidence)
	pkg.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return pkg, nil
}

func scanFunctionRow(r scanner) (model.FunctionDef, error) {
	var fn model.FunctionDef
	var isExp, isCross, isTest int
	var paramsJSON, resultsJSON, signalsJSON, callersJSON, rolesJSON, evidenceJSON string
	err := r.Scan(
		&fn.ID, &fn.PkgPath, &fn.Name, &fn.Receiver, &fn.Signature, &paramsJSON, &resultsJSON, &fn.CallingConvention,
		&isExp, &isCross, &isTest, &fn.Doc, &fn.Body, &fn.File, &fn.Line,
		&signalsJSON, &callersJSON, &fn.PrimaryRole, &fn.RoleConfidence,
		&rolesJSON, &evidenceJSON, &fn.CallCount, &fn.Summary,
	)
	if err != nil {
		return model.FunctionDef{}, err
	}
	fn.IsExported = isExp == 1
	fn.IsCrossing = isCross == 1
	fn.IsTest = isTest == 1
	_ = json.Unmarshal([]byte(paramsJSON), &fn.Params)
	_ = json.Unmarshal([]byte(resultsJSON), &fn.Results)
	_ = json.Unmarshal([]byte(signalsJSON), &fn.Signals)
	_ = json.Unmarshal([]byte(callersJSON), &fn.Callers)
	_ = json.Unmarshal([]byte(rolesJSON), &fn.Roles)
	_ = json.Unmarshal([]byte(evidenceJSON), &fn.Evidence)
	return fn, nil
}

func scanDeployerRow(r scanner) (model.DeployerProfile, error) {
	var dp model.DeployerProfile
	var nsJSON, topJSON, updatedStr string
	err := r.Scan(
		&dp.Deployer, &nsJSON, &dp.Tier, &dp.ReputationScore, &dp.PriorityRank,
		&dp.PackageCount, &dp.RealmCount, &dp.LibraryCount, &dp.TestedPackages,
		&dp.TotalDependents, &dp.TotalMsgCalls, &dp.AvgPackageScore, &topJSON, &updatedStr,
	)
	if err != nil {
		return model.DeployerProfile{}, err
	}
	_ = json.Unmarshal([]byte(nsJSON), &dp.Namespaces)
	_ = json.Unmarshal([]byte(topJSON), &dp.TopPackages)
	dp.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
	return dp, nil
}

func fillGroupCounts(ctx context.Context, db *sql.DB, query string, dst map[string]int) {
	rows, err := db.QueryContext(ctx, query)
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var k string
		var n int
		if rows.Scan(&k, &n) == nil {
			dst[k] = n
		}
	}
	_ = rows.Err()
}

func prefixColumns(prefix, cols string) string {
	parts := strings.Split(cols, ",")
	for i := range parts {
		parts[i] = prefix + strings.TrimSpace(parts[i])
	}
	return strings.Join(parts, ", ")
}

func whereClause(where []string) string {
	if len(where) == 0 {
		return ""
	}
	return "WHERE " + strings.Join(where, " AND ")
}

func sanitizeFTSQuery(raw string) string {
	fields := strings.FieldsFunc(strings.TrimSpace(raw), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_'
	})
	if len(fields) == 0 {
		return ""
	}
	terms := make([]string, 0, len(fields))
	for _, tok := range fields {
		terms = append(terms, `"`+tok+`"*`)
	}
	return strings.Join(terms, " AND ")
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
