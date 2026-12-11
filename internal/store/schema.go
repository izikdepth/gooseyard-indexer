package store

const sqliteSchemaDDL = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
	pkg_path TEXT PRIMARY KEY,
	network TEXT NOT NULL,
	kind TEXT NOT NULL,
	name TEXT NOT NULL,
	namespace TEXT NOT NULL DEFAULT '',
	deployer TEXT NOT NULL DEFAULT '',
	block_height INTEGER NOT NULL DEFAULT 0,
	doc TEXT NOT NULL DEFAULT '',
	gnomod_toml TEXT NOT NULL DEFAULT '',
	imports_json TEXT NOT NULL DEFAULT '[]',
	values_json TEXT NOT NULL DEFAULT '[]',
	security_findings_json TEXT NOT NULL DEFAULT '[]',
	era TEXT NOT NULL,
	domain TEXT NOT NULL,
	sub_domain TEXT NOT NULL DEFAULT '',
	domain_confidence REAL NOT NULL,
	security_model TEXT NOT NULL DEFAULT '',
	standards_json TEXT NOT NULL DEFAULT '[]',
	capabilities_json TEXT NOT NULL DEFAULT '[]',
	tags_json TEXT NOT NULL DEFAULT '[]',
	evidence_json TEXT NOT NULL DEFAULT '[]',
	package_score REAL NOT NULL DEFAULT 0,
	deployer_score REAL NOT NULL DEFAULT 0,
	deployer_tier TEXT NOT NULL DEFAULT '',
	msg_call_count INTEGER NOT NULL DEFAULT 0,
	unique_callers INTEGER NOT NULL DEFAULT 0,
	embedding BLOB,
	summary TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS deployers (
	deployer TEXT PRIMARY KEY,
	namespaces_json TEXT NOT NULL DEFAULT '[]',
	tier TEXT NOT NULL DEFAULT 'C',
	reputation_score REAL NOT NULL DEFAULT 0,
	priority_rank INTEGER NOT NULL DEFAULT 0,
	package_count INTEGER NOT NULL DEFAULT 0,
	realm_count INTEGER NOT NULL DEFAULT 0,
	library_count INTEGER NOT NULL DEFAULT 0,
	tested_packages INTEGER NOT NULL DEFAULT 0,
	total_dependents INTEGER NOT NULL DEFAULT 0,
	total_msg_calls INTEGER NOT NULL DEFAULT 0,
	avg_package_score REAL NOT NULL DEFAULT 0,
	top_packages_json TEXT NOT NULL DEFAULT '[]',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
	pkg_path TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	filename TEXT NOT NULL,
	is_test INTEGER NOT NULL,
	content TEXT NOT NULL,
	sha256 TEXT NOT NULL,
	PRIMARY KEY (pkg_path, filename)
);

CREATE TABLE IF NOT EXISTS types (
	pkg_path TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	name TEXT NOT NULL,
	kind TEXT NOT NULL,
	decl TEXT NOT NULL,
	doc TEXT NOT NULL DEFAULT '',
	file TEXT NOT NULL,
	line INTEGER NOT NULL,
	PRIMARY KEY (pkg_path, name, file, line)
);

CREATE TABLE IF NOT EXISTS functions (
	id TEXT PRIMARY KEY,
	pkg_path TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	name TEXT NOT NULL,
	receiver TEXT NOT NULL DEFAULT '',
	signature TEXT NOT NULL,
	params_json TEXT NOT NULL DEFAULT '[]',
	results_json TEXT NOT NULL DEFAULT '[]',
	calling_convention TEXT NOT NULL DEFAULT '',
	is_exported INTEGER NOT NULL,
	is_crossing INTEGER NOT NULL,
	is_test INTEGER NOT NULL,
	doc TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL DEFAULT '',
	file TEXT NOT NULL,
	line INTEGER NOT NULL,
	signals_json TEXT NOT NULL DEFAULT '{}',
	callers_json TEXT NOT NULL DEFAULT '[]',
	primary_role TEXT NOT NULL,
	role_confidence REAL NOT NULL,
	roles_json TEXT NOT NULL DEFAULT '[]',
	evidence_json TEXT NOT NULL DEFAULT '[]',
	call_count INTEGER NOT NULL DEFAULT 0,
	embedding BLOB,
	summary TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_functions_pkg ON functions(pkg_path);
CREATE INDEX IF NOT EXISTS idx_functions_role ON functions(primary_role);
CREATE INDEX IF NOT EXISTS idx_packages_domain ON packages(domain);
CREATE INDEX IF NOT EXISTS idx_packages_era ON packages(era);

CREATE TABLE IF NOT EXISTS dependencies (
	pkg_path TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	import_path TEXT NOT NULL,
	PRIMARY KEY (pkg_path, import_path)
);
CREATE INDEX IF NOT EXISTS idx_dependencies_import ON dependencies(import_path);

CREATE TABLE IF NOT EXISTS test_links (
	pkg_path TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	test_file TEXT NOT NULL,
	test_func TEXT NOT NULL,
	target_symbol TEXT NOT NULL,
	snippet TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (pkg_path, test_file, test_func, target_symbol)
);

CREATE TABLE IF NOT EXISTS cross_calls (
	caller_pkg TEXT NOT NULL REFERENCES packages(pkg_path) ON DELETE CASCADE,
	caller_func TEXT NOT NULL,
	target_pkg TEXT NOT NULL,
	target_symbol TEXT NOT NULL,
	file TEXT NOT NULL,
	line INTEGER NOT NULL,
	snippet TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (caller_pkg, caller_func, target_pkg, target_symbol)
);
CREATE INDEX IF NOT EXISTS idx_cross_calls_target ON cross_calls(target_pkg, target_symbol);

CREATE VIRTUAL TABLE IF NOT EXISTS packages_fts USING fts5(
	pkg_path,
	domain,
	doc,
	imports,
	tags,
	summary
);

CREATE VIRTUAL TABLE IF NOT EXISTS functions_fts USING fts5(
	id UNINDEXED,
	pkg_path,
	name,
	receiver,
	signature,
	primary_role,
	roles,
	doc,
	summary,
	body
);
`
