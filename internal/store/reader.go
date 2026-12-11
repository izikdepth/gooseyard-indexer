package store

import (
	"context"

	"gooseyard-indexer/internal/model"
)

// IndexReader abstracts read/search operations over either local SQLite or the HTTP API.
type IndexReader interface {
	SearchPackages(ctx context.Context, f PackageFilter) ([]model.Package, error)
	SearchFunctions(ctx context.Context, f FunctionFilter) ([]model.FunctionDef, error)
	GetContractBundle(ctx context.Context, pkgPath string, includeFiles bool) (*model.ContextBundle, error)
	GetFunctionDetails(ctx context.Context, fnID string) (*model.FunctionDef, []model.TestLink, []model.CallerSnippet, error)
	ListDeployers(ctx context.Context, tier string, limit int) ([]model.DeployerProfile, error)
	GetDeployerProfile(ctx context.Context, deployerOrNamespace string) (*model.DeployerProfile, []model.Package, error)
	Stats(ctx context.Context) (*model.Stats, error)
}
