package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gooseyard-indexer/internal/gno/verify"
	"gooseyard-indexer/internal/model"
	"gooseyard-indexer/internal/store"
)

// Client implements store.IndexReader by querying a running gooseyard HTTP API server.
// This allows `gooseyard mcp --api http://127.0.0.1:1111` to back stdio MCP clients via the API.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

var _ store.IndexReader = (*Client)(nil)

// NewClient creates an HTTP IndexReader pointing at a running gooseyard API server.
func NewClient(baseURL string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

func (c *Client) SearchPackages(ctx context.Context, f store.PackageFilter) ([]model.Package, error) {
	q := url.Values{}
	if f.Query != "" {
		q.Set("query", f.Query)
	}
	if f.Kind != "" {
		q.Set("kind", f.Kind)
	}
	if f.Domain != "" {
		q.Set("domain", f.Domain)
	}
	if f.Era != "" {
		q.Set("era", f.Era)
	}
	if f.Standard != "" {
		q.Set("standard", f.Standard)
	}
	if f.SecurityModel != "" {
		q.Set("security_model", f.SecurityModel)
	}
	if f.Deployer != "" {
		q.Set("deployer", f.Deployer)
	}
	if f.MinScore > 0 {
		q.Set("min_score", strconv.FormatFloat(f.MinScore, 'f', 2, 64))
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	var out struct {
		Packages []model.Package `json:"packages"`
	}
	if err := c.getJSON(ctx, "/api/v1/packages?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return out.Packages, nil
}

func (c *Client) SearchFunctions(ctx context.Context, f store.FunctionFilter) ([]model.FunctionDef, error) {
	q := url.Values{}
	if f.Query != "" {
		q.Set("query", f.Query)
	}
	if f.Role != "" {
		q.Set("role", f.Role)
	}
	if f.Capability != "" {
		q.Set("capability", f.Capability)
	}
	if f.CallingConvention != "" {
		q.Set("calling_convention", f.CallingConvention)
	}
	if f.Domain != "" {
		q.Set("domain", f.Domain)
	}
	if f.Era != "" {
		q.Set("era", f.Era)
	}
	if f.PkgPath != "" {
		q.Set("pkg", f.PkgPath)
	}
	if f.CrossingOnly {
		q.Set("crossing", "true")
	}
	if f.ExportedOnly {
		q.Set("exported", "true")
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	var out struct {
		Functions []model.FunctionDef `json:"functions"`
	}
	if err := c.getJSON(ctx, "/api/v1/functions?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return out.Functions, nil
}

func (c *Client) GetContractBundle(ctx context.Context, pkgPath string, includeFiles bool) (*model.ContextBundle, error) {
	q := url.Values{}
	q.Set("pkg", pkgPath)
	if includeFiles {
		q.Set("files", "true")
	}
	var bundle model.ContextBundle
	if err := c.getJSON(ctx, "/api/v1/packages/context?"+q.Encode(), &bundle); err != nil {
		return nil, err
	}
	return &bundle, nil
}

func (c *Client) GetFunctionDetails(ctx context.Context, fnID string) (*model.FunctionDef, []model.TestLink, []model.CallerSnippet, error) {
	q := url.Values{}
	q.Set("id", fnID)
	var out struct {
		Function       *model.FunctionDef    `json:"function"`
		TestLinks      []model.TestLink      `json:"test_links"`
		CallerExamples []model.CallerSnippet `json:"caller_examples"`
	}
	if err := c.getJSON(ctx, "/api/v1/functions/details?"+q.Encode(), &out); err != nil {
		return nil, nil, nil, err
	}
	return out.Function, out.TestLinks, out.CallerExamples, nil
}

// VerifyCode forwards a Gno verification request to POST /api/v1/verify.
func (c *Client) VerifyCode(ctx context.Context, vReq verify.Request) (verify.Result, error) {
	body, err := json.Marshal(vReq)
	if err != nil {
		return verify.Result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/verify", bytes.NewReader(body))
	if err != nil {
		return verify.Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return verify.Result{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	var out verify.Result
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return verify.Result{}, err
	}
	return out, nil
}

func (c *Client) ListDeployers(ctx context.Context, tier string, limit int) ([]model.DeployerProfile, error) {
	q := url.Values{}
	if tier != "" {
		q.Set("tier", tier)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	var out struct {
		Deployers []model.DeployerProfile `json:"deployers"`
	}
	if err := c.getJSON(ctx, "/api/v1/deployers?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return out.Deployers, nil
}

func (c *Client) GetDeployerProfile(ctx context.Context, deployerOrNamespace string) (*model.DeployerProfile, []model.Package, error) {
	q := url.Values{}
	q.Set("id", deployerOrNamespace)
	var out struct {
		Deployer *model.DeployerProfile `json:"deployer"`
		Packages []model.Package        `json:"packages"`
	}
	if err := c.getJSON(ctx, "/api/v1/deployers/details?"+q.Encode(), &out); err != nil {
		return nil, nil, err
	}
	return out.Deployer, out.Packages, nil
}

func (c *Client) Stats(ctx context.Context) (*model.Stats, error) {
	var st model.Stats
	if err := c.getJSON(ctx, "/api/v1/stats", &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (c *Client) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("api %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return json.Unmarshal(raw, dst)
}
