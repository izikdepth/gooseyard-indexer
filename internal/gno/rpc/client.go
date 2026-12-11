package rpc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultMainnetRPC = "https://rpc.gno.land:443"
	DefaultTestnetRPC = "https://rpc.latest.testnets.gno.land:443"
	qpathsPageLimit   = 1000
)

// NewHTTPClient returns an HTTP client preferring IPv4 to avoid broken IPv6 routes.
func NewHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     60 * time.Second,
	}
	return &http.Client{Timeout: timeout, Transport: transport}
}

// Client queries a Gno.land Tendermint2 JSON-RPC endpoint via ABCI queries.
type Client struct {
	endpoint     string
	httpClient   *http.Client
	mu           sync.Mutex
	minInterval  time.Duration
	maxRetryWait time.Duration
	nextAllowed  time.Time
}

// NewClient creates a Gno RPC client with polite default pacing.
func NewClient(endpoint string) *Client {
	if endpoint == "" {
		endpoint = DefaultMainnetRPC
	}
	return &Client{
		endpoint:     strings.TrimRight(endpoint, "/"),
		minInterval:  250 * time.Millisecond,
		maxRetryWait: 30 * time.Second,
		httpClient:   NewHTTPClient(25 * time.Second),
	}
}

// SetRateLimit sets the minimum interval between RPC requests (<=0 disables pacing).
func (c *Client) SetRateLimit(rps float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rps <= 0 {
		c.minInterval = 0
		return
	}
	c.minInterval = time.Duration(float64(time.Second) / rps)
}

// SetMaxRetryWait caps how long the client waits on a Retry-After header before failing fast.
func (c *Client) SetMaxRetryWait(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxRetryWait = d
}

type rpcRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      int            `json:"id"`
	Method  string         `json:"method"`
	Params  abciParameters `json:"params"`
}

type abciParameters struct {
	Path string `json:"path"`
	Data string `json:"data"`
}

type rpcResponse struct {
	Error  *rpcError `json:"error,omitempty"`
	Result *struct {
		Response struct {
			ResponseBase struct {
				Error any    `json:"Error"`
				Data  string `json:"Data"`
				Log   string `json:"Log"`
			} `json:"ResponseBase"`
		} `json:"response"`
	} `json:"result,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data"`
}

// QDocResponse matches the JSON structure returned by vm/qdoc.
type QDocResponse struct {
	PackagePath string      `json:"package_path"`
	PackageDoc  string      `json:"package_doc"`
	Imports     []string    `json:"imports"`
	Funcs       []QDocFunc  `json:"funcs"`
	Types       []QDocType  `json:"types"`
}

type QDocFunc struct {
	Type      string `json:"type"`
	Name      string `json:"name"`
	Crossing  bool   `json:"crossing"`
	Signature string `json:"signature"`
	Doc       string `json:"doc"`
	File      string `json:"file"`
	Line      string `json:"line"`
}

type QDocType struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Doc  string `json:"doc"`
	Kind string `json:"kind"`
}

// ABCIQuery performs a base64-encoded Tendermint2 abci_query call with rate limiting and retries.
func (c *Client) ABCIQuery(ctx context.Context, path, data string) ([]byte, error) {
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "abci_query",
		Params: abciParameters{
			Path: path,
			Data: base64.StdEncoding.EncodeToString([]byte(data)),
		},
	})
	if err != nil {
		return nil, err
	}

	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if err := c.waitTurn(ctx); err != nil {
			return nil, err
		}
		raw, retryAfter, retryable, err := c.doPost(ctx, body)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		if !retryable {
			return nil, err
		}
		backoff := retryAfter
		if backoff <= 0 {
			backoff = time.Duration(attempt+1) * 500 * time.Millisecond
		}
		if c.maxRetryWait > 0 && backoff > c.maxRetryWait {
			return nil, fmt.Errorf("rate limited by RPC (Retry-After %s exceeds max wait %s): %w", backoff.Round(time.Second), c.maxRetryWait, err)
		}
		if retryAfter > 0 {
			fmt.Fprintf(os.Stderr, "rpc rate limited; waiting %s before retry...\n", backoff.Round(time.Second))
		}
		c.pushBackoff(backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
	}
	return nil, lastErr
}

func (c *Client) waitTurn(ctx context.Context) error {
	for {
		c.mu.Lock()
		now := time.Now()
		if now.Before(c.nextAllowed) {
			wait := time.Until(c.nextAllowed)
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if c.minInterval > 0 {
			c.nextAllowed = now.Add(c.minInterval)
		}
		c.mu.Unlock()
		return nil
	}
}

func (c *Client) pushBackoff(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if until := time.Now().Add(d); until.After(c.nextAllowed) {
		c.nextAllowed = until
	}
}

func (c *Client) doPost(ctx context.Context, body []byte) ([]byte, time.Duration, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, true, err
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, true, err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		wait := parseRetryAfter(resp.Header.Get("Retry-After"))
		if wait <= 0 {
			wait = 2 * time.Second
		}
		return nil, wait, true, fmt.Errorf("rpc status 429: %s", strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode >= 500 {
		return nil, 0, true, fmt.Errorf("rpc status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, false, fmt.Errorf("rpc status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}

	var parsed rpcResponse
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return nil, 0, false, fmt.Errorf("decode rpc response: %w", err)
	}
	if parsed.Error != nil {
		return nil, 0, false, fmt.Errorf("rpc error %d: %s (%s)", parsed.Error.Code, parsed.Error.Message, parsed.Error.Data)
	}
	if parsed.Result == nil {
		return nil, 0, false, errors.New("rpc returned nil result")
	}
	rb := parsed.Result.Response.ResponseBase
	if rb.Error != nil {
		return nil, 0, false, fmt.Errorf("abci error: %v (log: %s)", rb.Error, rb.Log)
	}
	if rb.Data == "" {
		return nil, 0, false, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(rb.Data)
	if err != nil {
		return nil, 0, false, fmt.Errorf("decode base64 data: %w", err)
	}
	return decoded, 0, false, nil
}

func parseRetryAfter(val string) time.Duration {
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		return time.Duration(secs)*time.Second + 150*time.Millisecond
	}
	return 0
}

// ListPaths lists all deployed package/realm paths under prefix, subdividing if the 1,000-item cap is hit.
func (c *Client) ListPaths(ctx context.Context, prefix string) ([]string, error) {
	seen := make(map[string]struct{})
	if err := c.collectPaths(ctx, prefix, seen, 0); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out, nil
}

func (c *Client) collectPaths(ctx context.Context, prefix string, seen map[string]struct{}, depth int) error {
	raw, err := c.ABCIQuery(ctx, "vm/qpaths", prefix)
	if err != nil {
		return fmt.Errorf("qpaths %q: %w", prefix, err)
	}
	lines := splitNonEmptyLines(string(raw))
	for _, l := range lines {
		seen[l] = struct{}{}
	}
	if len(lines) >= qpathsPageLimit && depth < 4 {
		const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789_"
		for i := 0; i < len(alphabet); i++ {
			if err := c.collectPaths(ctx, prefix+string(alphabet[i]), seen, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ListFiles returns all filenames stored inside pkgPath via vm/qfile.
func (c *Client) ListFiles(ctx context.Context, pkgPath string) ([]string, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qfile", pkgPath)
	if err != nil {
		return nil, fmt.Errorf("qfile list %q: %w", pkgPath, err)
	}
	return splitNonEmptyLines(string(raw)), nil
}

// GetFile fetches the raw contents of a single file inside pkgPath via vm/qfile.
func (c *Client) GetFile(ctx context.Context, pkgPath, filename string) (string, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qfile", strings.TrimRight(pkgPath, "/")+"/"+strings.TrimLeft(filename, "/"))
	if err != nil {
		return "", fmt.Errorf("qfile read %s/%s: %w", pkgPath, filename, err)
	}
	return string(raw), nil
}

// GetDoc fetches structured package documentation from vm/qdoc.
func (c *Client) GetDoc(ctx context.Context, pkgPath string) (*QDocResponse, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qdoc", pkgPath)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("empty vm/qdoc response")
	}
	var doc QDocResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("decode vm/qdoc %q: %w", pkgPath, err)
	}
	return &doc, nil
}

func splitNonEmptyLines(s string) []string {
	parts := strings.Split(s, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
