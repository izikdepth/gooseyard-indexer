package scheduler

import (
	"context"
	"sync"
	"time"

	"gooseyard-indexer/internal/export"
	"gooseyard-indexer/internal/gno/ingest"
	"gooseyard-indexer/internal/gno/score"
	"gooseyard-indexer/internal/store"
)

// ScanRecord captures the outcome of a single scheduled or manual blockchain scan + sort run.
type ScanRecord struct {
	Trigger        string `json:"trigger"` // scheduled, startup, manual
	Source         string `json:"source"`
	NewPackages    int    `json:"new_packages"`
	TotalDeployers int    `json:"total_deployers"`
	Exported       int    `json:"exported,omitempty"`
	Errors         int    `json:"errors"`
	ErrorMsg       string `json:"error,omitempty"`
	StartedAt      string `json:"started_at"`
	EndedAt        string `json:"ended_at,omitempty"`
	DurationMs     int64  `json:"duration_ms,omitempty"`
}

// Config configures the autonomous periodic blockchain scanner and sorter.
type Config struct {
	Interval    time.Duration
	ScanOnStart bool
	Source      string
	Endpoint    string
	Network     string
	ExportDir   string
}

// Status exposes live state and recent scan history for /api/v1/health and /api/v1/scheduler.
type Status struct {
	Enabled    bool         `json:"enabled"`
	Running    bool         `json:"running"`
	Interval   string       `json:"interval"`
	NextScanAt string       `json:"next_scan_at,omitempty"`
	TotalScans int          `json:"total_scans"`
	LastScan   *ScanRecord  `json:"last_scan,omitempty"`
	History    []ScanRecord `json:"history,omitempty"`
}

// Scanner periodically scans the blockchain, prioritizes high-reliability deployers,
// classifies new contracts, and recomputes package/deployer reliability rankings.
type Scanner struct {
	store *store.Store
	cfg   Config

	mu         sync.Mutex
	running    bool
	nextScanAt time.Time
	totalScans int
	history    []ScanRecord
}

// New creates a Scanner; Interval <= 0 disables periodic background ticks (manual triggers still work).
func New(st *store.Store, cfg Config) *Scanner {
	if cfg.Source == "" {
		cfg.Source = "graphql"
	}
	if cfg.Network == "" {
		cfg.Network = "mainnet"
	}
	return &Scanner{
		store: st,
		cfg:   cfg,
	}
}

// Start runs the periodic scan loop in the foreground until ctx is canceled.
func (s *Scanner) Start(ctx context.Context) {
	if s.cfg.ScanOnStart {
		_, _ = s.RunOnce(ctx, "startup", ingest.SyncOptions{
			Source:   s.cfg.Source,
			Endpoint: s.cfg.Endpoint,
			Network:  s.cfg.Network,
		})
	}
	if s.cfg.Interval <= 0 {
		<-ctx.Done()
		return
	}

	s.setNextScan(time.Now().UTC().Add(s.cfg.Interval))
	ticker := time.NewTicker(s.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = s.RunOnce(ctx, "scheduled", ingest.SyncOptions{
				Source:   s.cfg.Source,
				Endpoint: s.cfg.Endpoint,
				Network:  s.cfg.Network,
			})
			s.setNextScan(time.Now().UTC().Add(s.cfg.Interval))
		}
	}
}

// RunOnce executes a single serialized ingest + reliability sort (+ optional export) cycle.
func (s *Scanner) RunOnce(ctx context.Context, trigger string, opts ingest.SyncOptions) (ScanRecord, bool) {
	s.mu.Lock()
	if s.running {
		var last ScanRecord
		if len(s.history) > 0 {
			last = s.history[len(s.history)-1]
		}
		s.mu.Unlock()
		return last, false
	}
	s.running = true
	s.mu.Unlock()

	start := time.Now().UTC()
	if opts.Source == "" {
		opts.Source = s.cfg.Source
	}
	if opts.Network == "" {
		opts.Network = s.cfg.Network
	}
	if opts.Endpoint == "" {
		opts.Endpoint = s.cfg.Endpoint
	}

	rec := ScanRecord{
		Trigger:   trigger,
		Source:    opts.Source,
		StartedAt: start.Format(time.RFC3339),
	}

	defer func() {
		end := time.Now().UTC()
		rec.EndedAt = end.Format(time.RFC3339)
		rec.DurationMs = end.Sub(start).Milliseconds()

		s.mu.Lock()
		s.running = false
		s.totalScans++
		s.history = append(s.history, rec)
		if len(s.history) > 20 {
			s.history = s.history[len(s.history)-20:]
		}
		s.mu.Unlock()
	}()

	syncRes, err := ingest.Sync(ctx, s.store, opts)
	rec.NewPackages = syncRes.Indexed
	rec.Errors = len(syncRes.Errors)
	if err != nil {
		rec.ErrorMsg = err.Error()
	} else if len(syncRes.Errors) > 0 {
		rec.ErrorMsg = syncRes.Errors[0].Error()
	}

	// Always run the deployer & package reliability sorting algorithm after a scan.
	if deployers, scoreErr := score.RecomputeAll(ctx, s.store); scoreErr != nil {
		if rec.ErrorMsg == "" {
			rec.ErrorMsg = scoreErr.Error()
		}
	} else {
		rec.TotalDeployers = len(deployers)
	}

	if s.cfg.ExportDir != "" && (syncRes.Indexed > 0 || trigger == "manual") {
		if n, expErr := export.ExportAll(ctx, s.store, s.cfg.ExportDir); expErr == nil {
			rec.Exported = n
		}
	}

	return rec, true
}

// Status returns a snapshot of the scheduler's configuration, state, and recent scans.
func (s *Scanner) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := Status{
		Enabled:    s.cfg.Interval > 0,
		Running:    s.running,
		Interval:   s.cfg.Interval.String(),
		TotalScans: s.totalScans,
	}
	if !s.nextScanAt.IsZero() && s.cfg.Interval > 0 {
		st.NextScanAt = s.nextScanAt.Format(time.RFC3339)
	}
	if len(s.history) > 0 {
		last := s.history[len(s.history)-1]
		st.LastScan = &last
		st.History = make([]ScanRecord, len(s.history))
		copy(st.History, s.history)
	}
	return st
}

func (s *Scanner) setNextScan(t time.Time) {
	s.mu.Lock()
	s.nextScanAt = t
	s.mu.Unlock()
}
