// Package scanner orchestrates a full hunt: generate candidates, probe them,
// expand around hits, rate the survivors, and rank the result.
package scanner

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Qezawat/IP-ROCKER/internal/cfranges"
	"github.com/Qezawat/IP-ROCKER/internal/netports"
	"github.com/Qezawat/IP-ROCKER/internal/probe"
	"github.com/Qezawat/IP-ROCKER/internal/reputation"
	"github.com/Qezawat/IP-ROCKER/internal/score"
)

// Phase identifies which stage of the hunt is running, for progress reporting.
type Phase int

const (
	PhaseIdle Phase = iota
	PhaseProbing
	PhaseNeighbors
	PhaseDeep
	PhaseReputation
	PhaseDone
)

func (p Phase) String() string {
	switch p {
	case PhaseProbing:
		return "probing"
	case PhaseNeighbors:
		return "expanding around hits"
	case PhaseDeep:
		return "phase 2 · deep testing"
	case PhaseReputation:
		return "checking reputation"
	case PhaseDone:
		return "done"
	default:
		return "idle"
	}
}

// Options configures a hunt.
type Options struct {
	// Count is how many addresses to probe in the first pass.
	Count int
	// Concurrency is how many probes run at once.
	Concurrency int
	// Probe describes the per-address measurement.
	Probe probe.Config
	// Criteria decides what counts as usable.
	Criteria score.Criteria

	// Ports is the set of edge ports to probe on every address. Empty falls
	// back to Probe.Port alone. Selecting several ports multiplies the work,
	// so the count is interpreted as addresses, not as probes.
	Ports []int

	// Ranges controls candidate generation.
	Ranges cfranges.Options

	// NeighborRadius and NeighborPerHit control expansion around a hit. A
	// working edge address usually has working neighbours, so this converts
	// a handful of lucky draws into a usable list.
	NeighborRadius int
	NeighborPerHit int
	NeighborMax    int

	// DeepMax caps how many answering addresses get the Phase 2 deep checks
	// (idle hold, download, upload, WebSocket), fastest first. When TopN > 0
	// it is lowered to TopN. DeepConcurrency
	// is how many run at once; it is kept low on purpose so throughput is not
	// split across dozens of parallel transfers.
	DeepMax         int
	DeepConcurrency int

	// TopN, when > 0, caps how many candidates are kept for the report and
	// export. It mirrors the TUI's "Phase 2 picks" — the scan still probes
	// Count addresses, but only the best TopN are surfaced.
	TopN int

	// ExportMode selects what the textual export contains. "working" keeps only
	// addresses that passed every check (the Phase 2 output); "phase1" keeps all
	// candidates that answered. The mobile UI exposes both as copy buttons.
	ExportMode string

	// Reputation, when true, enriches each candidate with an IP-reputation
	// lookup after ranking. It is best-effort: a provider outage sets
	// Report.ReputationError instead of failing the scan.
	Reputation bool

	// Report receives progress updates. It is called from worker goroutines,
	// so implementations must be safe for concurrent use.
	Report func(Progress)
	// OnHit is called as soon as an address passes the probe stage, before
	// rating, so a UI can show results streaming in.
	OnHit func(*score.Candidate)
}

// WithDefaults fills unset fields.
func (o Options) WithDefaults() Options {
	if o.Count <= 0 {
		o.Count = 500
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 64
	}
	o.Probe = o.Probe.WithDefaults()
	if len(o.Ports) == 0 {
		o.Ports = []int{o.Probe.Port}
	} else {
		o.Ports = netports.Normalise(o.Ports)
	}
	if o.NeighborRadius <= 0 {
		o.NeighborRadius = 24
	}
	if o.NeighborPerHit <= 0 {
		o.NeighborPerHit = 8
	}
	if o.NeighborMax <= 0 {
		o.NeighborMax = 300
	}
	if o.DeepMax <= 0 {
		o.DeepMax = 120
	}
	// With a TopN set, only the TopN fastest answering addresses get the
	// Phase 2 deep checks; the rest are not worth the time.
	if o.TopN > 0 && o.DeepMax > o.TopN {
		o.DeepMax = o.TopN
	}
	if o.DeepConcurrency <= 0 {
		o.DeepConcurrency = 8
	}
	// The address family is chosen by the caller (Ranges.IPv4 / Ranges.IPv6).
	if !o.Ranges.IPv4 && !o.Ranges.IPv6 {
		o.Ranges.IPv4 = true // default family when the caller chose none
	}
	if o.Criteria.Weights == (score.Weights{}) {
		o.Criteria = score.DefaultCriteria()
	}
	return o
}

// Progress is a snapshot of an in-flight hunt.
type Progress struct {
	Phase    Phase
	Tested   int64
	Total    int64
	Hits     int64
	InFlight int64
	// Message carries a human-readable note.
	Message string
}

// Report summarises a finished hunt.
type Report struct {
	Candidates []*score.Candidate
	Tested     int64
	Hits       int64
	Duration   time.Duration
	// ReputationError is non-empty when reputation lookups were requested but
	// the provider could not be reached, so the results are not reputation-verified.
	ReputationError string
	// Answered is every candidate that answered, before the TopN cut. Phase 1
	// exports read it; Candidates holds only the Phase 2 picks when TopN is set.
	Answered []*score.Candidate
}

// Clean returns only the candidates that passed every requirement.
func (r *Report) Clean() []*score.Candidate {
	var out []*score.Candidate
	for _, c := range r.Candidates {
		if c.Healthy {
			out = append(out, c)
		}
	}
	return out
}

// ExportText renders candidates as one endpoint per line. mode selects what is
// included: "working" keeps only the addresses that passed every check (the
// Phase 2 output), anything else keeps every candidate that answered (Phase 1).
// limit, when > 0, caps the number of lines to the highest-scoring candidates.
func (r *Report) ExportText(mode string, limit int) string {
	cands := r.Candidates
	if mode == "working" {
		cands = r.Clean()
	}
	if limit > 0 && len(cands) > limit {
		cands = cands[:limit]
	}
	lines := make([]string, 0, len(cands))
	for _, c := range cands {
		lines = append(lines, c.Endpoint)
	}
	return strings.Join(lines, "\n")
}

// Scanner runs hunts.
type Scanner struct {
	opts Options

	tested   atomic.Int64
	hits     atomic.Int64
	inFlight atomic.Int64
}

// New builds a Scanner.
func New(opts Options) *Scanner {
	// Defaults were never applied before, which silently disabled neighbour
	// expansion (NeighborMax 0) for every app scan.
	return &Scanner{opts: opts.WithDefaults()}
}

// Run executes a full hunt and blocks until it finishes or ctx is cancelled.
func (s *Scanner) Run(ctx context.Context) (*Report, error) {
	start := time.Now()
	s.tested.Store(0)
	s.hits.Store(0)
	s.inFlight.Store(0)

	src, err := cfranges.NewSource(s.opts.Ranges)
	if err != nil {
		return nil, err
	}

	// Built-in IPv6 synthesis is pointless on a network with no IPv6 route:
	// every such probe would burn a full dial timeout and could never
	// answer, which reads to the user as "IPv6 never works". One short
	// preflight dial to a well-known Cloudflare IPv6 address tells us
	// which situation we are in. OnlyExtra scopes are exempt — the user
	// listed those ranges explicitly, so they are always tried.
	if s.opts.Ranges.IPv6 && !s.opts.Ranges.OnlyExtra && ctx.Err() == nil {
		if !ipv6Reachable(ctx) {
			s.report(Progress{Message: "IPv6 is not reachable on this network (no IPv6 route to Cloudflare), " +
				"so built-in IPv6 addresses are skipped. IPv4 scanning continues; your own IPv6 ranges, if any, are still tried."})
			if src.HasIPv4() {
				src.DisableIPv6()
			}
		}
	}

	// A scan of only a short custom list (a few pasted IPs, an ips.txt) holds
	// fewer addresses than the requested count. Cap the count at the list's
	// size so the progress bar reaches 100% and the sweep ends as soon as
	// every address is probed, instead of redrawing duplicates.
	count := s.opts.Count
	if s.opts.Ranges.OnlyExtra && count > 0 {
		if n := cfranges.AddressCount(s.opts.Ranges.ExtraCIDRs, count); n > 0 && n < count {
			count = n
		}
	}

	var (
		mu      sync.Mutex
		results []*probe.Result
	)
	collect := func(r *probe.Result) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}

	// Pass 1: weighted random sweep.
	// Total counts probes, not addresses, so selecting several ports is
	// reflected honestly in the progress bar rather than overshooting 100%.
	s.report(Progress{
		Phase: PhaseProbing,
		Total: int64(count) * int64(len(s.opts.Ports)),
	})
	// Phase 1 is a fast reachability sweep: TLS + /cdn-cgi/trace only. The
	// expensive checks run in Phase 2 on the addresses that answered.
	deepCfg := s.opts.Probe
	quick := s.opts.Probe.Quick()
	done := ctx.Done()
	stream := src.Stream(done, count)
	hitIPs := s.probeStream(ctx, stream, quick, PhaseProbing, collect)

	// Pass 2: expand around every address that answered, since Cloudflare
	// allocates working edges in contiguous runs.
	if len(hitIPs) > 0 && s.opts.NeighborMax > 0 && ctx.Err() == nil {
		var neighbors []net.IP
		seen := make(map[string]struct{}, len(results))
		// Seed with every address pass 1 already probed, not only the hits, so a
		// neighbour that failed once is not probed again and reported twice.
		mu.Lock()
		for _, r := range results {
			seen[r.IP.String()] = struct{}{}
		}
		mu.Unlock()
		for _, ip := range hitIPs {
			seen[ip.String()] = struct{}{}
		}
		for _, ip := range hitIPs {
			if len(neighbors) >= s.opts.NeighborMax {
				break
			}
			for _, n := range src.NeighborsOf(ip, s.opts.NeighborRadius, s.opts.NeighborPerHit) {
				if _, dup := seen[n.String()]; dup {
					continue
				}
				seen[n.String()] = struct{}{}
				neighbors = append(neighbors, n)
				if len(neighbors) >= s.opts.NeighborMax {
					break
				}
			}
		}
		if len(neighbors) > 0 {
			s.report(Progress{
				Phase:  PhaseNeighbors,
				Tested: s.tested.Load(),
				Total:  s.tested.Load() + int64(len(neighbors))*int64(len(s.opts.Ports)),
				Hits:   s.hits.Load(),
			})
			ch := make(chan net.IP, len(neighbors))
			for _, n := range neighbors {
				ch <- n
			}
			close(ch)
			s.probeStream(ctx, ch, quick, PhaseNeighbors, collect)
		}
	}

	mu.Lock()
	snapshot := make([]*probe.Result, 0, len(results))
	for _, r := range results {
		// Only addresses that answered at least once are results. Keeping the
		// dead ones made "answered" and the copy buttons hold every scanned IP.
		if anyOk(r) {
			snapshot = append(snapshot, r)
		}
	}
	mu.Unlock()

	// Phase 2: deep checks on the fastest answering addresses, at low
	// concurrency so the throughput numbers are real.
	if deepCfg.Mode == probe.ModeHTTP && deepCfg.NeedsDeep() && ctx.Err() == nil {
		s.deepTest(ctx, snapshot, deepCfg)
	}

	cands := make([]*score.Candidate, 0, len(snapshot))
	for _, r := range snapshot {
		c := score.Evaluate(r, s.opts.Criteria)
		if deepCfg.Mode == probe.ModeHTTP && deepCfg.NeedsDeep() && r.Deep == nil {
			// Not verified by Phase 2 (outside the deep-test budget, or the
			// scan was stopped first). Strict mode only recommends verified
			// addresses; otherwise an answering edge stays usable and simply
			// ranks below the measured ones.
			c.Notes = append(c.Notes, "not deep-tested")
			// With TopN set, the picks are exactly the deep-tested ones.
			if crit := s.opts.Criteria; s.opts.TopN > 0 || crit.RequireHold || crit.RequireWebSocket || crit.MinDownloadKBps > 0 {
				c.Healthy = false
			}
		}
		cands = append(cands, c)
	}
	score.Rank(cands)

	// Long-test the top healthy candidates before TopN is applied. The 3 s
	// idle hold in the regular probe cannot catch filters that reset a
	// session after 10-15 s of real traffic.
	if s.opts.Probe.LongTest && s.opts.Probe.LongTestDuration > 0 && ctx.Err() == nil {
		s.longTestTop(ctx, cands)
		score.Rank(cands)
	}

	// Reputation enrichment is best-effort and never fails the scan.
	var repErr string
	if s.opts.Reputation && ctx.Err() == nil {
		pool := healthyPool(cands, reputationPool)
		s.report(Progress{Phase: PhaseReputation, Total: int64(len(pool)), Hits: s.hits.Load()})
		repErr = s.enrichReputation(ctx, pool)
		score.Rank(cands)
	}

	// Answered is every address that answered (Phase 1), ranked.
	answered := append([]*score.Candidate(nil), cands...)
	// Candidates is the Phase 2 output: usable addresses only, capped at TopN.
	cands = phase2Top(cands, s.opts.TopN)

	s.report(Progress{Phase: PhaseDone, Tested: s.tested.Load(), Hits: s.hits.Load()})

	return &Report{
		Candidates:      cands,
		Tested:          s.tested.Load(),
		Hits:            s.hits.Load(),
		Duration:        time.Since(start),
		ReputationError: repErr,
		Answered:        answered,
	}, nil
}

// deepTest runs probe.Deep on up to DeepMax of the fastest results and stores
// the outcome on each result.
func (s *Scanner) deepTest(ctx context.Context, results []*probe.Result, cfg probe.Config) {
	order := make([]*probe.Result, len(results))
	copy(order, results)
	sort.SliceStable(order, func(i, j int) bool { return bestLatency(order[i]) < bestLatency(order[j]) })
	if len(order) > s.opts.DeepMax {
		order = order[:s.opts.DeepMax]
	}
	total := int64(len(order))
	var done atomic.Int64
	s.report(Progress{Phase: PhaseDeep, Total: total, Hits: s.hits.Load()})

	// When the download test fails on every early edge, the speed-test hosts
	// are unreachable on this network (filtered), not the edges broken. Stop
	// spending time on it and stop rejecting edges for it.
	var dlOK, dlFail atomic.Int64
	speedBlocked := func() bool { return dlOK.Load() == 0 && dlFail.Load() >= deepSpeedProbe }

	sem := make(chan struct{}, s.opts.DeepConcurrency)
	var wg sync.WaitGroup
	for _, r := range order {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		s.inFlight.Add(1)
		go func(r *probe.Result) {
			defer func() {
				<-sem
				s.inFlight.Add(-1)
				wg.Done()
			}()
			c := cfg
			c.Port = r.Port
			if speedBlocked() {
				c.DownloadBytes = 0
			}
			att := probe.Deep(ctx, r.IP, c)
			if att.DownloadTested {
				if att.DownloadBps > 0 {
					dlOK.Add(1)
				} else {
					dlFail.Add(1)
				}
			}
			if ctx.Err() == nil {
				r.Deep = &att
			}
			s.report(Progress{
				Phase:    PhaseDeep,
				Tested:   done.Add(1),
				Total:    total,
				Hits:     s.hits.Load(),
				InFlight: s.inFlight.Load(),
			})
		}(r)
	}
	wg.Wait()

	if dlOK.Load() == 0 && dlFail.Load() > 0 {
		const note = "download skipped: speed test unreachable on this network"
		for _, r := range order {
			d := r.Deep
			if d == nil {
				continue
			}
			if strings.HasPrefix(d.Err, "download") {
				d.Err = ""
			}
			d.DownloadTested = false
			if d.Note == "" {
				d.Note = note
			} else {
				d.Note = note + "; " + d.Note
			}
		}
		s.report(Progress{Message: "Speed test hosts are unreachable on this network, so download speed was not measured."})
	}
}

// deepSpeedProbe is how many deep tests must fail their download, with none
// succeeding, before the download test is treated as blocked network-wide.
const deepSpeedProbe = 8

// bestLatency is the fastest successful sample of a result.
func bestLatency(r *probe.Result) time.Duration {
	best := time.Duration(1<<62 - 1)
	for _, a := range r.Attempts {
		if a.Ok() && a.Latency < best {
			best = a.Latency
		}
	}
	return best
}

// reputationPool caps how many of the best healthy candidates get a reputation
// lookup. Each lookup is a request, so the pool is bounded.
const reputationPool = 60

// healthyPool returns up to max of the best healthy candidates, preserving order.
func healthyPool(cands []*score.Candidate, max int) []*score.Candidate {
	pool := make([]*score.Candidate, 0, max)
	for _, c := range cands {
		if c.Healthy {
			pool = append(pool, c)
			if len(pool) >= max {
				break
			}
		}
	}
	return pool
}

// phase2Top returns the highest-ranked healthy candidates. The input is already
// ranked best-first; rejected candidates are excluded rather than used as padding.
func phase2Top(cands []*score.Candidate, topN int) []*score.Candidate {
	if topN <= 0 {
		return cands
	}
	clean := make([]*score.Candidate, 0, len(cands))
	for _, c := range cands {
		if c.Healthy {
			clean = append(clean, c)
		}
	}
	if topN > 0 && len(clean) > topN {
		clean = clean[:topN]
	}
	return clean
}

// probeStream probes every address arriving on src and returns those that
// answered, for neighbour expansion.
func (s *Scanner) probeStream(ctx context.Context, src <-chan net.IP, probeCfg probe.Config, phase Phase, collect func(*probe.Result)) []net.IP {
	sem := make(chan struct{}, s.opts.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var hits []net.IP
	seenHit := make(map[string]struct{})

	for ip := range src {
		if ctx.Err() != nil {
			break
		}
		// Every selected port is a separate probe of the same address. They are
		// dispatched independently so one slow port does not stall the others.
		for _, port := range s.opts.Ports {
			if ctx.Err() != nil {
				break
			}
			sem <- struct{}{}
			wg.Add(1)
			s.inFlight.Add(1)

			go func(ip net.IP, port int) {
				defer func() {
					<-sem
					s.inFlight.Add(-1)
					wg.Done()
				}()

				cfg := probeCfg
				cfg.Port = port

				r := probe.Probe(ctx, ip, cfg)
				s.tested.Add(1)
				collect(r)

				if anyOk(r) {
					s.hits.Add(1)
					// Neighbour expansion works on addresses, so an address that
					// answered on several ports is only queued once.
					key := ip.String()
					mu.Lock()
					if _, dup := seenHit[key]; !dup {
						seenHit[key] = struct{}{}
						hits = append(hits, ip)
					}
					mu.Unlock()
					if s.opts.OnHit != nil {
						s.opts.OnHit(score.Evaluate(r, s.opts.Criteria))
					}
				}
				s.report(Progress{
					Phase:    phase,
					Hits:     s.hits.Load(),
					Tested:   s.tested.Load(),
					InFlight: s.inFlight.Load(),
				})
			}(ip, port)
		}
	}

	wg.Wait()
	return hits
}

// ipv6Reachable reports whether a bare TCP dial to a well-known Cloudflare
// IPv6 edge address completes. cloudflare.com's address is used because it is
// assigned and answering wherever IPv6 routing to Cloudflare exists; the dial
// is deliberately just TCP (no TLS), so a filtering middlebox that resets
// later stages does not masquerade as "no route".
func ipv6Reachable(ctx context.Context) bool {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(dialCtx, "tcp6", "[2606:4700::6810:84e5]:443")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Scanner) report(p Progress) {
	if s.opts.Report != nil {
		s.opts.Report(p)
	}
}

func anyOk(r *probe.Result) bool {
	if r == nil {
		return false
	}
	for _, a := range r.Attempts {
		if a.Ok() {
			return true
		}
	}
	return false
}

// longTestTop runs a long-duration test on the top healthy candidates.
//
// The test runs on a bounded pool (the 8 best healthy candidates) so a 5k
// scan does not balloon into hours of work. Failed long tests demote the
// candidate to unhealthy with a note explaining why; the report can then
// show "this looked fast but the connection died under sustained load".
// Run in parallel, since each test is independent and slow.
func (s *Scanner) longTestTop(ctx context.Context, cands []*score.Candidate) {
	const longTestPool = 8
	pool := make([]*score.Candidate, 0, longTestPool)
	for _, c := range cands {
		if c.Healthy {
			pool = append(pool, c)
			if len(pool) >= longTestPool {
				break
			}
		}
	}
	if len(pool) == 0 {
		return
	}

	s.report(Progress{
		Phase:   PhaseNeighbors,
		Message: fmt.Sprintf("long-testing top %d survivors for %.0fs each", len(pool), s.opts.Probe.LongTestDuration.Seconds()),
	})

	cfg := s.opts.Probe
	sem := make(chan struct{}, 4) // at most 4 parallel long tests
	var wg sync.WaitGroup
	for _, c := range pool {
		wg.Add(1)
		sem <- struct{}{}
		go func(c *score.Candidate) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			ip := net.ParseIP(c.IP)
			if ip == nil {
				return
			}
			sni := cfg.SNI
			if sni == "" {
				// Match the rotating SNI used by the regular probe so the
				// test routes through the same TLS server name a real
				// session would use.
				sni = "speed.cloudflare.com"
			}
			host := cfg.Host
			if host == "" {
				host = sni
			}
			res := probe.LongTest(ctx, ip, sni, host, cfg)
			if ctx.Err() != nil {
				return
			}
			if !res.Held {
				c.Healthy = false
				note := "long test failed: " + res.Err
				if res.Duration > 0 {
					note += fmt.Sprintf(" (held %s, %d bytes)", res.Duration.Round(time.Second), res.Bytes)
				}
				c.Notes = append(c.Notes, note)
			}
		}(c)
	}
	wg.Wait()
}

// enrichReputation looks up the IP reputation for each candidate. The lookups
// run concurrently and never fail the scan: if any of them errors, the returned
// string is non-empty so the caller can warn that results are not verified clean.
func (s *Scanner) enrichReputation(ctx context.Context, cands []*score.Candidate) string {
	if len(cands) == 0 {
		return ""
	}

	type result struct {
		cand *score.Candidate
		info *reputation.Info
	}
	sem := make(chan struct{}, 3) // free providers rate-limit bursts
	ch := make(chan result, len(cands))
	var wg sync.WaitGroup
	for _, c := range cands {
		wg.Add(1)
		go func(c *score.Candidate) {
			defer wg.Done()
			sem <- struct{}{}
			info := reputation.Lookup(ctx, c.IP)
			<-sem
			ch <- result{cand: c, info: info}
		}(c)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()

	failed := false
	for r := range ch {
		r.cand.Reputation = r.info
		if r.info != nil && r.info.Err != "" {
			failed = true
		}
		// Strict mode disqualifies an address the provider flags as
		// proxy/VPN/Tor. A lookup that failed (rate limit, outage) is only a
		// note: rejecting on it made strict mode drop every good edge whenever
		// the free provider throttled the burst.
		if s.opts.Criteria.RequireClean && r.info != nil && r.info.Err == "" && r.info.Verdict == reputation.VerdictBad {
			r.cand.Healthy = false
			r.cand.Notes = append(r.cand.Notes, "reputation flagged (proxy/VPN/Tor)")
		} else if r.info != nil && r.info.Err != "" {
			r.cand.Notes = append(r.cand.Notes, "reputation unverified: "+r.info.Err)
		}
	}
	if failed {
		return "reputation provider unavailable — results not verified clean"
	}
	return ""
}
