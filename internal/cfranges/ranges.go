// Package cfranges holds Cloudflare's published edge ranges, used as the default
// scan scope when the user has not supplied their own CIDRs.
//
// The list (cf_ranges.txt) is the full set of Cloudflare IPv4 edge /24 blocks as
// published on the date noted in that file. It is intentionally exhaustive
// rather than weighted: on a long path (Iran -> Frankfurt, etc.) the reachable
// edges live in blocks our earlier hand-picked "cleanest" weights would have
// under-sampled, so we now draw uniformly across the whole space and let the
// probe + scoring stages do the filtering. Every block is eligible; weights
// only bias the draw, they never discard.
//
// To use a custom scope, pass ExtraCIDRs (Settings -> Custom Ranges / file
// import) or flip OnlyExtra to ignore the built-in list entirely.
package cfranges

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sort"
	"strings"
)

//go:embed cf_ranges.txt
var defaultRanges string

// Block is one Cloudflare CIDR plus its scan priority.
type Block struct {
	CIDR string
	// Weight biases random selection. 1.0 = neutral. Higher means the block is
	// drawn more often. Weights never exclude a block.
	Weight float64
	// Note documents why the weight is what it is.
	Note string
}

// V4Blocks is the default Cloudflare IPv4 edge space, loaded from cf_ranges.txt.
// It is exposed (and named) for callers that want to inspect the built-in set.
var V4Blocks = loadDefaultBlocks()

// V6Blocks is Cloudflare's published IPv6 space (cloudflare.com/ips-v6), used
// to check that an address belongs to Cloudflare.
var V6Blocks = []Block{
	{CIDR: "2400:cb00::/32", Weight: 1.0},
	{CIDR: "2606:4700::/32", Weight: 1.0},
	{CIDR: "2803:f800::/32", Weight: 1.0},
	{CIDR: "2405:b500::/32", Weight: 1.0},
	{CIDR: "2405:8100::/32", Weight: 1.0},
	{CIDR: "2a06:98c0::/29", Weight: 1.0},
	{CIDR: "2c0f:f248::/32", Weight: 1.0},
}

// V6EdgePrefixes are the /48s Cloudflare actually serves proxied sites from.
// Uniform sampling inside the /32s above almost never lands in an announced
// prefix, which is why IPv6 scans used to find only a handful of addresses.
// Real edge addresses carry an IPv4 edge address in their low 32 bits
// (cloudflare.com is 2606:4700::6810:84e5, i.e. 104.16.132.229), so
// candidates are built the same way: prefix + a Cloudflare IPv4 address.
var V6EdgePrefixes = []Block{
	{CIDR: "2606:4700::/48", Weight: 4, Note: "cloudflare.com, npmjs.com, udemy.com"},
	{CIDR: "2606:4700:7::/48", Weight: 2, Note: "speed.cloudflare.com, medium.com"},
	{CIDR: "2606:4700:10::/48", Weight: 1},
	{CIDR: "2606:4700:20::/48", Weight: 1},
	{CIDR: "2606:4700:3030::/48", Weight: 1},
	{CIDR: "2606:4700:3031::/48", Weight: 1},
	{CIDR: "2606:4700:3032::/48", Weight: 1},
	{CIDR: "2606:4700:3033::/48", Weight: 1},
	{CIDR: "2606:4700:3034::/48", Weight: 1},
	{CIDR: "2606:4700:3035::/48", Weight: 1},
	{CIDR: "2606:4700:3036::/48", Weight: 1},
	{CIDR: "2606:4700:3037::/48", Weight: 1},
	{CIDR: "2606:4700:4408::/48", Weight: 1, Note: "chatgpt.com"},
	{CIDR: "2a06:98c1:3101::/48", Weight: 1, Note: "chatgpt.com"},
	{CIDR: "2a06:98c1:3120::/48", Weight: 1},
	{CIDR: "2a06:98c1:3121::/48", Weight: 1},
	{CIDR: "2a06:98c1:58::/48", Weight: 1, Note: "speed.cloudflare.com"},
}

func loadDefaultBlocks() []Block {
	out := make([]Block, 0, 5000)
	for _, line := range strings.Split(defaultRanges, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, _, err := net.ParseCIDR(line); err != nil {
			continue
		}
		out = append(out, Block{CIDR: line, Weight: 1.0})
	}
	if len(out) == 0 {
		// Fallback so the package is never empty even if the embed is missing.
		out = []Block{{CIDR: "104.16.0.0/12", Weight: 1.0}}
	}
	return out
}

// KnownDirtySubnets are /22-or-smaller ranges observed to be almost entirely
// proxy/VPN/abuser flagged. Addresses inside them are skipped outright.
var KnownDirtySubnets = []string{
	"103.21.244.0/23",
	"141.101.120.0/22",
}

// pool is one address family's weighted ranges.
type pool struct {
	nets    []*net.IPNet
	weights []float64
	cum     []float64
	// embed marks nets whose candidates are built as prefix + a Cloudflare
	// IPv4 address in the low 32 bits.
	embed []bool
}

func (p *pool) add(n *net.IPNet, w float64, embed bool) {
	p.nets = append(p.nets, n)
	p.weights = append(p.weights, w)
	p.embed = append(p.embed, embed)
}

func (p *pool) finish() {
	p.cum = make([]float64, len(p.weights))
	var sum float64
	for i, w := range p.weights {
		sum += w
		p.cum[i] = sum
	}
}

func (p *pool) empty() bool { return len(p.nets) == 0 }

func (p *pool) pick(rng *rand.Rand) int {
	total := p.cum[len(p.cum)-1]
	idx := sort.SearchFloat64s(p.cum, rng.Float64()*total)
	if idx >= len(p.nets) {
		idx = len(p.nets) - 1
	}
	return idx
}

// Source generates candidate addresses from a weighted block set.
type Source struct {
	v4, v6 pool
	// extraV4/extraV6 hold the caller's own ranges when they are added on top
	// of (not instead of) the built-in blocks. They are kept in separate pools
	// so they can be given a guaranteed share of draws: mixing a pasted /32 or
	// /128 into pools whose weights scale with block size (or, for IPv6
	// singles, shrink to 1/65536) made such entries effectively undrawable —
	// a pasted IPv6 address, or an Android DNS-seeded IPv6 address, was drawn
	// zero times in 200k draws while the built-in ranges were scanned.
	extraV4, extraV6 pool
	// extraShare is the fraction of draws taken from the extra pools when both
	// built-in and extra ranges are present.
	extraShare float64
	onlyExtra  bool
	// v6Disabled drops the built-in IPv6 pool from draws. The scanner sets it
	// when a preflight dial shows this network has no IPv6 route, so half the
	// probe budget is not burned on timeouts. Extra IPv6 ranges are explicit
	// user input and are still drawn.
	v6Disabled bool
	// v6Share is the fraction of draws taken from the IPv6 pool when both
	// families are enabled.
	v6Share float64
	// embedV4 supplies the IPv4 addresses embedded in IPv6 edge prefixes.
	embedV4 pool
	dirty   []*net.IPNet
	rng     *rand.Rand
}

// Options configures a Source.
type Options struct {
	IPv4 bool
	// IPv6 adds Cloudflare's IPv6 edge prefixes to the pool. It does not turn
	// IPv4 off; set IPv4 false for an IPv6-only scan.
	IPv6 bool
	// V6Share is the fraction of candidates drawn from IPv6 when both families
	// are on. Zero means 0.5.
	V6Share float64
	// ExtraCIDRs are the caller's own ranges. With OnlyExtra they are the
	// whole scope; without it they are added on top of the built-in blocks
	// and given a guaranteed share of the draws (see ExtraShare), with each
	// entry equally likely and addresses drawn uniformly inside it.
	ExtraCIDRs []string
	// OnlyExtra treats ExtraCIDRs as the entire scan scope, ignoring the
	// built-in Cloudflare blocks.
	OnlyExtra bool
	// ExtraShare is the fraction of draws taken from ExtraCIDRs when they are
	// added on top of the built-in blocks. Zero means 0.25.
	ExtraShare float64
	// SkipDirty drops addresses that fall inside KnownDirtySubnets.
	SkipDirty bool
	// Seed makes generation reproducible when non-zero.
	Seed int64
}

// ParseCustomList splits a pasted list of IPs and CIDRs into validated ranges.
//
// It is the strict form of ParseCustomListLenient: the same input formats are
// accepted, but any entry that is not an IP or CIDR is an error naming it, so
// a typo is caught where it was typed.
func ParseCustomList(raw string) ([]string, error) {
	res := ParseCustomListLenient(raw)
	if len(res.Skipped) > 0 {
		return nil, fmt.Errorf("%q is not a valid IP or CIDR", res.Skipped[0])
	}
	if len(res.Ignored) > 0 {
		return nil, fmt.Errorf("%q is not a valid IP or CIDR", res.Ignored[0])
	}
	return res.Ranges, nil
}

// ParseResult is what ParseCustomListLenient made of a pasted list.
type ParseResult struct {
	// Ranges are the valid entries, each a CIDR (a bare IP becomes /32 or
	// /128), de-duplicated and in input order.
	Ranges []string
	// Skipped are entries that looked like an address but did not parse.
	Skipped []string
	// Ignored are tokens with no '.' or ':' (a port, a latency, a header
	// word) that the lenient reader drops without complaint.
	Ignored []string
}

// ParseCustomListLenient reads a pasted list or a whole ips.txt file.
//
// Entries may be separated by newlines (LF or CRLF), commas, semicolons,
// spaces, tabs or '|', so a file, a single comma line and a column copied from
// a scanner's output all work. '#' starts a comment to the end of the line.
// Each entry may be an IPv4 or IPv6 address or CIDR, and these common forms
// are normalised: "1.2.3.4:443", "[2606:4700::1]", "[2606:4700::1]:443",
// "fe80::1%wlan0", and a URL such as "https://1.2.3.4:8443/path". Pure numbers
// and words with no '.' or ':' (ports, latencies, headers) are ignored
// silently; anything else that fails to parse is reported in Skipped.
func ParseCustomListLenient(raw string) ParseResult {
	var res ParseResult
	seen := map[string]struct{}{}
	for _, line := range strings.FieldsFunc(raw, func(r rune) bool { return r == '\n' || r == '\r' }) {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		for _, tok := range strings.FieldsFunc(line, func(r rune) bool {
			switch r {
			case ',', ';', ' ', '\t', '|', '\u00a0', '\u200b', '\ufeff':
				return true
			}
			return false
		}) {
			tok = strings.Trim(tok, "\"'`()<>{}")
			if tok == "" {
				continue
			}
			cidr, ok := NormalizeEntry(tok)
			if !ok {
				if strings.ContainsAny(tok, ".:") {
					res.Skipped = append(res.Skipped, tok)
				} else {
					res.Ignored = append(res.Ignored, tok)
				}
				continue
			}
			if _, dup := seen[cidr]; dup {
				continue
			}
			seen[cidr] = struct{}{}
			res.Ranges = append(res.Ranges, cidr)
		}
	}
	return res
}

// NormalizeEntry turns one list entry into a CIDR string, reporting false when
// it is not an address or range.
func NormalizeEntry(tok string) (string, bool) {
	tok = strings.TrimSpace(tok)
	// URL: keep only the host part.
	if i := strings.Index(tok, "://"); i >= 0 {
		tok = tok[i+3:]
		if j := strings.IndexAny(tok, "/?#"); j >= 0 {
			tok = tok[:j]
		}
		if j := strings.LastIndex(tok, "@"); j >= 0 {
			tok = tok[j+1:]
		}
	}
	// [v6] or [v6]:port, optionally followed by a /prefix inside or after.
	if strings.HasPrefix(tok, "[") {
		if j := strings.Index(tok, "]"); j > 0 {
			inner, rest := tok[1:j], tok[j+1:]
			if strings.HasPrefix(rest, "/") {
				inner += rest
			}
			tok = inner
		}
	}
	// Zone index (fe80::1%wlan0) never belongs in a scan range.
	if i := strings.Index(tok, "%"); i >= 0 {
		k := strings.Index(tok[i:], "/")
		if k >= 0 {
			tok = tok[:i] + tok[i+k:]
		} else {
			tok = tok[:i]
		}
	}
	if strings.Contains(tok, "/") {
		_, n, err := net.ParseCIDR(tok)
		if err != nil {
			return "", false
		}
		return n.String(), true
	}
	if ip := net.ParseIP(tok); ip != nil {
		// ::ffff:1.2.3.4 is an IPv4 address in IPv6 notation; scan it as IPv4.
		if v4 := ip.To4(); v4 != nil {
			return v4.String() + "/32", true
		}
		return ip.String() + "/128", true
	}
	// host:port, where only an IPv4 host can be unbracketed.
	if host, port, err := net.SplitHostPort(tok); err == nil && isPort(port) {
		if ip := net.ParseIP(host); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				return v4.String() + "/32", true
			}
			return ip.String() + "/128", true
		}
	}
	return "", false
}

func isPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// AddressCount returns how many addresses the given CIDRs hold, capped at
// limit so a /48 does not overflow. It lets a scan of a short list stop at the
// list's size instead of drawing duplicates until it gives up.
func AddressCount(cidrs []string, limit int) int {
	total := 0
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		ones, bits := n.Mask.Size()
		host := bits - ones
		if host >= 31 {
			return limit
		}
		size := 1 << host
		// randomInNet avoids the all-zero host byte, and also the all-ones
		// host byte once the block reaches /24. Count the addresses it can
		// actually return, not the mathematical block size.
		if bits == 32 && host > 0 {
			if host >= 8 {
				size -= 2
			} else {
				size--
			}
		}
		total += size
		if total >= limit {
			return limit
		}
	}
	return total
}

// NewSource builds a weighted address generator.
func NewSource(opts Options) (*Source, error) {
	seed := opts.Seed
	if seed == 0 {
		seed = rand.Int63()
	}
	s := &Source{rng: rand.New(rand.NewSource(seed)), v6Share: opts.V6Share, extraShare: opts.ExtraShare, onlyExtra: opts.OnlyExtra}
	if s.v6Share <= 0 || s.v6Share >= 1 {
		s.v6Share = 0.5
	}
	if s.extraShare <= 0 {
		s.extraShare = 0.25
	}
	if s.extraShare > 1 {
		s.extraShare = 1
	}

	parse := func(c string) (*net.IPNet, error) {
		_, n, err := net.ParseCIDR(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("bad CIDR %q: %w", c, err)
		}
		return n, nil
	}
	// Scale weight by block size so a /12 is not drawn as often as a /24
	// purely because both have weight 1.
	sized := func(n *net.IPNet, w float64) float64 {
		if w <= 0 {
			w = 1
		}
		ones, bits := n.Mask.Size()
		return w * pow2(bits-ones)
	}

	for _, b := range V4Blocks {
		n, err := parse(b.CIDR)
		if err != nil {
			return nil, err
		}
		s.embedV4.add(n, sized(n, b.Weight), false)
		if opts.IPv4 && !opts.OnlyExtra {
			s.v4.add(n, sized(n, b.Weight), false)
		}
	}
	if opts.IPv6 && !opts.OnlyExtra {
		for _, b := range V6EdgePrefixes {
			n, err := parse(b.CIDR)
			if err != nil {
				return nil, err
			}
			// Every edge prefix holds the same embedded IPv4 space, so the
			// weight alone decides how often each is drawn.
			s.v6.add(n, b.Weight, true)
		}
	}
	for _, c := range opts.ExtraCIDRs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		n, err := parse(c)
		if err != nil {
			return nil, err
		}
		// Each extra entry carries equal weight and addresses are drawn
		// uniformly inside it. Size-proportional weighting is right for the
		// built-in blocks above, but for a user's own list it buries a
		// pasted single address (weight 1 against ~1.3M of built-in IPv4
		// weight, or 1/65536 for an IPv6 /128) under the built-in ranges,
		// so the entry the user explicitly asked for was never probed.
		if n.IP.To4() != nil {
			if opts.OnlyExtra {
				s.v4.add(n, 1, false)
			} else {
				s.extraV4.add(n, 1, false)
			}
			continue
		}
		if opts.OnlyExtra {
			s.v6.add(n, 1, false)
		} else {
			s.extraV6.add(n, 1, false)
		}
	}
	if s.v4.empty() && s.v6.empty() && s.extraV4.empty() && s.extraV6.empty() {
		return nil, fmt.Errorf("no ranges selected")
	}
	s.embedV4.finish()
	for _, p := range []*pool{&s.v4, &s.v6, &s.extraV4, &s.extraV6} {
		if !p.empty() {
			p.finish()
		}
	}

	if opts.SkipDirty {
		for _, c := range KnownDirtySubnets {
			if _, n, err := net.ParseCIDR(c); err == nil {
				s.dirty = append(s.dirty, n)
			}
		}
	}
	return s, nil
}

// Nets exposes the loaded scan ranges.
func (s *Source) Nets() []*net.IPNet {
	out := append([]*net.IPNet{}, s.v4.nets...)
	out = append(out, s.v6.nets...)
	out = append(out, s.extraV4.nets...)
	return append(out, s.extraV6.nets...)
}

// HasIPv4 reports whether any IPv4 range (built-in or extra) can be drawn.
func (s *Source) HasIPv4() bool { return !s.v4.empty() || !s.extraV4.empty() }

// HasIPv6 reports whether any IPv6 range (built-in or extra) can be drawn.
func (s *Source) HasIPv6() bool { return !s.v6.empty() || !s.extraV6.empty() }

// DisableIPv6 drops the built-in IPv6 prefixes from future draws. Call it
// before streaming starts (single-threaded, like Random's other callers):
// the scanner does so when a preflight dial shows the network has no IPv6
// route, instead of spending half the probe budget on dial timeouts that
// can never succeed. Extra IPv6 ranges are unaffected.
func (s *Source) DisableIPv6() { s.v6Disabled = true }

// IsDirty reports whether ip falls inside a known-polluted subnet.
func (s *Source) IsDirty(ip net.IP) bool {
	for _, n := range s.dirty {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// draw returns one candidate, which may be dirty.
func (s *Source) draw() net.IP {
	// The caller's own ranges get their guaranteed share first, so a pasted
	// address or a DNS-seeded IPv6 address is actually probed even though
	// the built-in space is millions of addresses larger.
	if !s.onlyExtra && (!s.extraV4.empty() || !s.extraV6.empty()) && s.rng.Float64() < s.extraShare {
		useV6 := !s.extraV6.empty() && (s.extraV4.empty() || s.rng.Float64() < s.v6Share)
		if useV6 {
			return randomInNet(s.extraV6.nets[s.extraV6.pick(s.rng)], s.rng)
		}
		return randomInNet(s.extraV4.nets[s.extraV4.pick(s.rng)], s.rng)
	}
	builtinV6 := !s.v6Disabled && !s.v6.empty()
	// With no IPv4 pool to fall back on (an IPv6-only source, or built-in
	// IPv6 disabled with only extra IPv6 ranges), still draw IPv6 rather
	// than indexing an empty IPv4 pool.
	useV6 := builtinV6 && (s.v4.empty() || s.rng.Float64() < s.v6Share)
	if !useV6 {
		if s.v4.empty() {
			// Only IPv6 pools remain.
			if builtinV6 {
				return s.drawBuiltinV6()
			}
			return randomInNet(s.extraV6.nets[s.extraV6.pick(s.rng)], s.rng)
		}
		return randomInNet(s.v4.nets[s.v4.pick(s.rng)], s.rng)
	}
	return s.drawBuiltinV6()
}

// drawBuiltinV6 returns one built-in IPv6 candidate, embedding a Cloudflare
// IPv4 address in the low 32 bits for the edge prefixes.
func (s *Source) drawBuiltinV6() net.IP {
	i := s.v6.pick(s.rng)
	n := s.v6.nets[i]
	if !s.v6.embed[i] {
		return randomInNet(n, s.rng)
	}
	v4 := randomInNet(s.embedV4.nets[s.embedV4.pick(s.rng)], s.rng).To4()
	out := make(net.IP, net.IPv6len)
	copy(out, n.IP.To16())
	copy(out[12:], v4)
	return out
}

// Random returns one weighted-random address, skipping dirty subnets.
func (s *Source) Random() net.IP {
	var ip net.IP
	for attempt := 0; attempt < 64; attempt++ {
		ip = s.draw()
		if !s.IsDirty(ip) {
			return ip
		}
	}
	// All attempts landed in dirty space; return the last draw anyway rather
	// than blocking the scan.
	return ip
}

// Stream emits unique random addresses until ctx is done or count is reached.
// count <= 0 means unlimited.
func (s *Source) Stream(done <-chan struct{}, count int) <-chan net.IP {
	ch := make(chan net.IP, 128)
	go func() {
		defer close(ch)
		seenCap := max(count, 64)
		seen := make(map[string]struct{}, seenCap)
		sent := 0
		// Cap wasted draws so a tiny custom CIDR cannot spin forever.
		misses := 0
		for count <= 0 || sent < count {
			ip := s.Random()
			key := ip.String()
			// An unbounded scan (count<=0) would grow seen forever; roll it
			// over once it gets large so memory stays flat.
			if len(seen) > 100000 {
				seen = make(map[string]struct{}, seenCap)
			}
			if _, dup := seen[key]; dup {
				misses++
				if misses > 10000 {
					return
				}
				continue
			}
			misses = 0
			seen[key] = struct{}{}
			select {
			case <-done:
				return
			case ch <- ip:
				sent++
			}
		}
	}()
	return ch
}

// NeighborsOf returns up to limit addresses adjacent to ip that are still
// inside Cloudflare space and not dirty. A working edge IP usually sits in a
// block of working edge IPs, so this converts one hit into many. For IPv6 the
// low 32 bits (the embedded IPv4 part) are stepped.
func (s *Source) NeighborsOf(ip net.IP, radius, limit int) []net.IP {
	if radius <= 0 || limit <= 0 {
		return nil
	}
	var prefix net.IP
	var low uint32
	if ip4 := ip.To4(); ip4 != nil {
		low = binary.BigEndian.Uint32(ip4)
	} else if ip16 := ip.To16(); ip16 != nil {
		prefix = ip16
		low = binary.BigEndian.Uint32(ip16[12:])
	} else {
		return nil
	}
	out := make([]net.IP, 0, limit)
	for d := 1; d <= radius && len(out) < limit; d++ {
		for _, delta := range [2]int64{int64(d), -int64(d)} {
			v := int64(low) + delta
			if v < 0 || v > 0xFFFFFFFF {
				continue
			}
			var cand net.IP
			if prefix == nil {
				cand = make(net.IP, 4)
				binary.BigEndian.PutUint32(cand, uint32(v))
			} else {
				cand = make(net.IP, net.IPv6len)
				copy(cand, prefix)
				binary.BigEndian.PutUint32(cand[12:], uint32(v))
			}
			if s.IsDirty(cand) || !s.contains(cand) {
				continue
			}
			out = append(out, cand)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

func (s *Source) contains(ip net.IP) bool {
	for _, p := range []*pool{&s.v4, &s.v6, &s.extraV4, &s.extraV6} {
		for _, n := range p.nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func randomInNet(n *net.IPNet, rng *rand.Rand) net.IP {
	if ip4 := n.IP.To4(); ip4 != nil {
		base := binary.BigEndian.Uint32(ip4)
		mask := binary.BigEndian.Uint32(net.IP(n.Mask).To4())
		host := rng.Uint32() & ^mask
		if ^mask == 0 {
			// A /32 holds exactly one address. Return it rather than setting a
			// host bit, which would land on a neighbour outside the block.
			only := make(net.IP, 4)
			binary.BigEndian.PutUint32(only, base)
			return only
		}
		// Avoid .0 and .255 host bytes; Cloudflare does not serve them and
		// probing them just burns budget.
		switch host & 0xFF {
		case 0:
			host |= 1
		case 0xFF:
			host &= ^uint32(1)
		}
		out := make(net.IP, 4)
		binary.BigEndian.PutUint32(out, base|host)
		return out
	}
	out := make(net.IP, len(n.IP))
	copy(out, n.IP)
	for i := range out {
		out[i] = n.IP[i] | (byte(rng.Intn(256)) & ^n.Mask[i])
	}
	return out
}

func pow2(n int) float64 {
	f := 1.0
	for i := 0; i < n && i < 128; i++ {
		f *= 2
	}
	return f
}
