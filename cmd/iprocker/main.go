// Command iprocker hunts for clean, fast Cloudflare edge addresses.
//
// It is the reference client for the scanner core that the Android app also
// uses, and doubles as the way to verify the engine outside a phone.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Qezawat/IP-ROCKER/internal/cfranges"
	"github.com/Qezawat/IP-ROCKER/internal/export"
	"github.com/Qezawat/IP-ROCKER/internal/netports"
	"github.com/Qezawat/IP-ROCKER/internal/probe"
	"github.com/Qezawat/IP-ROCKER/internal/scanner"
	"github.com/Qezawat/IP-ROCKER/internal/score"
	"github.com/Qezawat/IP-ROCKER/internal/tui"
	"github.com/Qezawat/IP-ROCKER/mobile"
)

// Stamped at build time via -ldflags "-X main.version=... -X main.commit=...
// -X main.buildDate=...". Every build system (CI workflows, Makefile,
// goreleaser) targets these names; stamping a different package silently
// produced binaries that reported "dev" forever.
var (
	version   = "dev"
	commit    = "none"
	buildDate = "unknown"
)

func main() {
	var (
		count       = flag.Int("count", 400, "how many addresses to probe in the first pass")
		concurrency = flag.Int("concurrency", 64, "parallel probes")
		port        = flag.Int("port", 443, "edge port to probe")
		portsList   = flag.String("ports", "", "comma-separated ports to probe on every address, e.g. 443,2053,8443; 'all' uses every Cloudflare TLS port")
		minSpeed    = flag.Float64("min-speed", 0, "reject addresses slower than this many KB/s; 0 disables")
		modeName    = flag.String("mode", "http", "probe depth: tcp, tls or http")
		tries       = flag.Int("tries", 3, "attempts per address")
		timeout     = flag.Duration("timeout", 6*time.Second, "per-attempt timeout")
		hold        = flag.Duration("hold", 3*time.Second, "idle hold duration; 0 disables the reset check")
		download    = flag.Int64("download", 1024*1024, "download sample size in bytes; 0 disables")
		upload      = flag.Int64("upload", 0, "upload sample size in bytes; 0 disables")
		wsPath      = flag.String("ws-path", "", "WebSocket path to verify, e.g. /?ed=2560")
		requireWS   = flag.Bool("require-ws", false, "reject addresses that refuse a WebSocket upgrade")
		sni         = flag.String("sni", "", "TLS server name; empty rotates Cloudflare hostnames")
		host        = flag.String("host", "", "HTTP Host header; empty uses the SNI")
		strict      = flag.Bool("strict", false, "only accept addresses that are clean on every axis")
		extra       = flag.String("cidr", "", "IPs/CIDRs to include, IPv4 or IPv6, separated by commas, spaces or newlines (bare IPs become /32 or /128)")
		ipsFile     = flag.String("ips", "", "read IPs/CIDRs from a text file (one per line, IPv4 or IPv6); \"auto\" uses ./ips.txt or the one next to the binary")
		only        = flag.Bool("only-cidr", false, "scan only the CIDRs given by -cidr or -ips")
		configLink  = flag.String("config", "", "vless://, trojan:// or vmess:// config link to pin SNI/Host/path/port")

		top         = flag.Int("top", 20, "how many results to print")
		longTest    = flag.Bool("long-test", false, "run a sustained long-test on the top survivors to catch filters that reset after 10-15 s")
		longTestMs  = flag.Int("long-test-ms", 15000, "how long the long-test should run per candidate (ms)")
		jsonOut     = flag.String("json", "", "write the full report to this file as JSON")
		txtOut      = flag.String("out", "", "write clean ip:port lines to this file")
		showVersion = flag.Bool("version", false, "print version and exit")
		quiet       = flag.Bool("quiet", false, "suppress progress output")
		reputation  = flag.Bool("reputation", false, "look up IP reputation for each result (best-effort)")
		format      = flag.String("format", "raw", "export format for -out / stdout: raw, clash, singbox, base64")
		uuid        = flag.String("uuid", "", "vless/vmess uuid used by clash/singbox/base64 exports (placeholder if empty)")
		ui          = flag.Bool("ui", false, "force the interactive terminal interface")
		noUI        = flag.Bool("no-ui", false, "force the plain flag-driven scan even on a terminal")
		family      = flag.String("family", "4", "address family: 4, 46 (IPv4 + IPv6) or 6")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("iprocker %s (commit %s, built %s)\n", version, commit, buildDate)
		return
	}

	switch *format {
	case "raw", "clash", "singbox", "base64":
	default:
		fail(fmt.Errorf("-format must be raw, clash, singbox or base64, not %q", *format))
	}

	// With no flags on a real terminal, the interactive interface is what the
	// user wants: the flag surface below assumes they already know every knob
	// and its cost, which is exactly the friction that stops a scan happening.
	if *ui || (!*noUI && flag.NFlag() == 0 && flag.NArg() == 0 && isTerminal()) {
		if err := tui.Run(version); err != nil {
			fail(err)
		}
		return
	}

	mode, err := probe.ParseMode(*modeName)
	if err != nil {
		fail(err)
	}

	crit := score.DefaultCriteria()
	wsFromConfig := false
	if *strict {
		crit = score.StrictCriteria()
	}
	if *requireWS {
		crit.RequireWebSocket = true
	}
	if *minSpeed > 0 {
		crit.MinDownloadKBps = *minSpeed
	}

	// Validate -ports early; the final list is parsed again below, after a
	// config link may have pinned the port.
	if _, perr := netports.Parse(*portsList, *port); perr != nil {
		fail(perr)
	}

	// -cidr takes IPs as well as CIDRs; a bare IP becomes a /32, so a pasted
	// address list scans instead of erroring.
	extraCIDRs, err := cfranges.ParseCustomList(*extra)
	if err != nil {
		fail(err)
	}

	var useV4, useV6 bool
	switch *family {
	case "4":
		useV4 = true
	case "46", "64":
		useV4, useV6 = true, true
	case "6":
		useV6 = true
	default:
		fail(fmt.Errorf("-family must be 4, 46 or 6, not %q", *family))
	}

	// If the user supplied a positional file path, load IPs/CIDRs from it.
	// This mirrors IP-ROCKER ips.txt behaviour: a plain text file with
	// one address or CIDR per line is the easiest way to feed a custom list.
	if strings.TrimSpace(*configLink) != "" {
		cfg, err := mobile.ParseConfigLink(*configLink)
		if err != nil {
			fail(fmt.Errorf("parsing -config: %w", err))
		}
		if cfg.SNI != "" {
			*sni = cfg.SNI
		}
		if cfg.Host != "" {
			*host = cfg.Host
		}
		if cfg.Path != "" {
			*wsPath = cfg.Path
			wsFromConfig = true
		}
		if cfg.Port > 0 {
			*port = cfg.Port
			*portsList = ""
		}
	}

	// -ips auto, or -only-cidr with no list given at all, reads the ips.txt
	// kept in the project folder (current directory or next to the binary).
	listFile := strings.TrimSpace(*ipsFile)
	if strings.EqualFold(listFile, "auto") || (listFile == "" && *only && len(extraCIDRs) == 0 && flag.NArg() == 0) {
		found := cfranges.FindIPsFile()
		if found == "" {
			if strings.EqualFold(listFile, "auto") || *only {
				fail(fmt.Errorf("no %s found in the current folder or next to the binary; pass -ips <file> or -cidr", cfranges.DefaultIPsFile))
			}
		}
		listFile = found
	}
	files := []string{}
	if listFile != "" {
		files = append(files, listFile)
	}
	files = append(files, flag.Args()...)
	for _, f := range files {
		fileCIDRs, err := loadIPList(f, *quiet)
		if err != nil {
			fail(fmt.Errorf("loading %s: %w", f, err))
		}
		if !*quiet {
			fmt.Fprintf(os.Stderr, "loaded %d ranges from %s\n", len(fileCIDRs), f)
		}
		extraCIDRs = append(extraCIDRs, fileCIDRs...)
	}
	if *only && len(extraCIDRs) == 0 {
		fail(fmt.Errorf("-only-cidr needs at least one IP or CIDR from -cidr, -ips or a list file"))
	}

	// A config link's WebSocket path is answered by the origin, not the edge,
	// so strict mode must not require the upgrade unless the user opted in.
	if *strict && wsFromConfig && !*requireWS {
		crit.RequireWebSocket = false
	}

	// Reparse after -config because a config link may pin a different port.
	ports, err := netports.Parse(*portsList, *port)
	if err != nil {
		fail(err)
	}

	opts := scanner.Options{

		Count:       *count,
		Concurrency: *concurrency,
		Ports:       ports,
		Probe: probe.Config{
			Port:             ports[0],
			Mode:             mode,
			Tries:            *tries,
			Timeout:          *timeout,
			SNI:              *sni,
			Host:             *host,
			HoldDuration:     *hold,
			LongTest:         *longTest,
			LongTestDuration: time.Duration(*longTestMs) * time.Millisecond,
			DownloadBytes:    *download,
			UploadBytes:      *upload,
			WebSocketPath:    *wsPath,
			RequireWebSocket: *requireWS,
		},
		Criteria: crit,
		Ranges: cfranges.Options{
			IPv4:       useV4,
			IPv6:       useV6,
			ExtraCIDRs: extraCIDRs,
			OnlyExtra:  *only,
			SkipDirty:  true,
		},
		TopN:       *top,
		Reputation: *reputation,
	}

	if !*quiet {
		var lastPhase scanner.Phase = -1
		var lastPrint time.Time
		opts.Report = func(p scanner.Progress) {
			if p.Message != "" {
				fmt.Fprintf(os.Stderr, "\n! %s\n", p.Message)
				return
			}
			// Throttle redraws so a fast scan does not flood the terminal.
			if p.Phase == lastPhase && time.Since(lastPrint) < 250*time.Millisecond && p.Phase != scanner.PhaseDone {
				return
			}
			lastPhase, lastPrint = p.Phase, time.Now()
			fmt.Fprintf(os.Stderr, "\r%-22s tested %-6d hits %-4d in-flight %-3d",
				p.Phase, p.Tested, p.Hits, p.InFlight)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	s := scanner.New(opts)
	report, err := s.Run(ctx)
	if err != nil {
		fail(err)
	}
	if !*quiet {
		fmt.Fprintln(os.Stderr)
	}

	if *format == "raw" {
		printReport(report, *top)
		if *txtOut != "" {
			if err := writeList(*txtOut, report); err != nil {
				fmt.Fprintf(os.Stderr, "writing list: %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "Clean endpoints written to %s\n", *txtOut)
			}
		}
	} else {
		out := buildExport(*format, *uuid, report, opts)
		if *txtOut != "" {
			if err := os.WriteFile(*txtOut, []byte(out), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "writing %s export: %v\n", *format, err)
			} else {
				fmt.Fprintf(os.Stderr, "%s export written to %s\n", *format, *txtOut)
			}
		} else {
			fmt.Println(out)
		}
	}

	if *jsonOut != "" {
		if err := writeJSON(*jsonOut, report); err != nil {
			fmt.Fprintf(os.Stderr, "writing JSON: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "\nFull report written to %s\n", *jsonOut)
		}
	}
}

// buildExport renders the clean results in the requested subscription format
// using the connection template IP-ROCKER already knows from the probe config.
func buildExport(format, uuid string, r *scanner.Report, opts scanner.Options) string {
	clean := r.Clean()
	if len(clean) == 0 {
		return ""
	}
	eps := make([]export.Endpoint, 0, len(clean))
	for _, c := range clean {
		eps = append(eps, export.Endpoint{IP: c.IP, Port: c.Port})
	}
	tmpl := export.Template{
		Name:      "iprocker",
		UUID:      uuid,
		SNI:       opts.Probe.SNI,
		Host:      opts.Probe.Host,
		Path:      opts.Probe.WebSocketPath,
		Transport: transportOf(opts.Probe.WebSocketPath),
		TLS:       true,
	}
	return export.Render(format, tmpl, eps)
}

func transportOf(wsPath string) string {
	if wsPath != "" {
		return "ws"
	}
	return "tcp"
}

// loadIPList reads a list file leniently: IPv4 and IPv6, bare or CIDR,
// bracketed or with a :port, one per line or separated by commas or spaces.
// Lines that are not addresses are reported on stderr and skipped.
func loadIPList(path string, quiet bool) ([]string, error) {
	res, err := cfranges.LoadIPsFile(path)
	if err != nil {
		return nil, err
	}
	if len(res.Skipped) > 0 && !quiet {
		show := res.Skipped
		if len(show) > 3 {
			show = show[:3]
		}
		fmt.Fprintf(os.Stderr, "warning: skipped %d entries in %s that are not IPs or CIDRs: %s\n",
			len(res.Skipped), path, strings.Join(show, ", "))
	}
	return res.Ranges, nil
}

func printReport(r *scanner.Report, top int) {
	clean := r.Clean()
	fmt.Printf("\nProbed %d addresses in %s — %d answered, %d usable\n\n",
		r.Tested, r.Duration.Round(time.Millisecond), r.Hits, len(clean))

	limit := top
	if limit <= 0 {
		limit = len(clean)
	}

	if len(clean) == 0 {
		fmt.Println("No usable addresses. Best attempts and why they failed:")
		// Candidates is the Phase 2 shortlist (healthy only when -top is set),
		// so it is empty exactly when this list is needed. Answered holds
		// every address that responded, ranked.
		shown := 0
		for _, c := range r.Answered {
			if shown >= limit && limit > 0 {
				break
			}
			reason := "no response"
			if len(c.Notes) > 0 {
				reason = c.Notes[0]
			}
			fmt.Printf("  %s %s\n", net.JoinHostPort(c.IP, strconv.Itoa(c.Port)), reason)
			shown++
		}
		return
	}

	// The port column matters once several ports are probed: the same address
	// can appear more than once with different results per port. The IP
	// column widens for IPv6 so the columns stay aligned.
	ipW := 16
	for _, c := range clean {
		if strings.Contains(c.IP, ":") {
			ipW = 40
			break
		}
	}
	ipFmt := "%-" + strconv.Itoa(ipW) + "s"
	fmt.Printf(ipFmt+" %-6s %-6s %-8s %-8s %-9s %-6s %s\n",
		"IP", "PORT", "SCORE", "LATENCY", "JITTER", "DOWNLOAD", "COLO", "STATUS")
	fmt.Println(strings.Repeat("-", 85+ipW-16))

	for i, c := range clean {
		if i >= limit {
			break
		}
		dl := "-"
		if c.DownloadKBps > 0 {
			dl = fmt.Sprintf("%.0f KB/s", c.DownloadKBps)
		}
		flags := ""
		if c.HeldOpen {
			flags += " stable"
		}
		if c.WSOk {
			flags += " ws"
		}
		fmt.Printf(ipFmt+" %-6d %-6.1f %-8s %-8s %-9s %-6s %s\n",
			c.IP,
			c.Port,
			c.Total,
			fmt.Sprintf("%.0fms", c.AvgLatencyMs),
			fmt.Sprintf("%.0fms", c.JitterMs),
			dl,
			orDash(c.Colo),
			flags,
		)
	}

	best := clean[0]
	// JoinHostPort brackets IPv6; a bare "%s:%d" produced an ambiguous
	// "2606:4700::1:443" that pastes back as a different address.
	fmt.Printf("\nBest: %s — score %.1f", net.JoinHostPort(best.IP, strconv.Itoa(best.Port)), best.Total)
	fmt.Println()
}

func writeJSON(path string, r *scanner.Report) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(map[string]any{
		"tested":           r.Tested,
		"hits":             r.Hits,
		"duration_ms":      r.Duration.Milliseconds(),
		"candidates":       r.Candidates,
		"answered":         r.Answered,
		"reputation_error": r.ReputationError,
	})
}

func writeList(path string, r *scanner.Report) error {
	var b strings.Builder
	for _, c := range r.Clean() {
		fmt.Fprintf(&b, "%s\n", net.JoinHostPort(c.IP, strconv.Itoa(c.Port)))
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "iprocker: %v\n", err)
	os.Exit(1)
}

// isTerminal reports whether stdout is an interactive terminal. Piped or
// redirected output must stay plain text so `iprocker > file` and CI keep
// working unchanged.
func isTerminal() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}
