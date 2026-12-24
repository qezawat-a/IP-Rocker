package cfranges

import (
	"net"
	"strings"
	"testing"
)

func TestKnownDirtySubnetsAreSkipped(t *testing.T) {
	s, err := NewSource(Options{IPv4: true, SkipDirty: true, Seed: 42})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	// 103.21.244.0/23 measured 80% abuser and 100% proxy, so no generated
	// address should ever land inside it.
	for i := 0; i < 20000; i++ {
		ip := s.Random()
		if s.IsDirty(ip) {
			t.Fatalf("generated address %s inside a known-dirty subnet", ip)
		}
	}
}

// Weighting must favour the blocks that measured clean, otherwise the scanner
// wastes its probe budget in polluted space like a naive uniform scanner.
func TestWeightingFavoursCleanBlocks(t *testing.T) {
	s, err := NewSource(Options{IPv4: true, SkipDirty: true, Seed: 7})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	_, polluted, _ := net.ParseCIDR("108.162.192.0/18")
	_, clean, _ := net.ParseCIDR("172.64.0.0/13")

	var pollutedHits, cleanHits int
	const n = 20000
	for i := 0; i < n; i++ {
		ip := s.Random()
		switch {
		case clean.Contains(ip):
			cleanHits++
		case polluted.Contains(ip):
			pollutedHits++
		}
	}
	if cleanHits <= pollutedHits {
		t.Errorf("clean block drawn %d times vs polluted %d; weighting is not taking effect",
			cleanHits, pollutedHits)
	}
}

func TestGeneratedAddressesAvoidNetworkAndBroadcastBytes(t *testing.T) {
	s, err := NewSource(Options{IPv4: true, Seed: 3})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	for i := 0; i < 5000; i++ {
		ip := s.Random().To4()
		if ip == nil {
			t.Fatal("expected an IPv4 address")
		}
		if last := ip[3]; last == 0 || last == 255 {
			t.Fatalf("generated %s with unusable host byte %d", ip, last)
		}
	}
}

func TestStreamProducesUniqueAddresses(t *testing.T) {
	s, err := NewSource(Options{IPv4: true, Seed: 11})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	done := make(chan struct{})
	defer close(done)

	seen := map[string]bool{}
	count := 0
	for ip := range s.Stream(done, 500) {
		key := ip.String()
		if seen[key] {
			t.Fatalf("Stream emitted %s twice", key)
		}
		seen[key] = true
		count++
	}
	if count != 500 {
		t.Errorf("Stream emitted %d addresses, want 500", count)
	}
}

func TestNeighborsStayInsideCloudflareSpace(t *testing.T) {
	s, err := NewSource(Options{IPv4: true, SkipDirty: true, Seed: 5})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	hit := net.ParseIP("104.16.132.229")
	neighbors := s.NeighborsOf(hit, 16, 10)
	if len(neighbors) == 0 {
		t.Fatal("expected neighbours around an address in a large block")
	}
	for _, n := range neighbors {
		if !s.contains(n) {
			t.Errorf("neighbour %s fell outside the loaded ranges", n)
		}
		if n.Equal(hit) {
			t.Error("neighbour list included the original address")
		}
	}
}

func TestOnlyExtraLimitsScope(t *testing.T) {
	_, want, _ := net.ParseCIDR("192.0.2.0/24")
	s, err := NewSource(Options{
		IPv4:       true,
		ExtraCIDRs: []string{"192.0.2.0/24"},
		OnlyExtra:  true,
		Seed:       9,
	})
	if err != nil {
		t.Fatalf("NewSource: %v", err)
	}
	for i := 0; i < 1000; i++ {
		if ip := s.Random(); !want.Contains(ip) {
			t.Fatalf("generated %s outside the requested scope", ip)
		}
	}
}

func TestNoRangesSelectedIsAnError(t *testing.T) {
	if _, err := NewSource(Options{}); err == nil {
		t.Error("expected an error when no ranges are selected")
	}
}

func TestParseCustomList(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{"empty", "", nil},
		{"blanks and comments only", "# list\n\n  \n", nil},
		{"one per line", "1.2.3.0/24\n5.6.7.8\n", []string{"1.2.3.0/24", "5.6.7.8/32"}},
		{"comma separated", " 1.2.3.0/24 , 5.6.7.8 ", []string{"1.2.3.0/24", "5.6.7.8/32"}},
		{"mixed separators", "1.2.3.0/24,5.6.7.8\n9.9.9.0/24", []string{"1.2.3.0/24", "5.6.7.8/32", "9.9.9.0/24"}},
		{"trailing comment", "1.2.3.0/24 # frankfurt", []string{"1.2.3.0/24"}},
		{"crlf paste", "1.2.3.0/24\r\n5.6.7.8\r\n", []string{"1.2.3.0/24", "5.6.7.8/32"}},
		{"ipv6 bare", "2001:db8::1", []string{"2001:db8::1/128"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCustomList(tt.in)
			if err != nil {
				t.Fatalf("ParseCustomList: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("entry %d = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestParseCustomListRejectsGarbage(t *testing.T) {
	for _, bad := range []string{"banana", "1.2.3.4/33", "300.1.2.3"} {
		if _, err := ParseCustomList(bad); err == nil {
			t.Errorf("ParseCustomList(%q) accepted garbage", bad)
		}
	}
	// A valid entry must not be rejected just because one later line is bad.
	if _, err := ParseCustomList("1.2.3.0/24\nnot-an-ip"); err == nil {
		t.Error("a mixed list with a bad line was accepted")
	}
}

func TestIPv6EmbedsCloudflareIPv4AndKeepsIPv4(t *testing.T) {
	src, err := NewSource(Options{IPv4: true, IPv6: true, Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	var v4, v6 int
	for i := 0; i < 2000; i++ {
		ip := src.Random()
		if ip.To4() != nil {
			v4++
			continue
		}
		v6++
		in := false
		for _, b := range V6EdgePrefixes {
			_, n, _ := net.ParseCIDR(b.CIDR)
			if n.Contains(ip) {
				in = true
			}
		}
		if !in {
			t.Fatalf("%s is outside the IPv6 edge prefixes", ip)
		}
		embedded := net.IP(ip[12:16])
		found := false
		for _, n := range src.embedV4.nets {
			if n.Contains(embedded) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("%s does not embed a Cloudflare IPv4 address", ip)
		}
	}
	if v4 < 700 || v6 < 700 {
		t.Fatalf("families unbalanced: %d IPv4, %d IPv6", v4, v6)
	}
}

func TestIPv6OnlyAndNeighbours(t *testing.T) {
	src, err := NewSource(Options{IPv6: true, Seed: 3})
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("2606:4700::6810:84e5")
	nb := src.NeighborsOf(ip, 4, 8)
	if len(nb) != 8 {
		t.Fatalf("want 8 IPv6 neighbours, got %d", len(nb))
	}
	for _, n := range nb {
		if n.To4() != nil || !strings.HasPrefix(n.String(), "2606:4700::6810:84") {
			t.Fatalf("unexpected neighbour %s", n)
		}
	}
	for i := 0; i < 200; i++ {
		if src.Random().To4() != nil {
			t.Fatal("IPv6-only source produced an IPv4 address")
		}
	}
}

func TestParseCustomListLenientFormats(t *testing.T) {
	in := "\ufeff1.2.3.4\r\n" +
		"5.6.7.0/24 # office\r\n" +
		"2606:4700:3033::6815:3e1\n" +
		"[2606:4700::1]:443, [2a06:98c1:3120::3]\n" +
		"9.9.9.9:8443 ; 2606:4700:7::/48\n" +
		"fe80::1%wlan0\n" +
		"https://8.8.4.4:2053/path\n" +
		"104.16.1.1 443 120ms\n" +
		"1.2.3.4\n" + // duplicate
		"not-an-ip.example\n" +
		"ip latency\n"
	res := ParseCustomListLenient(in)
	want := []string{
		"1.2.3.4/32", "5.6.7.0/24", "2606:4700:3033::6815:3e1/128",
		"2606:4700::1/128", "2a06:98c1:3120::3/128", "9.9.9.9/32",
		"2606:4700:7::/48", "fe80::1/128", "8.8.4.4/32", "104.16.1.1/32",
	}
	if len(res.Ranges) != len(want) {
		t.Fatalf("got %v, want %v", res.Ranges, want)
	}
	for i := range want {
		if res.Ranges[i] != want[i] {
			t.Fatalf("entry %d: got %q, want %q (all: %v)", i, res.Ranges[i], want[i], res.Ranges)
		}
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "not-an-ip.example" {
		t.Fatalf("skipped = %v", res.Skipped)
	}
}

// Regression: in "add custom on top of built-in" mode a pasted single
// address must actually be drawn. It used to be mixed into pools whose
// weights scale with block size (IPv4) or shrink with prefix length
// (an IPv6 /128 weighed 1/65536), so a pasted IPv6 address — or an Android
// DNS-seeded IPv6 address — was drawn zero times in 200,000 draws.
func TestExtraSinglesAreDrawnInMixedMode(t *testing.T) {
	src, err := NewSource(Options{
		IPv4: true, IPv6: true, Seed: 42,
		ExtraCIDRs: []string{"2606:4700::6810:84e5/128", "1.2.3.4/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var v6single, v4single int
	for i := 0; i < 20000; i++ {
		switch src.Random().String() {
		case "2606:4700::6810:84e5":
			v6single++
		case "1.2.3.4":
			v4single++
		}
	}
	if v6single == 0 {
		t.Error("pasted IPv6 single was never drawn in mixed mode")
	}
	if v4single == 0 {
		t.Error("pasted IPv4 single was never drawn in mixed mode")
	}
	if !src.HasIPv4() || !src.HasIPv6() {
		t.Error("HasIPv4/HasIPv6 should report both families present")
	}
}

func TestOnlyCustomIPv6Source(t *testing.T) {
	ranges, err := ParseCustomList("2606:4700:3033::6815:3e1\n2606:4700::6810:84e5")
	if err != nil {
		t.Fatal(err)
	}
	src, err := NewSource(Options{IPv4: true, ExtraCIDRs: ranges, OnlyExtra: true, SkipDirty: true, Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for ip := range src.Stream(make(chan struct{}), 10) {
		got[ip.String()] = true
	}
	if len(got) != 2 || !got["2606:4700:3033::6815:3e1"] || !got["2606:4700::6810:84e5"] {
		t.Fatalf("stream = %v", got)
	}
	if n := AddressCount(ranges, 1000); n != 2 {
		t.Fatalf("AddressCount = %d", n)
	}
}

// AddressCount must match the addresses randomInNet can actually return, or a
// short custom list makes the progress bar stall and the stream spin on misses.
func TestAddressCountMatchesUniqueHosts(t *testing.T) {
	cases := []struct {
		cidr string
		want int
	}{
		{"192.0.2.0/24", 254},
		{"192.0.2.0/25", 127},
		{"192.0.2.0/23", 510},
		{"192.0.2.0/30", 3},
		{"192.0.2.0/31", 1},
		{"192.0.2.1/32", 1},
		{"192.0.2.0/16", 65534},
		{"2001:db8::/126", 4},
	}
	for _, tc := range cases {
		if got := AddressCount([]string{tc.cidr}, 100000); got != tc.want {
			t.Errorf("AddressCount(%s) = %d, want %d", tc.cidr, got, tc.want)
		}
	}
}
