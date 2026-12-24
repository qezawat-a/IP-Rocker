package mobile

import "testing"

// The app sends its custom ranges box as typed: one per line even in comma
// mode, IPv6, bracketed forms and comments. None of it may fail the scan.
func TestCustomRangesAnyFormatScans(t *testing.T) {
	for _, mode := range []string{"lines", "comma"} {
		r := NewScanRequest()
		r.SetImportMode(mode)
		r.SetOnlyExtra(true)
		r.SetExtraCIDRs("1.2.3.4\r\n2606:4700:3033::6815:3e1\n[2606:4700::1]:443, 5.6.7.0/24 # office\nnot.an.ip")
		opts, err := r.toOptions(nil)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		if got := len(opts.Ranges.ExtraCIDRs); got != 4 {
			t.Fatalf("%s: %d ranges, want 4: %v", mode, got, opts.Ranges.ExtraCIDRs)
		}
	}
}

func TestReputationDefaultsOnAndToggleWorks(t *testing.T) {
	opts, err := NewScanRequest().toOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.Reputation {
		t.Error("app scans should run reputation lookups by default")
	}
	r := NewScanRequest()
	r.SetReputation(false)
	opts, err = r.toOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Reputation {
		t.Error("SetReputation(false) must disable lookups")
	}
}

func TestOnlyCustomWithNothingValidIsAClearError(t *testing.T) {
	r := NewScanRequest()
	r.SetOnlyExtra(true)
	r.SetExtraCIDRs("1.2.3.999")
	if _, err := r.toOptions(nil); err == nil {
		t.Fatal("expected an error")
	}
}
