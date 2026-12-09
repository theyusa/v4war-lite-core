package adblock

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type testCallback struct {
	mu     sync.Mutex
	events []struct {
		domain  string
		blocked bool
		reason  string
		ts      int64
	}
}

func (c *testCallback) OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, struct {
		domain  string
		blocked bool
		reason  string
		ts      int64
	}{domain, blocked, reason, timestampMs})
}

func TestBlockerPriorityAndWildcards(t *testing.T) {
	b := NewBlocker()
	b.LoadDomains("ads.example.com\ntracker.net\n")
	b.LoadSecurityDomains("malware.org\n")
	b.LoadWhitelist("safe.ads.example.com\n*.allowed.tracker.net\n")
	b.LoadCustomRules("override.malware.org\n*.vip.ads.example.com\n", "customblock.com\n*.bad.safe.ads.example.com\n")

	cases := []struct {
		domain  string
		blocked bool
		reason  string
	}{
		{"sub.ads.example.com", true, "ad"},
		{"safe.ads.example.com", false, ""},
		{"sub.safe.ads.example.com", false, ""},
		{"x.bad.safe.ads.example.com", true, "custom"},
		{"bad.safe.ads.example.com", false, ""},
		{"a.vip.ads.example.com", false, ""},
		{"malware.org", true, "security"},
		{"override.malware.org", false, ""},
		{"x.allowed.tracker.net", false, ""},
		{"allowed.tracker.net", true, "ad"},
		{"customblock.com", true, "custom"},
		{"clean.org", false, ""},
	}

	for _, tc := range cases {
		res := b.IsBlocked(tc.domain)
		if res.Blocked != tc.blocked || res.BlockedBy != tc.reason {
			t.Errorf("IsBlocked(%q) = %+v, want blocked=%v reason=%q", tc.domain, res, tc.blocked, tc.reason)
		}
	}
}

func TestMmapFdUnalignedAndEngineHotReload(t *testing.T) {
	dir := t.TempDir()
	adPath := filepath.Join(dir, "ad_domains.txt")
	secPath := filepath.Join(dir, "security_domains.txt")
	wlPath := filepath.Join(dir, "whitelist.txt")
	caPath := filepath.Join(dir, "custom_allow.txt")
	cbPath := filepath.Join(dir, "custom_block.txt")

	if err := os.WriteFile(adPath, []byte("ads.test\ndoubleclick.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secPath, []byte("evil.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("bank.gov.tr\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cbPath, []byte("custom.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Test mmapFd with non-zero unaligned offset
	f, err := os.Open(adPath)
	if err != nil {
		t.Fatal(err)
	}
	slice, cleanup, err := mmapFd(int(f.Fd()), 3, 5)
	if err != nil {
		f.Close()
		t.Fatalf("mmapFd unaligned failed: %v", err)
	}
	if string(slice) != ".test" {
		cleanup()
		f.Close()
		t.Fatalf("mmapFd unaligned got %q, want %q", string(slice), ".test")
	}
	cleanup()
	f.Close()

	eng := NewEngine()
	cb := &testCallback{}
	eng.SetLogCallback(cb)
	eng.SetEnabled(true)

	if err := eng.LoadLists(adPath, secPath, wlPath, caPath, cbPath); err != nil {
		t.Fatalf("LoadLists failed: %v", err)
	}

	if blocked, reason := eng.CheckAndRecord("sub.doubleclick.net"); !blocked || reason != "ad" {
		t.Fatalf("expected ad block, got blocked=%v reason=%q", blocked, reason)
	}
	if blocked, reason := eng.CheckAndRecord("evil.test"); !blocked || reason != "security" {
		t.Fatalf("expected security block, got blocked=%v reason=%q", blocked, reason)
	}
	if blocked, _ := eng.CheckAndRecord("bank.gov.tr"); blocked {
		t.Fatal("expected whitelisted domain not to be blocked")
	}

	// Concurrent reads + hot reload under -race
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				eng.CheckAndRecord("sub.doubleclick.net")
				_ = eng.StatsJSON()
			}
		}()
	}
	if err := os.WriteFile(caPath, []byte("doubleclick.net\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := eng.LoadLists(adPath, secPath, wlPath, caPath, cbPath); err != nil {
		t.Fatal(err)
	}
	wg.Wait()

	if blocked, _ := eng.CheckAndRecord("sub.doubleclick.net"); blocked {
		t.Fatal("expected hot-reloaded custom allow to unblock domain")
	}

	var stats struct {
		Enabled        bool  `json:"enabled"`
		TotalQueries   int64 `json:"total_queries"`
		BlockedQueries int64 `json:"blocked_queries"`
		ActiveRules    int64 `json:"active_rules"`
	}
	if err := json.Unmarshal([]byte(eng.StatsJSON()), &stats); err != nil {
		t.Fatalf("StatsJSON invalid JSON: %v", err)
	}
	if !stats.Enabled || stats.TotalQueries == 0 || stats.ActiveRules != 6 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	eng.ClearStats()
	if err := json.Unmarshal([]byte(eng.StatsJSON()), &stats); err != nil {
		t.Fatal(err)
	}
	if stats.TotalQueries != 0 || stats.BlockedQueries != 0 {
		t.Fatalf("expected ClearStats to reset counters, got %+v", stats)
	}
}
