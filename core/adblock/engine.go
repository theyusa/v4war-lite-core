package adblock

import (
	"encoding/json"
	"os"
	"sync/atomic"
	"time"

	sbdns "github.com/sagernet/sing-box/dns"
)

// LogCallback receives DNS query evaluations from the shared adblock engine.
type LogCallback interface {
	OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64)
}

type callbackBox struct {
	cb LogCallback
}

// Engine owns the live Blocker, atomic enabled flag, statistics, and log callback.
type Engine struct {
	enabled  atomic.Bool
	blocker  *Blocker
	callback atomic.Pointer[callbackBox]

	totalQueries   atomic.Int64
	blockedQueries atomic.Int64
	adCount        atomic.Int64
	securityCount  atomic.Int64
	whitelistCount atomic.Int64
	customAllowCnt atomic.Int64
	customBlockCnt atomic.Int64
}

var defaultEngine = NewEngine()

// Default returns the process-wide shared AdBlock engine.
func Default() *Engine {
	return defaultEngine
}

// NewEngine creates an independent Engine instance.
func NewEngine() *Engine {
	return &Engine{
		blocker: NewBlocker(),
	}
}

func (e *Engine) SetEnabled(enabled bool) {
	e.enabled.Store(enabled)
}

func (e *Engine) IsEnabled() bool {
	return e.enabled.Load()
}

func (e *Engine) SetLogCallback(cb LogCallback) {
	if cb == nil {
		e.callback.Store(nil)
		return
	}
	e.callback.Store(&callbackBox{cb: cb})
}

// LoadLists hot-reloads all compiled list files using page-aligned mmap without restarting VPN.
func (e *Engine) LoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile string) error {
	adData, err := readFileMmap(adFile)
	if err != nil {
		return err
	}
	securityData, err := readFileMmap(securityFile)
	if err != nil {
		return err
	}
	whitelistData, err := readFileMmap(whitelistFile)
	if err != nil {
		return err
	}
	customAllowData, err := readFileMmap(customAllowFile)
	if err != nil {
		return err
	}
	customBlockData, err := readFileMmap(customBlockFile)
	if err != nil {
		return err
	}

	e.adCount.Store(int64(e.blocker.LoadDomains(adData)))
	e.securityCount.Store(int64(e.blocker.LoadSecurityDomains(securityData)))
	e.whitelistCount.Store(int64(e.blocker.LoadWhitelist(whitelistData)))
	allowCnt, blockCnt := e.blocker.LoadCustomRules(customAllowData, customBlockData)
	e.customAllowCnt.Store(int64(allowCnt))
	e.customBlockCnt.Store(int64(blockCnt))
	return nil
}

// CheckDomain implements github.com/sagernet/sing-box/dns.AdblockHook.
func (e *Engine) CheckDomain(domain string) sbdns.AdblockDecision {
	if !e.enabled.Load() {
		return sbdns.AdblockDecision{}
	}
	res := e.blocker.IsBlocked(domain)
	return sbdns.AdblockDecision{
		Blocked: res.Blocked,
		Reason:  res.BlockedBy,
	}
}

// RecordQuery implements github.com/sagernet/sing-box/dns.AdblockHook.
func (e *Engine) RecordQuery(domain string, blocked bool, reason string, timestampMs int64) {
	if timestampMs <= 0 {
		timestampMs = time.Now().UnixMilli()
	}
	e.totalQueries.Add(1)
	if blocked {
		e.blockedQueries.Add(1)
	}
	if box := e.callback.Load(); box != nil && box.cb != nil {
		box.cb.OnDnsQuery(domain, blocked, reason, timestampMs)
	}
}

// CheckAndRecord evaluates a domain and records the query event (used by Xray DNS pipeline).
func (e *Engine) CheckAndRecord(domain string) (blocked bool, reason string) {
	decision := e.CheckDomain(domain)
	e.RecordQuery(domain, decision.Blocked, decision.Reason, time.Now().UnixMilli())
	return decision.Blocked, decision.Reason
}

// StatsJSON returns a JSON snapshot of counters and active rule counts.
func (e *Engine) StatsJSON() string {
	payload := struct {
		Enabled          bool  `json:"enabled"`
		TotalQueries     int64 `json:"total_queries"`
		BlockedQueries   int64 `json:"blocked_queries"`
		AdRules          int64 `json:"ad_rules"`
		SecurityRules    int64 `json:"security_rules"`
		WhitelistRules   int64 `json:"whitelist_rules"`
		CustomAllowRules int64 `json:"custom_allow_rules"`
		CustomBlockRules int64 `json:"custom_block_rules"`
		ActiveRules      int64 `json:"active_rules"`
	}{
		Enabled:          e.enabled.Load(),
		TotalQueries:     e.totalQueries.Load(),
		BlockedQueries:   e.blockedQueries.Load(),
		AdRules:          e.adCount.Load(),
		SecurityRules:    e.securityCount.Load(),
		WhitelistRules:   e.whitelistCount.Load(),
		CustomAllowRules: e.customAllowCnt.Load(),
		CustomBlockRules: e.customBlockCnt.Load(),
	}
	payload.ActiveRules = payload.AdRules + payload.SecurityRules + payload.WhitelistRules + payload.CustomAllowRules + payload.CustomBlockRules
	raw, err := json.Marshal(payload)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// ClearStats resets query counters without clearing loaded rules.
func (e *Engine) ClearStats() {
	e.totalQueries.Store(0)
	e.blockedQueries.Store(0)
}

func readFileMmap(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() == 0 {
		return "", nil
	}
	data, cleanup, err := mmapFd(int(f.Fd()), 0, info.Size())
	if err != nil {
		return "", err
	}
	defer cleanup()
	return string(data), nil
}
