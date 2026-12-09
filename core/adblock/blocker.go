package adblock

import (
	"strings"
	"sync"
)

// Blocker handles domain blocking with priority-based rules.
// Priority order: custom allow > custom block > whitelist > security > ad blocklist.
type Blocker struct {
	mu sync.RWMutex

	// Ad domains (main blocklist)
	adDomains map[string]struct{}
	// Security domains (malware/phishing)
	securityDomains map[string]struct{}
	// Whitelisted domains (always allowed)
	whitelistedDomains map[string]struct{}
	// Custom allow rules (@@||example.com^)
	customAllowDomains map[string]struct{}
	// Custom block rules (||example.com^)
	customBlockDomains map[string]struct{}
	// Wildcard rules (e.g., *.ads.example.com)
	wildcardBlocks    []string
	wildcardAllows    []string
	wildcardWhitelist []string
}

// BlockResult holds the result of a domain check.
type BlockResult struct {
	Blocked   bool
	BlockedBy string // "ad", "security", "custom", or ""
}

// NewBlocker creates a new Blocker instance.
func NewBlocker() *Blocker {
	return &Blocker{
		adDomains:          make(map[string]struct{}),
		securityDomains:    make(map[string]struct{}),
		whitelistedDomains: make(map[string]struct{}),
		customAllowDomains: make(map[string]struct{}),
		customBlockDomains: make(map[string]struct{}),
	}
}

// LoadDomains loads ad domains from newline-separated data.
func (b *Blocker) LoadDomains(data string) int {
	next := make(map[string]struct{})
	for _, line := range strings.Split(data, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		next[domain] = struct{}{}
	}
	b.mu.Lock()
	b.adDomains = next
	count := len(next)
	b.mu.Unlock()
	return count
}

// LoadSecurityDomains loads security (malware/phishing) domains.
func (b *Blocker) LoadSecurityDomains(data string) int {
	next := make(map[string]struct{})
	for _, line := range strings.Split(data, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		next[domain] = struct{}{}
	}
	b.mu.Lock()
	b.securityDomains = next
	count := len(next)
	b.mu.Unlock()
	return count
}

// LoadWhitelist loads whitelisted domains.
// Entries with a "*." prefix are treated as wildcard suffix patterns
// (e.g., "*.example.com" matches "x.example.com" but not "example.com").
func (b *Blocker) LoadWhitelist(data string) int {
	next := make(map[string]struct{})
	var wildcards []string
	for _, line := range strings.Split(data, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			wildcards = append(wildcards, domain[2:])
		} else {
			next[domain] = struct{}{}
		}
	}
	b.mu.Lock()
	b.whitelistedDomains = next
	b.wildcardWhitelist = wildcards
	count := len(next) + len(wildcards)
	b.mu.Unlock()
	return count
}

// LoadCustomRules loads custom allow and block rules.
func (b *Blocker) LoadCustomRules(allowData, blockData string) (int, int) {
	nextAllow := make(map[string]struct{})
	var wildAllows []string
	for _, line := range strings.Split(allowData, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			wildAllows = append(wildAllows, domain[2:])
		} else {
			nextAllow[domain] = struct{}{}
		}
	}

	nextBlock := make(map[string]struct{})
	var wildBlocks []string
	for _, line := range strings.Split(blockData, "\n") {
		domain := normalizeRuleDomain(line)
		if domain == "" {
			continue
		}
		if strings.HasPrefix(domain, "*.") {
			wildBlocks = append(wildBlocks, domain[2:])
		} else {
			nextBlock[domain] = struct{}{}
		}
	}

	b.mu.Lock()
	b.customAllowDomains = nextAllow
	b.wildcardAllows = wildAllows
	b.customBlockDomains = nextBlock
	b.wildcardBlocks = wildBlocks
	allowCount := len(nextAllow) + len(wildAllows)
	blockCount := len(nextBlock) + len(wildBlocks)
	b.mu.Unlock()
	return allowCount, blockCount
}

// IsBlocked checks if a domain should be blocked.
// Returns the block result with reason.
func (b *Blocker) IsBlocked(domain string) BlockResult {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return BlockResult{Blocked: false}
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	// Priority 1: Custom allow rules
	if checkDomainAndParents(domain, b.customAllowDomains) || matchesWildcard(domain, b.wildcardAllows) {
		return BlockResult{Blocked: false}
	}

	// Priority 2: Custom block rules
	if checkDomainAndParents(domain, b.customBlockDomains) || matchesWildcard(domain, b.wildcardBlocks) {
		return BlockResult{Blocked: true, BlockedBy: "custom"}
	}

	// Priority 3: Whitelist
	if checkDomainAndParents(domain, b.whitelistedDomains) || matchesWildcard(domain, b.wildcardWhitelist) {
		return BlockResult{Blocked: false}
	}

	// Priority 4: Security domains (malware/phishing)
	if checkDomainAndParents(domain, b.securityDomains) {
		return BlockResult{Blocked: true, BlockedBy: "security"}
	}

	// Priority 5: Ad domains
	if checkDomainAndParents(domain, b.adDomains) {
		return BlockResult{Blocked: true, BlockedBy: "ad"}
	}

	return BlockResult{Blocked: false}
}

func normalizeRuleDomain(line string) string {
	domain := strings.TrimSpace(strings.ToLower(line))
	if domain == "" || strings.HasPrefix(domain, "#") {
		return ""
	}
	return strings.TrimSuffix(domain, ".")
}

// checkDomainAndParents checks if a domain or any of its parent domains
// exists in the given set.
func checkDomainAndParents(domain string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	d := domain
	for {
		if _, ok := set[d]; ok {
			return true
		}
		idx := strings.IndexByte(d, '.')
		if idx < 0 {
			break
		}
		d = d[idx+1:]
	}
	return false
}

// matchesWildcard checks if domain matches any wildcard pattern.
// Wildcard patterns like "*.ads.example.com" match "x.ads.example.com"
// but NOT "ads.example.com" itself.
func matchesWildcard(domain string, patterns []string) bool {
	for _, suffix := range patterns {
		if strings.HasSuffix(domain, "."+suffix) && domain != suffix {
			return true
		}
	}
	return false
}
