package mobile

import "V4WarLiteCore/adblock"

// AdBlockLogCallback streams DNS query evaluations from Go to Kotlin/Android.
type AdBlockLogCallback interface {
	OnDnsQuery(domain string, blocked bool, reason string, timestampMs int64)
}

// AdblockSetEnabled enables or disables in-process DNS adblocking without restarting VPN.
func AdblockSetEnabled(enabled bool) {
	adblock.Default().SetEnabled(enabled)
}

// AdblockLoadLists hot-reloads the compiled adblock rule files without restarting VPN.
func AdblockLoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile string) error {
	return adblock.Default().LoadLists(adFile, securityFile, whitelistFile, customAllowFile, customBlockFile)
}

// AdblockSetLogCallback registers (or clears when nil) the live DNS query log callback.
func AdblockSetLogCallback(cb AdBlockLogCallback) {
	if cb == nil {
		adblock.Default().SetLogCallback(nil)
		return
	}
	adblock.Default().SetLogCallback(cb)
}

// AdblockStatsJson returns JSON statistics and active rule counts for the adblock engine.
func AdblockStatsJson() string {
	return adblock.Default().StatsJSON()
}

// AdblockClearStats resets the adblock query counters.
func AdblockClearStats() {
	adblock.Default().ClearStats()
}
