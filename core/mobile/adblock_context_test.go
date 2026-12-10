package mobile

import (
	"testing"

	"V4WarLiteCore/adblock"

	sbdns "github.com/sagernet/sing-box/dns"
)

func TestAdblockHookLiveVsProbeBoxContext(t *testing.T) {
	probeCtx := newBoxContext(nil, nil)
	if got := sbdns.AdblockHookFromContext(probeCtx); got != nil {
		t.Fatalf("expected probe/check box context to disable adblock hook, got %v", got)
	}

	liveCtx := sbdns.ContextWithAdblockHook(newBoxContext(nil, nil), adblock.Default())
	if got := sbdns.AdblockHookFromContext(liveCtx); got != adblock.Default() {
		t.Fatalf("expected live instance context to attach adblock.Default(), got %v", got)
	}
}
