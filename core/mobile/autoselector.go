package mobile

import (
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// The same flattening and action semantics as the desktop's QueryAutoSelectors / AutoSelectorAction RPC
// (internal/rpc/autoselector.go); times are unix milliseconds, 0 = never.

type AutoSelectorMember struct {
	Tag             string
	Rank            int32
	State           string
	Selected        bool
	SelectedUDP     bool
	Qualified       bool
	Active          bool
	AverageMs       int32
	DeviationMs     int32
	MinMs           int32
	MaxMs           int32
	Samples         int32
	Failures        int32
	Probes          int32
	DialTotal       int32
	DialFail        int32
	LastOkMs        int64
	LastProbeMs     int64
	CooldownUntilMs int64
	LastError       string
	Priority        int32
	Streak          int32
	LastFailureMs   int64
	FirstByteMs     int32
	PassiveAnswered int32
	PassiveFailed   int32
	RecentAnswered  int32
	RecentFailed    int32
	SuspectUntilMs  int64
}

type AutoSelectorMemberIterator interface {
	Len() int32
	HasNext() bool
	Next() *AutoSelectorMember
}

type AutoSelectorStatus struct {
	Tag              string
	Phase            string
	Selected         string
	SelectedUDP      string
	Pinned           string
	Strategy         string
	FailbackChecks   int32
	FailbackDelayMs  int64
	Passive          bool
	SitesRemembered  int32
	Balance          bool
	BalanceMode      string
	Suspended        bool
	SuspendedSinceMs int64
	MembersTotal     int32
	MembersProbed    int32
	MembersAlive     int32
	MembersQualified int32
	MembersCooldown  int32
	ProbesInFlight   int32
	RoundsCompleted  int32
	LastRoundMs      int64
	NextRoundMs      int64
	LastSwitchMs     int64
	LastSwitchReason string
	members          []*AutoSelectorMember
}

// Members in rank order.
func (s *AutoSelectorStatus) Members() AutoSelectorMemberIterator {
	return newIterator(s.members)
}

type AutoSelectorStatusIterator interface {
	Len() int32
	HasNext() bool
	Next() *AutoSelectorStatus
}

// Idempotent: reading clears nothing, so any number of pollers may call it. Empty when none runs.
func (i *Instance) QueryAutoSelectors() AutoSelectorStatusIterator {
	var statuses []*AutoSelectorStatus
	for _, selector := range i.autoSelectors() {
		statuses = append(statuses, i.newURLTestAutoSelectorStatus(selector))
	}
	return newIterator(statuses)
}

// action "recheck" re-probes every member now; "select" pins member, and an empty member hands the group back to
// automatic selection. An empty tag applies the action to every running auto-selector.
func (i *Instance) AutoSelectorAction(tag string, action string, member string) error {
	selectors := i.autoSelectors()
	if len(selectors) == 0 {
		return E.New("no auto selector is running")
	}
	if tag != "" {
		selectors = common.Filter(selectors, func(selector *group.URLTest) bool {
			return selector.Tag() == tag
		})
		if len(selectors) == 0 {
			return E.New("no auto selector with tag ", tag)
		}
	}
	switch action {
	case "recheck":
		for _, selector := range selectors {
			selector.CheckOutbounds()
		}
	case "select":
		if member != "" {
			return E.New("manual selection is not supported on urltest group")
		}
	default:
		return E.New("unknown auto selector action: ", action)
	}
	return nil
}

var screenOffState atomic.Bool

// SetScreenOff stores the screen-off hint for callers.
func SetScreenOff(off bool) {
	screenOffState.Store(off)
}

func (i *Instance) autoSelectors() []*group.URLTest {
	if !i.running() {
		return nil
	}
	var selectors []*group.URLTest
	for _, outbound := range i.outbounds.Outbounds() {
		if selector, isURLTest := outbound.(*group.URLTest); isURLTest {
			selectors = append(selectors, selector)
		}
	}
	return selectors
}

func unixMilliOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func (i *Instance) newURLTestAutoSelectorStatus(selector *group.URLTest) *AutoSelectorStatus {
	var selectedTag string
	if selected := selector.Selected(N.NetworkTCP); selected != nil {
		selectedTag = selected.Tag()
	}
	var selectedUDPTag string
	if selectedUDP := selector.Selected(N.NetworkUDP); selectedUDP != nil {
		selectedUDPTag = selectedUDP.Tag()
	}
	running, _, _, lastEnd := selector.RunStateLx()
	var probesInFlight int32
	if running {
		probesInFlight = 1
	}
	interval := selector.IntervalLx()
	var nextRoundMs int64
	if !lastEnd.IsZero() && interval > 0 {
		nextRoundMs = lastEnd.Add(interval).UnixMilli()
	}
	penalties := selector.PenaltiesLx()
	all := selector.All()
	phase := "idle"
	if running {
		phase = "probing"
	}
	out := &AutoSelectorStatus{
		Tag:            selector.Tag(),
		Phase:          phase,
		Selected:       selectedTag,
		SelectedUDP:    selectedUDPTag,
		Strategy:       selector.Type(),
		MembersTotal:   int32(len(all)),
		ProbesInFlight: probesInFlight,
		LastRoundMs:    unixMilliOrZero(lastEnd),
		NextRoundMs:    nextRoundMs,
		members:        make([]*AutoSelectorMember, 0, len(all)),
	}
	var probed, alive int32
	for rank, memberTag := range all {
		delayMs := int32(0)
		var lastOkMs int64
		var state string
		memberOutbound, loaded := i.outbounds.Outbound(memberTag)
		if loaded && i.urlTestHistory != nil {
			if hist := i.urlTestHistory.LoadURLTestHistory(group.RealTag(memberOutbound, N.NetworkTCP)); hist != nil {
				probed++
				lastOkMs = unixMilliOrZero(hist.Time)
				if hist.Delay > 0 {
					alive++
					delayMs = int32(hist.Delay)
					state = "alive"
				} else {
					state = "dead"
				}
			}
		}
		if state == "" {
			state = "untested"
		}
		var failures int32
		if penalties != nil {
			failures = penalties[memberTag]
		}
		qualified := state == "alive" && failures == 0
		if qualified {
			out.MembersQualified++
		}
		out.members = append(out.members, &AutoSelectorMember{
			Tag:         memberTag,
			Rank:        int32(rank + 1),
			State:       state,
			Selected:    memberTag == selectedTag,
			SelectedUDP: memberTag == selectedUDPTag,
			Qualified:   qualified,
			Active:      memberTag == selectedTag,
			AverageMs:   delayMs,
			MinMs:       delayMs,
			MaxMs:       delayMs,
			Failures:    failures,
			LastOkMs:    lastOkMs,
			LastProbeMs: lastOkMs,
		})
	}
	out.MembersProbed = probed
	out.MembersAlive = alive
	return out
}
