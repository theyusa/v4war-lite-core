package warpprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

var optionsContext = sync.OnceValue(func() context.Context {
	return include.Context(context.Background())
})

// Prober validates WARP endpoint configs and exposes probe helpers.
type Prober struct {
	wireGuard *option.WireGuardEndpointOptions
	masque    *option.MASQUEOutboundOptions
}

type Result struct {
	Sent     int
	Answered int
	Median   time.Duration
	Err      error
}

// New decodes a wireguard endpoint or masque outbound object.
func New(ctx context.Context, configJSON string) (*Prober, error) {
	endpoint, err := singjson.UnmarshalExtendedContext[option.Endpoint](optionsContext(), []byte(configJSON))
	if err == nil {
		if options, ok := endpoint.Options.(*option.WireGuardEndpointOptions); ok {
			return &Prober{wireGuard: options}, nil
		}
	}
	outbound, obErr := singjson.UnmarshalExtendedContext[option.Outbound](optionsContext(), []byte(configJSON))
	if obErr == nil {
		if options, ok := outbound.Options.(*option.MASQUEOutboundOptions); ok {
			return &Prober{masque: options}, nil
		}
	}
	return nil, fmt.Errorf("expected a wireguard endpoint or masque outbound")
}

// DefaultPort is the port a target without one is probed on.
func (p *Prober) DefaultPort() uint16 {
	if p.masque != nil {
		return 443
	}
	return 2408
}

// Handshake measures reachability to target on the configured WARP port.
func (p *Prober) Handshake(ctx context.Context, target netip.AddrPort, listenerControl control.Func) (time.Duration, error) {
	return 0, errors.New("warp handshake probe is unavailable in lite core")
}

// Probe runs attempts handshakes in sequence, each waiting up to timeout.
func (p *Prober) Probe(ctx context.Context, target netip.AddrPort, listenerControl control.Func, attempts int, timeout time.Duration) Result {
	var (
		result Result
		rtts   []time.Duration
	)
	for range attempts {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		rtt, err := p.Handshake(attemptCtx, target, listenerControl)
		cancel()
		if err == nil {
			result.Sent++
			rtts = append(rtts, rtt)
			continue
		}
		if ctx.Err() != nil {
			break
		}
		result.Sent++
		if result.Err == nil || isTimeout(result.Err) {
			result.Err = err
		}
	}
	result.Answered = len(rtts)
	result.Median = median(rtts)
	return result
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func median(values []time.Duration) time.Duration {
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle]
	}
	return (values[middle-1] + values[middle]) / 2
}

// WithServices copies running box services onto ctx.
func WithServices(ctx, box context.Context) context.Context {
	ctx = service.ContextWithRegistry(ctx, service.NewRegistry())
	copyService[adapter.DNSRouter](ctx, box)
	copyService[adapter.DNSTransportManager](ctx, box)
	copyService[adapter.NetworkManager](ctx, box)
	copyService[ntp.TimeService](ctx, box)
	copyService[adapter.CertificateStore](ctx, box)
	return ctx
}

func copyService[T any](ctx, from context.Context) {
	if value := service.FromContext[T](from); any(value) != nil {
		service.MustRegister(ctx, value)
	}
}
