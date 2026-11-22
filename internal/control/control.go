package control

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/control/controlclient"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/logid"
	"tailscale.com/types/netmap"
	"tailscale.com/util/eventbus"
)

var (
	ErrAuthenticationRequired = errors.New("control: interactive authorization required; configure an auth key or an authorization callback")
	ErrTailnetLockUnsupported = errors.New("control: Tailnet Lock requires peer signature verification, which this gateway does not implement")
	ErrNodeKeyExpired         = errors.New("control: node key expired; reauthorize this identity before restarting it")
	ErrClosed                 = errors.New("control: client is closed")
)

// Pool shares host-wide coordination dependencies. Create one pool per gateway,
// not per tailnet. Individual identities retain separate authenticated Noise
// control connections and immutable network maps.
type Pool struct {
	Bus    *eventbus.Bus
	NetMon *netmon.Monitor
	Dialer *tsdial.Dialer
	Health *health.Tracker
	close  sync.Once
}

func NewPool() (*Pool, error) {
	b := eventbus.New()
	m, err := netmon.New(b, logger.Discard)
	if err != nil {
		b.Close()
		return nil, fmt.Errorf("control: create network monitor: %w", err)
	}
	return NewPoolWithMonitor(b, m), nil
}

// NewPoolWithMonitor takes ownership of an event bus and a monitor created on
// that bus. Tests in restricted containers can supply netmon.NewStatic(). A
// static monitor intentionally does not detect host network changes.
func NewPoolWithMonitor(b *eventbus.Bus, m *netmon.Monitor) *Pool {
	if b == nil || m == nil {
		panic("control: event bus and network monitor are required")
	}
	d := tsdial.NewDialer(m)
	d.SetBus(b)
	d.Logf = logger.Discard
	p := &Pool{Bus: b, NetMon: m, Dialer: d, Health: health.NewTracker(b)}
	m.Start()
	return p
}

// Close must run after all clients using the pool have stopped.
func (p *Pool) Close() error {
	var err error
	p.close.Do(func() {
		err = errors.Join(p.Dialer.Close(), p.NetMon.Close())
		p.Bus.Close()
	})
	return err
}

// Snapshot is an immutable control-plane view. Map and its backing views must
// never be modified. Keys are provided explicitly because registration can
// rotate the node key. ReceivedAt is the last full-map observation, not proof
// that a recently received heartbeat changed policy.
type Snapshot struct {
	TenantID   uint64
	Map        *netmap.NetworkMap
	Keys       Keys
	ReceivedAt time.Time
}

type Config struct {
	TenantID   uint64
	StatePath  string
	ControlURL string // defaults to https://controlplane.tailscale.com
	Hostname   string
	AuthKey    string // enrollment only; never written to the identity state file
	Tags       []string
	Endpoints  []netip.AddrPort // externally reachable fixed UDP endpoints
	HomeDERP   int
	// OnMap runs serially on the control reader. A returned error is fatal and
	// leaves the caller responsible for withdrawing the previous data plane.
	OnMap func(Snapshot) error
	// OnAuthURL is optional. Without it, interactive registration fails closed.
	// The callback receives a sensitive one-time URL; it must not be logged.
	OnAuthURL func(string) error
	// OnDisconnect runs after a map stream ends, allowing the owner to apply
	// its availability/stale-policy policy. Errors intentionally omit raw
	// server responses, which could contain sensitive enrollment material.
	OnDisconnect func(error)
	// AllowHTTPControl is for an explicit local test control server only.
	// It never permits non-loopback plaintext control URLs.
	AllowHTTPControl bool
}

type Client struct {
	cfg        Config
	state      *stateStore
	direct     *controlclient.Direct
	mu         sync.Mutex
	running    bool
	closed     bool
	cancel     context.CancelFunc
	pollCancel context.CancelFunc
	closeOnce  sync.Once
	latest     atomic.Pointer[Snapshot]
	done       chan struct{}
}

func New(pool *Pool, cfg Config) (*Client, error) {
	if pool == nil || pool.Bus == nil || pool.NetMon == nil || pool.Dialer == nil {
		return nil, errors.New("control: shared pool is required")
	}
	if cfg.TenantID == 0 || cfg.Hostname == "" || cfg.OnMap == nil {
		return nil, errors.New("control: tenant ID, hostname, and OnMap are required")
	}
	if cfg.ControlURL == "" {
		cfg.ControlURL = "https://controlplane.tailscale.com"
	}
	cfg.ControlURL = strings.TrimRight(cfg.ControlURL, "/")
	u, err := url.Parse(cfg.ControlURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("control: invalid coordination URL")
	}
	if u.Scheme != "https" {
		ip, e := netip.ParseAddr(u.Hostname())
		if !cfg.AllowHTTPControl || u.Scheme != "http" || e != nil || !ip.IsLoopback() {
			return nil, errors.New("control: HTTPS is required except for an explicitly enabled loopback test server")
		}
	}
	for _, tag := range cfg.Tags {
		if !strings.HasPrefix(tag, "tag:") || len(tag) <= 4 {
			return nil, errors.New("control: invalid advertised tag")
		}
	}
	if cfg.HomeDERP < 0 || cfg.HomeDERP > 65535 {
		return nil, errors.New("control: invalid DERP region")
	}
	for _, ep := range cfg.Endpoints {
		if !ep.IsValid() || ep.Port() == 0 || ep.Addr().IsUnspecified() {
			return nil, errors.New("control: invalid advertised UDP endpoint")
		}
	}
	st, err := openState(cfg.StatePath, cfg.TenantID, cfg.ControlURL)
	if err != nil {
		return nil, err
	}
	id, err := logid.NewPrivateID()
	if err != nil {
		st.close()
		return nil, err
	}
	hi := &tailcfg.Hostinfo{
		IPNVersion: "tailgate-prototype", Hostname: cfg.Hostname, OS: "linux",
		BackendLogID: id.Public().String(), RequestTags: slices.Clone(cfg.Tags),
		NetInfo: &tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID(cfg.HomeDERP)},
	}
	dc, err := controlclient.NewDirect(controlclient.Options{
		Persist: st.persisted(), GetMachinePrivateKey: func() (key.MachinePrivate, error) { return st.machine(), nil },
		ServerURL: cfg.ControlURL, AuthKey: cfg.AuthKey, Hostinfo: hi,
		DiscoPublicKey: st.keys().DiscoPrivate.Public(),
		Dialer:         pool.Dialer, HealthTracker: pool.Health, Bus: pool.Bus, Logf: logger.Discard,
	})
	if err != nil {
		st.close()
		return nil, fmt.Errorf("control: initialize protocol client: %w", err)
	}
	c := &Client{cfg: cfg, state: st, direct: dc, done: make(chan struct{})}
	c.setEndpoints(cfg.Endpoints)
	return c, nil
}

func (c *Client) Keys() Keys { return c.state.keys() }

func (c *Client) Snapshot() *Snapshot { return c.latest.Load() }

func (c *Client) setEndpoints(eps []netip.AddrPort) bool {
	endpoints := make([]tailcfg.Endpoint, len(eps))
	for i, ep := range eps {
		endpoints[i] = tailcfg.Endpoint{Addr: ep, Type: tailcfg.EndpointExplicitConf}
	}
	return c.direct.SetEndpoints(endpoints)
}

// SetEndpoints changes the advertised direct UDP endpoints. Restarting just the
// map loop sends an update without re-enrolling the identity.
func (c *Client) SetEndpoints(eps []netip.AddrPort) error {
	for _, ep := range eps {
		if !ep.IsValid() || ep.Port() == 0 || ep.Addr().IsUnspecified() {
			return errors.New("control: invalid advertised UDP endpoint")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if c.setEndpoints(eps) && c.pollCancel != nil {
		c.pollCancel()
	}
	return nil
}

// SetHomeDERP advertises the relay where this node is currently connected.
func (c *Client) SetHomeDERP(region int) error {
	if region < 0 || region > 65535 {
		return errors.New("control: invalid DERP region")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	if c.direct.SetNetInfo(&tailcfg.NetInfo{PreferredDERP: tailcfg.DERPRegionID(region)}) && c.pollCancel != nil {
		c.pollCancel()
	}
	return nil
}

// Run authenticates and continuously streams policy/peer updates until ctx is
// cancelled or the client is closed. Transient transport errors are retried
// with bounded exponential backoff and jitter. Run is single-use.
func (c *Client) Run(ctx context.Context) error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.running {
		c.mu.Unlock()
		return errors.New("control: Run is single-use")
	}
	c.running = true
	ctx, c.cancel = context.WithCancel(ctx)
	c.mu.Unlock()
	defer c.cancel()
	defer close(c.done)

	backoff := time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		authURL, err := c.direct.TryLogin(ctx, 0)
		if err == nil {
			for authURL != "" {
				if c.cfg.OnAuthURL == nil {
					return ErrAuthenticationRequired
				}
				if err := c.cfg.OnAuthURL(authURL); err != nil {
					return errors.New("control: authorization callback failed")
				}
				authURL, err = c.direct.WaitLoginURL(ctx, authURL)
				if err != nil {
					break
				}
			}
		}
		if err == nil {
			if err := c.state.update(c.direct.GetPersist()); err != nil {
				return fmt.Errorf("control: persist registered identity: %w", err)
			}
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if c.cfg.OnDisconnect != nil {
			c.cfg.OnDisconnect(errors.New("control: enrollment transport or server error"))
		}
		if err := waitRetry(ctx, backoff); err != nil {
			return err
		}
		backoff = min(30*time.Second, backoff*2)
	}
	backoff = time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s := c.Snapshot(); s != nil && selfExpired(s.Map) {
			return ErrNodeKeyExpired
		}
		pollCtx, cancel := context.WithCancel(ctx)
		c.mu.Lock()
		c.pollCancel = cancel
		c.mu.Unlock()
		u := &updater{client: c, cancel: cancel}
		if s := c.Snapshot(); s != nil {
			u.setExpiry(s.Map)
		}
		// At current capability versions streaming requests are read-only.
		// Endpoints, discovery keys and relay selection MUST first be sent in
		// a separate non-streaming request, even on the initial connection.
		err := c.direct.SendUpdate(pollCtx)
		if err == nil {
			err = c.direct.PollNetMap(pollCtx, u)
		}
		cancel()
		if u.expiryTimer != nil {
			u.expiryTimer.Stop()
		}
		c.mu.Lock()
		c.pollCancel = nil
		c.mu.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if u.err != nil {
			return u.err
		}
		if c.cfg.OnDisconnect != nil {
			c.cfg.OnDisconnect(errors.New("control: map stream disconnected"))
		}
		if errors.Is(err, context.Canceled) {
			continue
		}
		if u.received {
			backoff = time.Second
		}
		if err := waitRetry(ctx, backoff); err != nil {
			return err
		}
		backoff = min(30*time.Second, backoff*2)
	}
}

func waitRetry(ctx context.Context, base time.Duration) error {
	t := time.NewTimer(base/2 + time.Duration(rand.Int64N(int64(base/2)+1)))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type updater struct {
	client      *Client
	cancel      context.CancelFunc
	err         error
	received    bool
	expiryTimer *time.Timer
}

func selfExpired(nm *netmap.NetworkMap) bool {
	expiry := nm.SelfKeyExpiry()
	return nm.SelfNode.Expired() || (!expiry.IsZero() && !expiry.After(time.Now()))
}

// Expiry must also take effect when the control stream is idle. The callback
// only wakes the polling loop, which checks the current map before returning
// ErrNodeKeyExpired; a concurrent expiry extension merely causes a repoll.
func (u *updater) setExpiry(nm *netmap.NetworkMap) {
	if u.expiryTimer != nil {
		u.expiryTimer.Stop()
	}
	expiry := nm.SelfKeyExpiry()
	if !expiry.IsZero() {
		u.expiryTimer = time.AfterFunc(time.Until(expiry), u.cancel)
	}
}

func (u *updater) UpdateFullNetmap(nm *netmap.NetworkMap) {
	if u.err != nil {
		return
	}
	if nm == nil || !nm.SelfNode.Valid() {
		u.err = errors.New("control: received network map without a self node")
		u.cancel()
		return
	}
	if nm.TKAEnabled {
		u.err = ErrTailnetLockUnsupported
		u.cancel()
		return
	}
	if selfExpired(nm) {
		u.err = ErrNodeKeyExpired
		u.cancel()
		return
	}
	u.setExpiry(nm)
	c := u.client
	if err := c.state.update(c.direct.GetPersist()); err != nil {
		u.err = fmt.Errorf("control: persist updated identity: %w", err)
		u.cancel()
		return
	}
	k := c.Keys()
	if nm.NodeKey != k.NodePrivate.Public() {
		u.err = errors.New("control: local node key does not match coordination map")
		u.cancel()
		return
	}
	s := &Snapshot{TenantID: c.cfg.TenantID, Map: nm, Keys: k, ReceivedAt: time.Now()}
	if err := c.cfg.OnMap(*s); err != nil {
		u.err = fmt.Errorf("control: owner rejected network map: %w", err)
		u.cancel()
		return
	}
	c.latest.Store(s)
	u.received = true
}

// Close cancels outstanding operations and closes the authenticated control
// connection, and waits for Run to return. Do not call it from OnMap or
// OnDisconnect, which execute on Run's goroutine. Close all clients before Pool.
func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closed = true
		running := c.running
		if c.cancel != nil {
			c.cancel()
		}
		c.mu.Unlock()
		err = c.direct.Close()
		if running {
			<-c.done
		}
		err = errors.Join(err, c.state.close())
	})
	return err
}
