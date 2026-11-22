package tailgate

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wedow/tailgate/internal/netstack"
	"github.com/wedow/tailgate/internal/policy"
)

type flowContextKey struct{}
type principalContextKey struct{}

type flowConn struct {
	net.Conn
	flow      netstack.Flow
	g         *Gateway
	once      sync.Once
	mu        sync.Mutex
	authority []byte // first authorized request; immutable for this connection
}

func (c *flowConn) Close() error {
	var err error
	c.once.Do(func() { c.g.connections.Delete(c); err = c.Conn.Close() })
	return err
}

type connListener struct {
	ch     chan net.Conn
	done   chan struct{}
	once   sync.Once
	mu     sync.Mutex
	closed bool
}

func newConnListener(n int) *connListener {
	return &connListener{ch: make(chan net.Conn, n), done: make(chan struct{})}
}
func (l *connListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}
func (l *connListener) Close() error {
	l.once.Do(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.closed = true
		close(l.done)
		for {
			select {
			case c := <-l.ch:
				c.Close()
			default:
				return
			}
		}
	})
	return nil
}
func (l *connListener) Addr() net.Addr {
	return &net.UnixAddr{Name: "tailgate/shared-netstack", Net: "unix"}
}
func (l *connListener) offer(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	select {
	case l.ch <- c:
		return true
	default:
		return false
	}
}

func (g *Gateway) accept(f netstack.Flow, c net.Conn) {
	g.mu.RLock()
	t := g.tenants[f.TenantID]
	g.mu.RUnlock()
	if t == nil || g.usable(t) == nil || f.Destination.Port() != t.cfg.Port {
		c.Close()
		return
	}
	fc := &flowConn{Conn: c, flow: f, g: g}
	g.connections.Store(fc, struct{}{})
	var accepted net.Conn = fc
	if t.cfg.TLSConfig != nil {
		accepted = tls.Server(fc, t.cfg.TLSConfig)
	}
	if !g.listener.offer(accepted) {
		fc.Close()
	}
}

func (g *Gateway) configureProxy(t *tenant) error {
	u, socket, err := parseBackend(t.cfg.Backend)
	if err != nil {
		return err
	}
	t.target = u
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{Proxy: nil, DialContext: d.DialContext, MaxIdleConns: 8, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 64, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second, ExpectContinueTimeout: time.Second, ForceAttemptHTTP2: true}
	if socket != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return d.DialContext(ctx, "unix", socket) }
	}
	t.transport = tr
	t.proxy = &httputil.ReverseProxy{Transport: tr, FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = u.Host
			stripIdentityHeaders(pr.Out.Header)
			pr.SetXForwarded()
			ctx := pr.In.Context().Value(principalContextKey{}).(requestAuthority)
			p := ctx.Principal
			pr.Out.Header.Set("Tailgate-Tenant-ID", ctx.Tenant)
			pr.Out.Header.Set("Tailgate-Principal-Kind", p.Kind)
			pr.Out.Header.Set("Tailgate-Subject", p.Subject)
			pr.Out.Header.Set("Tailgate-Node-ID", p.NodeID)
			b, _ := json.Marshal(ctx)
			pr.Out.Header.Set("Tailgate-Context", base64.RawURLEncoding.EncodeToString(b))
			if p.Kind == "user" {
				pr.Out.Header.Set("Tailscale-User-Login", mime.QEncoding.Encode("utf-8", p.Login))
				pr.Out.Header.Set("Tailscale-User-Name", mime.QEncoding.Encode("utf-8", p.DisplayName))
			}
			if len(p.Capabilities) > 0 {
				caps, _ := json.Marshal(p.Capabilities)
				pr.Out.Header.Set("Tailscale-App-Capabilities", mime.QEncoding.Encode("utf-8", string(caps)))
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.cfg.Logger.Debug("backend unavailable", "tenant", t.cfg.ID, "error", err)
			http.Error(w, "tenant backend unavailable", http.StatusBadGateway)
		},
	}
	return nil
}

type requestAuthority struct {
	Tenant     string           `json:"tenant_id"`
	Principal  policy.Principal `json:"principal"`
	ObservedAt time.Time        `json:"observed_at"`
}

func (g *Gateway) authorize(t *tenant, f netstack.Flow) (policy.Principal, error) {
	v := g.usable(t)
	if v == nil {
		return policy.Principal{}, policy.ErrDenied
	}
	p, err := v.policy.Principal(f.Peer, f.Source.Addr(), f.Destination, t.cfg.AcceptCaps, time.Now())
	if err != nil {
		return p, err
	}
	for _, cap := range t.cfg.RequireCaps {
		if _, ok := p.Capabilities[cap]; !ok {
			return policy.Principal{}, policy.ErrDenied
		}
	}
	return p, nil
}

func (g *Gateway) serveHTTP(w http.ResponseWriter, r *http.Request) {
	fc, ok := r.Context().Value(flowContextKey{}).(*flowConn)
	if !ok {
		http.Error(w, "missing transport identity", http.StatusForbidden)
		return
	}
	g.mu.RLock()
	t := g.tenants[fc.flow.TenantID]
	g.mu.RUnlock()
	if t == nil {
		http.Error(w, "unknown tenant", http.StatusForbidden)
		return
	}
	p, err := g.authorize(t, fc.flow)
	if err != nil {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if !validHost(t, r.Host) {
		http.Error(w, "invalid tenant host", http.StatusMisdirectedRequest)
		return
	}
	if r.Method == http.MethodConnect {
		http.Error(w, "CONNECT is not supported", http.StatusMethodNotAllowed)
		return
	}
	b, _ := json.Marshal(p)
	if len(b) > 16<<10 {
		http.Error(w, "authorization context too large", http.StatusRequestHeaderFieldsTooLarge)
		return
	}
	fc.mu.Lock()
	changed := len(fc.authority) > 0 && !bytes.Equal(fc.authority, b)
	if len(fc.authority) == 0 {
		fc.authority = append([]byte(nil), b...)
	}
	fc.mu.Unlock()
	if changed {
		fc.Close()
		return
	}
	g.requests.Add(1)
	ctx := requestAuthority{Tenant: tenantString(t.cfg.ID), Principal: p, ObservedAt: time.Now().UTC()}
	r = r.WithContext(context.WithValue(r.Context(), principalContextKey{}, ctx))
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	t.proxy.ServeHTTP(w, r)
}

func validHost(t *tenant, host string) bool {
	if strings.ContainsAny(host, "\x00\r\n") {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, h := range t.cfg.AllowedHosts {
		if strings.EqualFold(strings.TrimSuffix(h, "."), host) {
			return true
		}
	}
	v := t.view.Load()
	if v == nil {
		return false
	}
	if host == strings.TrimSuffix(strings.ToLower(v.nm.SelfNode.Name()), ".") {
		return true
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		for _, a := range v.nm.GetAddresses().All() {
			if a.Addr() == ip {
				return true
			}
		}
	}
	return false
}

func stripIdentityHeaders(h http.Header) {
	for k := range h {
		lower := strings.ToLower(k)
		if strings.HasPrefix(lower, "tailscale-") || strings.HasPrefix(lower, "tailgate-") || strings.HasPrefix(lower, "x-tailscale-") || lower == "forwarded" || strings.HasPrefix(lower, "x-forwarded-") {
			delete(h, k)
		}
	}
}

func (g *Gateway) recheckConnections(t *tenant) {
	g.connections.Range(func(k, v any) bool {
		c := k.(*flowConn)
		if c.flow.TenantID != t.cfg.ID {
			return true
		}
		g.recheckConnection(t, c)
		return true
	})
}

func (g *Gateway) recheckConnection(t *tenant, c *flowConn) {
	p, err := g.authorize(t, c.flow)
	if err != nil {
		c.Close()
		return
	}
	b, _ := json.Marshal(p)
	c.mu.Lock()
	changed := len(c.authority) > 0 && !bytes.Equal(c.authority, b)
	c.mu.Unlock()
	if changed {
		c.Close()
		return
	}
	g.keepalive(t, c.flow)
}

func (g *Gateway) closeTenantConnections(id uint64) {
	g.connections.Range(func(k, v any) bool {
		c := k.(*flowConn)
		if c.flow.TenantID == id {
			c.Close()
		}
		return true
	})
}

// Ensure custom connection implementations have the full net.Conn contract.
var _ net.Conn = (*flowConn)(nil)
var _ io.Closer = (*Gateway)(nil)

func tenantString(id uint64) string { return strconv.FormatUint(id, 10) }
