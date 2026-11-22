//go:build linux

package tailgate

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/wedow/tailgate/internal/control"
	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/netmap"
	"tailscale.com/wgengine/filter"
)

// TestGatewayDensity is an opt-in measurement, not a capacity assertion. Every
// invocation launches a fresh measurement process, so earlier tests and other
// tenant counts cannot contaminate its heap or resident-memory high water mark.
// Coordination/DERP fixture servers run in another process excluded from RSS.
//
// Example (run without -race):
//
//	TAILGATE_DENSITY_N=1000 TAILGATE_DENSITY_MODE=control_derp \
//	  go test -run '^TestGatewayDensity$' -count=1 -v -timeout=10m .
//
// Modes:
//   - static: real shared gateway, tenant/proxy/policy metadata, node identities
//     and UDP sockets; no control clients, enrollment state files, or DERP.
//   - control: real AddTenant enrollment and persistent idle Noise/HTTP2 streams
//     to N separate tailnets; DERP disabled.
//   - control_derp: the above plus N authenticated idle TLS/DERP connections.
//
// TAILGATE_DENSITY_PEERS optionally adds synthetic peer records per tenant
// (default 0), with keys, discovery keys, one address and a user profile. These
// peers have no active control streams, relay connections, or traffic. All modes
// have zero WireGuard sessions, application TCP flows and backend connections.
// No result represents a thousand busy customer tailnets.
// RSS excludes kernel socket memory and fixture-server memory. The executable
// is this test binary, whose imports add a baseline above the production CLI.
func TestGatewayDensity(t *testing.T) {
	raw, enabled := os.LookupEnv("TAILGATE_DENSITY_N")
	if !enabled {
		t.Skip("set TAILGATE_DENSITY_N and TAILGATE_DENSITY_MODE to run isolated memory measurements")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 10000 {
		t.Fatal("TAILGATE_DENSITY_N must be an integer between 0 and 10000")
	}
	mode := os.Getenv("TAILGATE_DENSITY_MODE")
	if mode == "" {
		mode = "static"
	}
	if mode != "static" && mode != "control" && mode != "control_derp" {
		t.Fatal("TAILGATE_DENSITY_MODE must be static, control, or control_derp")
	}
	peers := densityPeerCount(t)
	if os.Getenv("TAILGATE_DENSITY_ROLE") == "measure" {
		densityMeasure(t, mode, n, peers)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGatewayDensity$", "-test.v", "-test.timeout=7m")
	cmd.Env = densityEnv("measure")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("density measurement child: %v", err)
	}
}

func densityPeerCount(t *testing.T) int {
	t.Helper()
	raw := os.Getenv("TAILGATE_DENSITY_PEERS")
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 1000 {
		t.Fatal("TAILGATE_DENSITY_PEERS must be an integer between 0 and 1000")
	}
	return n
}

func densityEnv(role string) []string {
	var out []string
	for _, value := range os.Environ() {
		if strings.HasPrefix(value, "TAILGATE_DENSITY_ROLE=") || strings.HasPrefix(value, "GOMAXPROCS=") || strings.HasPrefix(value, "GOGC=") || strings.HasPrefix(value, "GOMEMLIMIT=") {
			continue
		}
		out = append(out, value)
	}
	return append(out, "TAILGATE_DENSITY_ROLE="+role, "GOMAXPROCS=2", "GOGC=100", "GOMEMLIMIT=off")
}

type densityReport struct {
	Mode           string              `json:"mode"`
	Tenants        int                 `json:"tenants"`
	PeersPerTenant int                 `json:"peers_per_tenant"`
	GoVersion      string              `json:"go_version"`
	GOOS           string              `json:"goos"`
	GOARCH         string              `json:"goarch"`
	GOMAXPROCS     int                 `json:"gomaxprocs"`
	GOGC           int                 `json:"gogc"`
	GOMEMLIMIT     string              `json:"gomemlimit"`
	HeapAlloc      uint64              `json:"heap_alloc_bytes"`
	HeapObjects    uint64              `json:"heap_objects"`
	HeapSys        uint64              `json:"heap_sys_bytes"`
	StackInuse     uint64              `json:"stack_inuse_bytes"`
	RSS            uint64              `json:"rss_bytes"`
	RSSAnon        uint64              `json:"rss_anon_bytes"`
	RSSFile        uint64              `json:"rss_file_bytes"`
	PeakRSS        uint64              `json:"peak_rss_bytes"`
	Goroutines     int                 `json:"goroutines"`
	FDs            int                 `json:"fds"`
	SocketFDs      int                 `json:"socket_fds"`
	MeasurementMS  int64               `json:"measurement_ms"`
	SettledMS      int64               `json:"settled_ms"`
	Gateway        Stats               `json:"gateway"`
	Fixture        densityFixtureState `json:"fixture"`
	CapturedAt     time.Time           `json:"captured_at"`
}

func densityMeasure(t *testing.T, mode string, n, peers int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var fixture *densityFixtureProcess
	if mode != "static" {
		fixture = densityStartFixture(t, ctx)
		defer fixture.close(t)
		if len(fixture.info.ControlURLs) != n {
			t.Fatal("fixture tenant count differs from measurement")
		}
	}
	homeDERP := 0
	if mode == "control_derp" {
		homeDERP = 1
	}
	g, err := New(Config{
		StaticNetwork: true, DisableDERP: mode != "control_derp", HomeDERP: homeDERP,
		BindIP:     netip.MustParseAddr("127.0.0.1"),
		MaxTenants: max(n, 1), MaxFlows: 8192, MaxSessions: 16384,
		UDPWorkers: 4, PacketQueue: 256,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	started := time.Now()
	stateDir := t.TempDir()
	for i := 0; i < n; i++ {
		id := uint64(i + 1)
		if mode == "static" {
			if err := densityAddStatic(g, id, peers); err != nil {
				t.Fatalf("static tenant %d: %v", id, err)
			}
			continue
		}
		if err := g.AddTenant(TenantConfig{
			ID: id, Hostname: "density-" + strconv.FormatUint(id, 10),
			StatePath:  filepath.Join(stateDir, strconv.FormatUint(id, 10)+".json"),
			ControlURL: fixture.info.ControlURLs[i], AllowHTTPControl: true,
			Backend: "http://127.0.0.1:9", AuthKey: "density-test-only",
		}); err != nil {
			t.Fatalf("tenant %d: %v", id, err)
		}
	}
	var fixtureState densityFixtureState
	if fixture != nil {
		for {
			fixtureState = fixture.status(t)
			stats := g.Stats()
			if stats.ReadyTenants == n && fixtureState.Nodes == n*(peers+1) && fixtureState.ControlStreams == n && (mode != "control_derp" || fixtureState.DERPClients == n) {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for real connections: %v, gateway=%+v fixture=%+v", ctx.Err(), stats, fixtureState)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	// Give initial connection replacement and short-lived enrollment readers
	// time to exit before two GC cycles clear their transient allocations.
	const settle = 2 * time.Second
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(settle):
	}
	if fixture != nil {
		fixtureState = fixture.status(t)
		if fixtureState.Nodes != n*(peers+1) || fixtureState.ControlStreams != n || (mode == "control_derp" && fixtureState.DERPClients != n) {
			t.Fatalf("connections did not remain joined: %+v", fixtureState)
		}
	}
	stats := g.Stats()
	if stats.Tenants != n || stats.ReadyTenants != n || stats.WireGuard.Identities != n || stats.UDP.Sockets != n || stats.WireGuard.Peers != n*peers || stats.WireGuard.Sessions != 0 || stats.TCP.Flows != 0 || stats.HTTPRequests != 0 {
		t.Fatalf("density scope changed: %+v", stats)
	}
	runtime.GC()
	debug.FreeOSMemory()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	r := densityReport{
		Mode: mode, Tenants: n, PeersPerTenant: peers, GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		GOMAXPROCS: runtime.GOMAXPROCS(0), GOGC: 100, GOMEMLIMIT: "off",
		HeapAlloc: m.HeapAlloc, HeapObjects: m.HeapObjects, HeapSys: m.HeapSys, StackInuse: m.StackInuse,
		Goroutines: runtime.NumGoroutine(), MeasurementMS: time.Since(started).Milliseconds(),
		SettledMS: settle.Milliseconds(), Gateway: stats, Fixture: fixtureState, CapturedAt: time.Now().UTC(),
	}
	densityReadProc(t, &r)
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("TAILGATE_DENSITY %s\n", b)
	runtime.KeepAlive(g)
}

func densityAddStatic(g *Gateway, id uint64, peers int) error {
	k := control.Keys{NodePrivate: key.NewNode(), DiscoPrivate: key.NewDisco()}
	t := &tenant{
		cfg:  TenantConfig{ID: id, Hostname: "density-" + strconv.FormatUint(id, 10), Port: 80, Backend: "http://127.0.0.1:9"},
		keys: k, routes: make(map[[32]byte]peerRoute),
	}
	if err := g.configureProxy(t); err != nil {
		return err
	}
	addr, err := g.udp.Add(id, netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		return err
	}
	t.udpAddress = addr
	if err := g.wg.AddIdentity(id, k.NodePrivate.Raw32()); err != nil {
		return err
	}
	g.mu.Lock()
	g.tenants[id] = t
	g.mu.Unlock()
	self := &tailcfg.Node{
		ID: 1, StableID: "density-self", Name: t.cfg.Hostname + ".density.test.",
		Key: k.NodePrivate.Public(), DiscoKey: k.DiscoPrivate.Public(), User: 1,
		MachineAuthorized: true,
		Addresses:         []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd7a:115c:a1e0::1/128")},
	}
	rules, err := filter.MatchesFromFilterRules(tailcfg.FilterAllowAll)
	if err != nil {
		return err
	}
	nm := &netmap.NetworkMap{
		SelfNode: self.View(), NodeKey: k.NodePrivate.Public(), PacketFilter: rules, Domain: "density.test",
		UserProfiles: map[tailcfg.UserID]tailcfg.UserProfileView{1: (&tailcfg.UserProfile{ID: 1, LoginName: "density@example.test"}).View()},
	}
	for j := 0; j < peers; j++ {
		user := tailcfg.UserID(j + 2)
		name := "peer-" + strconv.Itoa(j+1)
		addr := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, byte((j + 2) >> 8), byte(j + 2)}), 32)
		p := &tailcfg.Node{ID: tailcfg.NodeID(j + 2), StableID: tailcfg.StableNodeID(name), Name: name + ".density.test.", User: user,
			Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public(), MachineAuthorized: true,
			Addresses: []netip.Prefix{addr}, AllowedIPs: []netip.Prefix{addr}}
		nm.Peers = append(nm.Peers, p.View())
		nm.UserProfiles[user] = (&tailcfg.UserProfile{ID: user, LoginName: name + "@density.test", DisplayName: name}).View()
	}
	return g.applySnapshot(t, control.Snapshot{TenantID: id, Keys: k, Map: nm, ReceivedAt: time.Now()})
}

func densityReadProc(t *testing.T, r *densityReport) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]*uint64{"VmRSS:": &r.RSS, "RssAnon:": &r.RSSAnon, "RssFile:": &r.RSSFile, "VmHWM:": &r.PeakRSS}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && fields[f[0]] != nil {
			v, err := strconv.ParseUint(f[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			*fields[f[0]] = v * 1024
		}
	}
	files, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", file.Name()))
		if os.IsNotExist(err) {
			continue
		} // the just-closed directory reader
		if err != nil {
			t.Fatal(err)
		}
		r.FDs++
		if strings.HasPrefix(target, "socket:[") {
			r.SocketFDs++
		}
	}
}

type densityFixtureInfo struct {
	ControlURLs []string `json:"control_urls"`
}

type densityFixtureState struct {
	Nodes          int `json:"nodes"`
	ControlStreams int `json:"control_streams"`
	DERPClients    int `json:"derp_clients"`
}

type densityFixtureProcess struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.ReadCloser
	dec  *json.Decoder
	info densityFixtureInfo
}

func densityStartFixture(t *testing.T, ctx context.Context) *densityFixtureProcess {
	t.Helper()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGatewayDensityFixture$", "-test.timeout=6m")
	cmd.Env = densityEnv("fixture")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	f := &densityFixtureProcess{cmd: cmd, in: in, out: out, dec: json.NewDecoder(out)}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := f.dec.Decode(&f.info); err != nil {
		in.Close()
		cmd.Process.Kill()
		cmd.Wait()
		t.Fatalf("fixture startup: %v", err)
	}
	return f
}

func (f *densityFixtureProcess) status(t *testing.T) densityFixtureState {
	t.Helper()
	if _, err := io.WriteString(f.in, "status\n"); err != nil {
		t.Fatal(err)
	}
	var state densityFixtureState
	if err := f.dec.Decode(&state); err != nil {
		t.Fatalf("fixture status: %v", err)
	}
	return state
}

func (f *densityFixtureProcess) close(t *testing.T) {
	t.Helper()
	f.in.Close() // EOF lets the fixture close listeners and servers gracefully.
	io.Copy(io.Discard, f.out)
	if err := f.cmd.Wait(); err != nil {
		t.Errorf("fixture shutdown: %v", err)
	}
}

// TestGatewayDensityFixture is a subprocess helper, skipped in normal runs.
// One control service per tenant avoids quadratic peer maps from putting all
// gateway nodes into a single simulated tailnet. DERP is shared, as in service.
func TestGatewayDensityFixture(t *testing.T) {
	if os.Getenv("TAILGATE_DENSITY_ROLE") != "fixture" {
		t.Skip("density fixture subprocess only")
	}
	n, err := strconv.Atoi(os.Getenv("TAILGATE_DENSITY_N"))
	if err != nil || n < 0 || n > 10000 {
		t.Fatal("invalid density fixture tenant count")
	}
	peers := densityPeerCount(t)
	var relay *derpserver.Server
	dm := &tailcfg.DERPMap{}
	if os.Getenv("TAILGATE_DENSITY_MODE") == "control_derp" {
		relay = derpserver.New(key.NewNode(), logger.Discard)
		defer relay.Close()
		hs := httptest.NewTLSServer(derpserver.Handler(relay))
		defer hs.Close()
		u, err := url.Parse(hs.URL)
		if err != nil {
			t.Fatal(err)
		}
		port, err := strconv.Atoi(u.Port())
		if err != nil {
			t.Fatal(err)
		}
		dm.Regions = map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {
			RegionID: 1, RegionCode: "density", RegionName: "density fixture",
			Nodes: []*tailcfg.DERPNode{{Name: "1a", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", DERPPort: port, STUNPort: -1, InsecureForTests: true}},
		}}
	}
	servers := make([]*testcontrol.Server, 0, n)
	info := densityFixtureInfo{ControlURLs: make([]string, 0, n)}
	for i := 0; i < n; i++ {
		s := &testcontrol.Server{Logf: logger.Discard, DERPMap: dm, RequireAuthKey: "density-test-only"}
		for range peers {
			s.AddFakeNode()
		}
		// AddFakeNode creates transport identities but intentionally omits user
		// records. Include synthetic profiles so peer-density results account
		// for the user metadata retained by a real coordination snapshot.
		s.ModifyFirstMapResponse = func(m *tailcfg.MapResponse, _ *tailcfg.MapRequest) {
			for _, peer := range m.Peers {
				name := "peer-" + strconv.FormatInt(int64(peer.ID), 10)
				m.UserProfiles = append(m.UserProfiles, tailcfg.UserProfile{ID: peer.User, LoginName: name + "@density.test", DisplayName: name})
			}
		}
		hs := httptest.NewUnstartedServer(s)
		s.HTTPTestServer = hs
		hs.Start()
		defer hs.Close()
		servers = append(servers, s)
		info.ControlURLs = append(info.ControlURLs, hs.URL)
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(info); err != nil {
		t.Fatal(err)
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		if input.Text() != "status" {
			t.Fatal("unknown density fixture command")
		}
		var state densityFixtureState
		for _, s := range servers {
			state.Nodes += s.NumNodes()
			state.ControlStreams += s.InServeMap()
			if relay != nil {
				for _, node := range s.AllNodes() {
					if relay.IsClientConnectedForTest(node.Key) {
						state.DERPClients++
					}
				}
			}
		}
		if err := enc.Encode(state); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
