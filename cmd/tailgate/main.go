// Command tailgate runs the multi-tailnet ingress gateway from a JSON config.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/wedow/tailgate"
)

// Set using -ldflags '-X main.version=...'.
var version = "dev"

type fileConfig struct {
	MaxTenants              int          `json:"max_tenants"`
	MaxFlows                int          `json:"max_flows"`
	MaxSessions             int          `json:"max_sessions"`
	UDPWorkers              int          `json:"udp_workers"`
	PacketQueue             int          `json:"packet_queue"`
	BindIP                  string       `json:"bind_ip"`
	AdvertiseIP             string       `json:"advertise_ip"`
	HomeDERP                int          `json:"home_derp"`
	DisableDERP             bool         `json:"disable_derp"`
	StaticNetwork           bool         `json:"static_network"`
	FlowIdleTimeout         string       `json:"flow_idle_timeout"`
	DisconnectedPolicyGrace string       `json:"disconnected_policy_grace"`
	StatsInterval           string       `json:"stats_interval"`
	Tenants                 []fileTenant `json:"tenants"`
}

type fileTenant struct {
	ID           uint64   `json:"id"`
	Hostname     string   `json:"hostname"`
	StatePath    string   `json:"state_path"`
	ControlURL   string   `json:"control_url"`
	AuthKeyEnv   string   `json:"auth_key_env"`
	Tags         []string `json:"tags"`
	UDPPort      uint16   `json:"udp_port"`
	Port         uint16   `json:"port"`
	Backend      string   `json:"backend"`
	AcceptCaps   []string `json:"accept_caps"`
	RequireCaps  []string `json:"require_caps"`
	AllowedHosts []string `json:"allowed_hosts"`
	TLSCert      string   `json:"tls_cert"`
	TLSKey       string   `json:"tls_key"`
}

type runtimeConfig struct {
	gateway       tailgate.Config
	tenants       []tailgate.TenantConfig
	statsInterval time.Duration
	secrets       []string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("tailgate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path to JSON configuration")
	showVersion := flags.Bool("version", false, "print version and exit")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "tailgate: unexpected positional arguments")
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "tailgate", version)
		return 0
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "tailgate: -config is required")
		flags.PrintDefaults()
		return 2
	}
	f, err := os.Open(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "tailgate: open config:", err)
		return 1
	}
	cfg, err := loadConfig(f, os.LookupEnv)
	f.Close()
	if err != nil {
		fmt.Fprintln(stderr, "tailgate: config:", err)
		return 1
	}
	logger := newLogger(stderr, cfg.secrets)
	cfg.gateway.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	gateway, err := tailgate.New(cfg.gateway)
	if err != nil {
		logger.Error("gateway startup failed", "error", err)
		return 1
	}
	defer gateway.Close()
	// AddTenant starts enrollment asynchronously. Register every tenant before
	// observing readiness, so one slow coordinator cannot block the others.
	for _, tenant := range cfg.tenants {
		if err := gateway.AddTenant(tenant); err != nil {
			logger.Error("tenant startup failed", "tenant", tenant.ID, "error", err)
			return 1
		}
	}
	logger.Info("gateway started", "tenants", len(cfg.tenants), "version", version)

	// A single status timer avoids a polling goroutine per idle tenant.
	status := time.NewTicker(time.Second)
	defer status.Stop()
	var statsTicker *time.Ticker
	var statsTick <-chan time.Time
	if cfg.statsInterval > 0 {
		statsTicker = time.NewTicker(cfg.statsInterval)
		defer statsTicker.Stop()
		statsTick = statsTicker.C
	}
	lastReady := -1
	for {
		select {
		case <-ctx.Done():
			// Restore default signal handling so a second signal can force exit.
			stop()
			logger.Info("stopping gateway")
			if err := gateway.Close(); err != nil {
				logger.Error("gateway shutdown failed", "error", err)
				return 1
			}
			logger.Info("gateway stopped")
			return 0
		case <-status.C:
			stats := gateway.Stats()
			if stats.ReadyTenants != lastReady {
				logger.Info("tenant readiness changed", "ready_tenants", stats.ReadyTenants, "tenants", stats.Tenants)
				lastReady = stats.ReadyTenants
			}
		case <-statsTick:
			logger.Info("gateway stats", "stats", gateway.Stats())
		}
	}
}

func loadConfig(r io.Reader, lookupEnv func(string) (string, bool)) (*runtimeConfig, error) {
	var file fileConfig
	decoder := json.NewDecoder(r)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("expected one JSON object")
	}
	if len(file.Tenants) == 0 {
		return nil, errors.New("at least one tenant is required")
	}
	for _, limit := range []struct {
		name  string
		value int
	}{
		{"max_tenants", file.MaxTenants}, {"max_flows", file.MaxFlows},
		{"max_sessions", file.MaxSessions}, {"udp_workers", file.UDPWorkers},
		{"packet_queue", file.PacketQueue}, {"home_derp", file.HomeDERP},
	} {
		if limit.value < 0 {
			return nil, fmt.Errorf("%s cannot be negative", limit.name)
		}
	}
	if file.MaxTenants > 0 && len(file.Tenants) > file.MaxTenants {
		return nil, errors.New("tenant count exceeds max_tenants")
	}
	cfg := &runtimeConfig{gateway: tailgate.Config{
		MaxTenants: file.MaxTenants, MaxFlows: file.MaxFlows, MaxSessions: file.MaxSessions,
		UDPWorkers: file.UDPWorkers, PacketQueue: file.PacketQueue,
		HomeDERP: file.HomeDERP, DisableDERP: file.DisableDERP, StaticNetwork: file.StaticNetwork,
	}}
	var err error
	if cfg.gateway.BindIP, err = configIP("bind_ip", file.BindIP); err != nil {
		return nil, err
	}
	if cfg.gateway.AdvertiseIP, err = configIP("advertise_ip", file.AdvertiseIP); err != nil {
		return nil, err
	}
	bind := cfg.gateway.BindIP
	if !bind.IsValid() {
		bind = netip.IPv4Unspecified()
	}
	if advertise := cfg.gateway.AdvertiseIP; advertise.IsValid() && (advertise.IsUnspecified() || advertise.Is4() != bind.Is4()) {
		return nil, errors.New("advertise_ip must be a concrete address matching the bind_ip family")
	}
	if cfg.gateway.FlowIdleTimeout, err = configDuration("flow_idle_timeout", file.FlowIdleTimeout, 0, false); err != nil {
		return nil, err
	}
	if cfg.gateway.DisconnectedPolicyGrace, err = configDuration("disconnected_policy_grace", file.DisconnectedPolicyGrace, 0, false); err != nil {
		return nil, err
	}
	if cfg.statsInterval, err = configDuration("stats_interval", file.StatsInterval, 30*time.Second, true); err != nil {
		return nil, err
	}
	seen := make(map[uint64]bool, len(file.Tenants))
	for _, tenant := range file.Tenants {
		if tenant.ID == 0 {
			return nil, errors.New("tenant id must be nonzero")
		}
		if seen[tenant.ID] {
			return nil, fmt.Errorf("duplicate tenant id %d", tenant.ID)
		}
		seen[tenant.ID] = true
		if strings.TrimSpace(tenant.Hostname) == "" {
			return nil, fmt.Errorf("tenant %d: hostname is required", tenant.ID)
		}
		if !filepath.IsAbs(tenant.StatePath) || strings.ContainsRune(tenant.StatePath, '\x00') {
			return nil, fmt.Errorf("tenant %d: state_path must be absolute", tenant.ID)
		}
		if tenant.Backend == "" {
			return nil, fmt.Errorf("tenant %d: backend is required", tenant.ID)
		}
		for _, required := range tenant.RequireCaps {
			if !slices.Contains(tenant.AcceptCaps, required) {
				return nil, fmt.Errorf("tenant %d: require_caps must be a subset of accept_caps", tenant.ID)
			}
		}
		out := tailgate.TenantConfig{
			ID: tenant.ID, Hostname: tenant.Hostname, StatePath: tenant.StatePath,
			ControlURL: tenant.ControlURL, Tags: tenant.Tags, UDPPort: tenant.UDPPort,
			Port: tenant.Port, Backend: tenant.Backend, AcceptCaps: tenant.AcceptCaps,
			RequireCaps: tenant.RequireCaps, AllowedHosts: tenant.AllowedHosts,
		}
		if tenant.AuthKeyEnv != "" {
			value, exists := lookupEnv(tenant.AuthKeyEnv)
			if !exists || strings.TrimSpace(value) == "" {
				return nil, fmt.Errorf("tenant %d: environment variable %q is missing or empty (omit auth_key_env to reuse existing state)", tenant.ID, tenant.AuthKeyEnv)
			}
			out.AuthKey = value
			cfg.secrets = append(cfg.secrets, value)
		}
		if (tenant.TLSCert == "") != (tenant.TLSKey == "") {
			return nil, fmt.Errorf("tenant %d: tls_cert and tls_key must be configured together", tenant.ID)
		}
		if tenant.TLSCert != "" {
			cert, err := tls.LoadX509KeyPair(tenant.TLSCert, tenant.TLSKey)
			if err != nil {
				return nil, fmt.Errorf("tenant %d: load TLS certificate: %w", tenant.ID, err)
			}
			out.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		}
		cfg.tenants = append(cfg.tenants, out)
	}
	return cfg, nil
}

func configIP(name, value string) (netip.Addr, error) {
	if value == "" {
		return netip.Addr{}, nil
	}
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" || ip.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("%s must be an unzoned unicast IP address or an unspecified bind address", name)
	}
	return ip.Unmap(), nil
}

func configDuration(name, value string, fallback time.Duration, allowZero bool) (time.Duration, error) {
	if value == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	if allowZero && d == 0 {
		return 0, nil
	}
	if d < time.Second {
		return 0, fmt.Errorf("%s must be at least 1s", name)
	}
	return d, nil
}

var tailscaleToken = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)

func newLogger(w io.Writer, secrets []string) *slog.Logger {
	secrets = slices.Clone(secrets)
	// Replace longer values first if one configured credential contains another.
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	redact := func(message string) string {
		for _, secret := range secrets {
			if secret != "" {
				message = strings.ReplaceAll(message, secret, "[REDACTED]")
			}
		}
		return tailscaleToken.ReplaceAllString(message, "[REDACTED]")
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, attr slog.Attr) slog.Attr {
			if attr.Value.Kind() == slog.KindString {
				attr.Value = slog.StringValue(redact(attr.Value.String()))
			} else if err, ok := attr.Value.Any().(error); ok {
				attr.Value = slog.StringValue(redact(err.Error()))
			}
			return attr
		},
	}))
}
