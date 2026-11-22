package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func validConfig() fileConfig {
	return fileConfig{Tenants: []fileTenant{{
		ID: 1, Hostname: "app", StatePath: "/var/lib/tailgate/tenant-1.json",
		Backend: "unix:/run/app/tenant-1.sock",
	}}}
}

func configJSON(t *testing.T, cfg fileConfig) string {
	t.Helper()
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func noEnv(string) (string, bool) { return "", false }

func TestLoadConfig(t *testing.T) {
	input := validConfig()
	input.MaxTenants, input.MaxFlows, input.MaxSessions = 100, 200, 300
	input.UDPWorkers, input.PacketQueue = 4, 512
	input.BindIP, input.AdvertiseIP = "0.0.0.0", "203.0.113.10"
	input.StaticNetwork, input.DisableDERP, input.HomeDERP = true, true, 1
	input.FlowIdleTimeout, input.DisconnectedPolicyGrace, input.StatsInterval = "2m", "45s", "0s"
	input.Tenants[0].AuthKeyEnv = "TEST_ENROLLMENT_KEY"
	input.Tenants[0].UDPPort, input.Tenants[0].Port = 41641, 8443
	input.Tenants[0].AcceptCaps = []string{"https://example.com/cap/access"}
	input.Tenants[0].RequireCaps = input.Tenants[0].AcceptCaps
	const secret = "a-configured-secret-value"
	cfg, err := loadConfig(strings.NewReader(configJSON(t, input)), func(name string) (string, bool) {
		if name != "TEST_ENROLLMENT_KEY" {
			t.Fatalf("unexpected environment lookup %q", name)
		}
		return secret, true
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.gateway.MaxTenants != 100 || cfg.gateway.MaxFlows != 200 || cfg.gateway.MaxSessions != 300 || cfg.gateway.UDPWorkers != 4 || cfg.gateway.PacketQueue != 512 {
		t.Fatalf("resource limits not preserved: %+v", cfg.gateway)
	}
	if cfg.gateway.BindIP != netip.MustParseAddr("0.0.0.0") || cfg.gateway.AdvertiseIP != netip.MustParseAddr("203.0.113.10") || !cfg.gateway.StaticNetwork || !cfg.gateway.DisableDERP || cfg.gateway.HomeDERP != 1 {
		t.Fatalf("network configuration not preserved: %+v", cfg.gateway)
	}
	if cfg.gateway.FlowIdleTimeout != 2*time.Minute || cfg.gateway.DisconnectedPolicyGrace != 45*time.Second || cfg.statsInterval != 0 {
		t.Fatal("duration configuration not preserved")
	}
	tenant := cfg.tenants[0]
	if tenant.AuthKey != secret || tenant.UDPPort != 41641 || tenant.Port != 8443 || tenant.Backend != input.Tenants[0].Backend || len(tenant.RequireCaps) != 1 || tenant.TLSConfig != nil {
		t.Fatal("tenant configuration not preserved")
	}
	if len(cfg.secrets) != 1 || cfg.secrets[0] != secret {
		t.Fatal("configured credential not registered for redaction")
	}
}

func TestLoadConfigExistingStateDoesNotNeedAuthEnvironment(t *testing.T) {
	cfg, err := loadConfig(strings.NewReader(configJSON(t, validConfig())+" \n\t"), func(string) (string, bool) {
		t.Fatal("environment should not be queried without auth_key_env")
		return "", false
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.tenants[0].AuthKey != "" || cfg.statsInterval != 30*time.Second {
		t.Fatal("incorrect default auth key or stats interval")
	}
}

func TestLoadConfigRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*fileConfig)
		want   string
	}{
		{"no tenants", func(c *fileConfig) { c.Tenants = nil }, "at least one tenant"},
		{"zero id", func(c *fileConfig) { c.Tenants[0].ID = 0 }, "nonzero"},
		{"duplicate id", func(c *fileConfig) { c.Tenants = append(c.Tenants, c.Tenants[0]) }, "duplicate tenant id"},
		{"empty hostname", func(c *fileConfig) { c.Tenants[0].Hostname = " " }, "hostname"},
		{"relative state", func(c *fileConfig) { c.Tenants[0].StatePath = "state.json" }, "state_path must be absolute"},
		{"no backend", func(c *fileConfig) { c.Tenants[0].Backend = "" }, "backend is required"},
		{"missing environment", func(c *fileConfig) { c.Tenants[0].AuthKeyEnv = "MISSING_AUTH_KEY" }, "MISSING_AUTH_KEY"},
		{"missing TLS key", func(c *fileConfig) { c.Tenants[0].TLSCert = "/some/certificate.pem" }, "configured together"},
		{"missing TLS cert", func(c *fileConfig) { c.Tenants[0].TLSKey = "/some/key.pem" }, "configured together"},
		{"missing accepted cap", func(c *fileConfig) { c.Tenants[0].RequireCaps = []string{"https://example.com/cap/access"} }, "subset of accept_caps"},
		{"invalid bind IP", func(c *fileConfig) { c.BindIP = "localhost" }, "bind_ip"},
		{"multicast IP", func(c *fileConfig) { c.BindIP = "224.0.0.1" }, "bind_ip"},
		{"zoned IP", func(c *fileConfig) { c.BindIP = "fe80::1%eth0" }, "bind_ip"},
		{"unspecified advertised IP", func(c *fileConfig) { c.AdvertiseIP = "0.0.0.0" }, "concrete address"},
		{"IP family mismatch", func(c *fileConfig) { c.AdvertiseIP = "2001:db8::1" }, "matching the bind_ip family"},
		{"negative limit", func(c *fileConfig) { c.MaxSessions = -1 }, "max_sessions cannot be negative"},
		{"too many tenants", func(c *fileConfig) {
			c.MaxTenants = 1
			second := c.Tenants[0]
			second.ID = 2
			c.Tenants = append(c.Tenants, second)
		}, "exceeds max_tenants"},
		{"bad duration", func(c *fileConfig) { c.FlowIdleTimeout = "tomorrow" }, "invalid flow_idle_timeout"},
		{"short idle timeout", func(c *fileConfig) { c.FlowIdleTimeout = "10ms" }, "flow_idle_timeout must be at least 1s"},
		{"zero grace", func(c *fileConfig) { c.DisconnectedPolicyGrace = "0s" }, "disconnected_policy_grace must be at least 1s"},
		{"negative stats interval", func(c *fileConfig) { c.StatsInterval = "-1s" }, "stats_interval must be at least 1s"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := validConfig()
			test.modify(&cfg)
			_, err := loadConfig(strings.NewReader(configJSON(t, cfg)), noEnv)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}
		})
	}
}

func TestLoadConfigStrictJSON(t *testing.T) {
	valid := configJSON(t, validConfig())
	for _, input := range []string{
		`{"unexpected_setting":true,"tenants":[]}`,
		`{"tenants":[{"id":1,"auth_key":"must-use-environment"}]}`,
		`{"tenants":[{"id":1,"port":65536}]}`,
		valid + `{}`,
		valid + ` null`,
		valid + ` trailing garbage`,
		`[]`,
	} {
		if _, err := loadConfig(strings.NewReader(input), noEnv); err == nil {
			t.Errorf("accepted invalid JSON config %s", input)
		}
	}
}

func TestLoggerRedactsCredentials(t *testing.T) {
	const secret = "configured-private-auth-value"
	var output bytes.Buffer
	logger := newLogger(&output, []string{"", secret})
	logger.Error("registration returned tskey-auth-example-secret", "error", errors.New("request included "+secret), "detail", secret)
	if strings.Contains(output.String(), secret) || strings.Contains(output.String(), "tskey-") {
		t.Fatal("credential appeared in log output")
	}
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event["error"] != "request included [REDACTED]" || event["detail"] != "[REDACTED]" {
		t.Fatal("log did not preserve a redacted error")
	}
}

func TestFlags(t *testing.T) {
	for _, test := range []struct {
		args []string
		code int
	}{
		{[]string{"-version"}, 0},
		{[]string{"-help"}, 0},
		{nil, 2},
		{[]string{"unexpected"}, 2},
		{[]string{"-unknown"}, 2},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(test.args, &stdout, &stderr); got != test.code {
			t.Errorf("run(%q) = %d, want %d; stderr: %s", test.args, got, test.code, stderr.String())
		}
		if len(test.args) == 1 && test.args[0] == "-version" && !strings.HasPrefix(stdout.String(), "tailgate ") {
			t.Errorf("missing version output: %s", stdout.String())
		}
	}
}
