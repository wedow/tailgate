// Package policy evaluates control-compiled Tailscale TCP ingress rules without
// constructing a per-tenant stateful firewall or connection tracking table.
package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/wgengine/filter/filtertype"
)

var ErrDenied = errors.New("policy: request denied")

type View struct {
	nm    *netmap.NetworkMap
	peers map[[32]byte]tailcfg.NodeView
}

type Principal struct {
	Kind         string                       `json:"kind"`
	Subject      string                       `json:"subject"`
	NodeID       string                       `json:"node_id"`
	Login        string                       `json:"login,omitempty"`
	DisplayName  string                       `json:"display_name,omitempty"`
	Tags         []string                     `json:"tags,omitempty"`
	Capabilities map[string][]json.RawMessage `json:"capabilities"`
}

func New(nm *netmap.NetworkMap) (*View, error) {
	if nm == nil || !nm.SelfNode.Valid() || nm.NodeKey.IsZero() || nm.TKAEnabled {
		return nil, errors.New("policy: missing self identity or unsupported Tailnet Lock")
	}
	v := &View{nm: nm, peers: make(map[[32]byte]tailcfg.NodeView, len(nm.Peers))}
	for _, p := range nm.Peers {
		if p.Valid() && !p.Key().IsZero() {
			v.peers[p.Key().Raw32()] = p
		}
	}
	return v, nil
}

func (v *View) Peer(key [32]byte) (tailcfg.NodeView, bool) { p, ok := v.peers[key]; return p, ok }

// Allowed checks current policy on every packet/request, not just on SYN. It
// deliberately supports node self-addresses only: subnet-routed source identity
// and destination routes are outside this ingress-only gateway's contract.
func (v *View) Allowed(key [32]byte, src netip.Addr, dst netip.AddrPort, now time.Time) bool {
	if !src.IsValid() || !dst.IsValid() || src.Is4() != dst.Addr().Is4() {
		return false
	}
	p, ok := v.peers[key]
	if !ok || !usable(v.nm.SelfNode, now) || !usable(p, now) || !contains(p.Addresses(), src) || !contains(v.nm.GetAddresses(), dst.Addr()) {
		return false
	}
	for _, m := range v.nm.PacketFilter {
		if !views.SliceContains(m.IPProto, ipproto.TCP) || !sourceMatches(m, p, src) {
			continue
		}
		for _, d := range m.Dsts {
			if d.Net.Contains(dst.Addr()) && d.Ports.Contains(dst.Port()) {
				return true
			}
		}
	}
	return false
}

func (v *View) Principal(key [32]byte, src netip.Addr, dst netip.AddrPort, accept []string, now time.Time) (Principal, error) {
	if !v.Allowed(key, src, dst, now) {
		return Principal{}, ErrDenied
	}
	p := v.peers[key]
	out := Principal{NodeID: string(p.StableID()), Capabilities: make(map[string][]json.RawMessage)}
	if out.NodeID == "" {
		return Principal{}, ErrDenied
	}
	if p.Tags().Len() > 0 {
		out.Kind = "workload"
		out.Subject = "node:" + out.NodeID
		out.Tags = append([]string(nil), p.Tags().AsSlice()...)
	} else {
		u, ok := v.nm.UserProfiles[p.User()]
		if !ok || !u.Valid() || p.User() == 0 || u.ID() != p.User() {
			return Principal{}, ErrDenied
		}
		out.Kind = "user"
		out.Subject = "user:" + strconv.FormatInt(int64(u.ID()), 10)
		out.Login = u.LoginName()
		out.DisplayName = u.DisplayName()
	}
	allowed := make(map[string]bool, len(accept))
	for _, name := range accept {
		allowed[name] = true
	}
	for _, m := range v.nm.PacketFilter {
		// Match the reference CapsWithValues behavior: application grants match
		// the compiled source prefixes, independent of network port rules.
		if !srcContains(m, src) {
			continue
		}
		for _, c := range m.Caps {
			name := string(c.Cap)
			if name == "" || !allowed[name] || !c.Dst.Contains(dst.Addr()) {
				continue
			}
			// An empty value list is still a granted capability. Preserve its
			// presence for RequireCaps and emit an array, including when empty.
			if _, ok := out.Capabilities[name]; !ok {
				out.Capabilities[name] = make([]json.RawMessage, 0, len(c.Values))
			}
			for _, value := range c.Values {
				if !json.Valid([]byte(value)) {
					return Principal{}, ErrDenied
				}
				out.Capabilities[name] = append(out.Capabilities[name], json.RawMessage(value))
			}
		}
	}
	return out, nil
}

func usable(n tailcfg.NodeView, now time.Time) bool {
	return n.Valid() && n.MachineAuthorized() && !n.Expired() && !n.IsJailed() && !n.UnsignedPeerAPIOnly() && (n.KeyExpiry().IsZero() || now.Before(n.KeyExpiry()))
}
func contains(ps views.Slice[netip.Prefix], ip netip.Addr) bool {
	for _, p := range ps.All() {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
func srcContains(m filtertype.Match, src netip.Addr) bool {
	if m.SrcsContains != nil {
		return m.SrcsContains(src)
	}
	for _, p := range m.Srcs {
		if p.Contains(src) {
			return true
		}
	}
	return false
}
func sourceMatches(m filtertype.Match, p tailcfg.NodeView, src netip.Addr) bool {
	if srcContains(m, src) {
		return true
	}
	for _, cap := range m.SrcCaps {
		if p.CapMap().Contains(cap) {
			return true
		}
	}
	return false
}
