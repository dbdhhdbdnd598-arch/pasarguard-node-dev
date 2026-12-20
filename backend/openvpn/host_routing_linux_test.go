//go:build linux

package openvpn

import (
	"strings"
	"testing"
)

func TestMasqueradeRuleArgs(t *testing.T) {
	// Traffic leaving for anywhere, from an instance's network: one rule per
	// instance, matched on source address so two instances never share one.
	got := strings.Join(masqueradeRuleArgs("10.8.0.0/24"), " ")
	want := `ip saddr 10.8.0.0/24 masquerade`
	if got != want {
		t.Fatalf("masquerade args = %q, want %q", got, want)
	}
}

func TestForwardRuleArgs(t *testing.T) {
	outbound := strings.Join(forwardRuleArgs("tun0", "eth0", true), " ")
	if outbound != `iifname "tun0" oifname "eth0" accept` {
		t.Fatalf("outbound forward args = %q", outbound)
	}
	inbound := strings.Join(forwardRuleArgs("tun0", "eth0", false), " ")
	if inbound != `iifname "eth0" oifname "tun0" ct state established,related accept` {
		t.Fatalf("inbound forward args = %q", inbound)
	}
}

func TestHostRoutingPlanIsCompleteAndScoped(t *testing.T) {
	plan := newHostRoutingPlan([]string{"10.8.0.0/24", "10.9.0.0/24"}, "tun0", "eth0", "owner-1")

	// One table and one nat chain, created once.
	if plan.createTable != "add table ip pg_node_ovpn_nat" {
		t.Fatalf("createTable = %q", plan.createTable)
	}
	if !strings.HasPrefix(plan.createChain, "add chain ip pg_node_ovpn_nat postrouting { type nat hook postrouting priority 100 ; policy accept ; }") {
		t.Fatalf("createChain = %q", plan.createChain)
	}
	// One masquerade rule per network, each carrying the owner's comment.
	if len(plan.masquerade) != 2 {
		t.Fatalf("%d masquerade rules, want 2: %v", len(plan.masquerade), plan.masquerade)
	}
	for i, rule := range plan.masquerade {
		if !strings.Contains(rule, "comment \"pg_node_ovpn owner=owner-1 type=nat") {
			t.Fatalf("masquerade rule %d lacks the owner comment: %q", i, rule)
		}
		if !strings.Contains(rule, []string{"10.8.0.0/24", "10.9.0.0/24"}[i]) {
			t.Fatalf("masquerade rule %d is for the wrong network: %q", i, rule)
		}
	}
	// Forward rules go into every existing filter forward chain; the plan
	// carries the rule bodies, the chain is known only at apply time.
	if len(plan.forward) != 2 {
		t.Fatalf("%d forward rules, want 2 (both directions): %v", len(plan.forward), plan.forward)
	}
	for _, rule := range plan.forward {
		if !strings.Contains(rule, "comment \"pg_node_ovpn owner=owner-1 type=forward") {
			t.Fatalf("forward rule lacks the owner comment: %q", rule)
		}
	}
}

func TestHostRoutingPlanQuotesInterfaceNames(t *testing.T) {
	// Interface names come from the node's own device assignment, but a
	// quoted name can never be read as a second nft token.
	plan := newHostRoutingPlan([]string{"10.8.0.0/24"}, `tun"0`, `eth 0`, "o")
	// The forward rules name both interfaces; the masquerade rules match on
	// the source network and name none.
	for _, rule := range plan.forward {
		if !strings.Contains(rule, `iifname "tun\"0"`) && !strings.Contains(rule, `oifname "tun\"0"`) {
			t.Fatalf("the tun name is not one quoted nft string: %q", rule)
		}
		if !strings.Contains(rule, `"eth 0"`) {
			t.Fatalf("the egress name is not one quoted nft string: %q", rule)
		}
	}
	if len(plan.masquerade) != 1 || strings.Contains(plan.masquerade[0], "ifname") {
		t.Fatalf("masquerade rules must not name interfaces: %v", plan.masquerade)
	}
}

func TestOwnerCommentPrefix(t *testing.T) {
	if got := ownerCommentPrefix("owner-1"); got != "pg_node_ovpn owner=owner-1 " {
		t.Fatalf("owner prefix = %q", got)
	}
}

func TestRuleHandlesWithComment(t *testing.T) {
	const chain = `table ip pg_node_ovpn_nat {
	chain postrouting {
		ip saddr 10.8.0.0/24 masquerade comment "pg_node_ovpn owner=owner-1 type=nat net=10.8.0.0/24" # handle 12
		ip saddr 10.9.0.0/24 masquerade comment "pg_node_ovpn owner=owner-2 type=nat net=10.9.0.0/24" # handle 14
		counter packets 0 bytes 0 # handle 20
	}
}`
	handles := ruleHandlesWithComment([]byte(chain), ownerCommentPrefix("owner-1"))
	if strings.Join(handles, ",") != "12" {
		t.Fatalf("handles for owner-1 = %#v, want [12]", handles)
	}
	if all := ruleHandlesWithComment([]byte(chain), "pg_node_ovpn "); strings.Join(all, ",") != "12,14" {
		t.Fatalf("handles for the table = %#v, want [12 14]", all)
	}
}

func TestOwnerIDIsSafeForComments(t *testing.T) {
	id := newHostRoutingOwnerID("tun0")
	if !strings.HasPrefix(id, "tun0_") {
		t.Fatalf("owner id = %q", id)
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			t.Fatalf("owner id %q holds %q, which could end the nft comment", id, r)
		}
	}
	if a, b := newHostRoutingOwnerID("tun0"), newHostRoutingOwnerID("tun0"); a == b {
		t.Fatalf("two owners got the same id %q", a)
	}
}

func TestParseForwardBaseChains(t *testing.T) {
	const ruleset = `{"nftables": [
		{"metainfo": {"version": "1.0.9"}},
		{"chain": {"family": "ip", "table": "filter", "name": "FORWARD", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
		{"chain": {"family": "inet", "table": "firewalld", "name": "filter_FORWARD", "type": "filter", "hook": "forward", "prio": 10, "policy": "accept"}},
		{"chain": {"family": "ip6", "table": "filter", "name": "FORWARD", "type": "filter", "hook": "forward", "prio": 0, "policy": "drop"}},
		{"chain": {"family": "ip", "table": "mangle", "name": "FORWARD", "type": "filter", "hook": "forward", "prio": -150, "policy": "accept"}},
		{"chain": {"family": "ip", "table": "filter", "name": "INPUT", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}
	]}`
	chains, err := parseForwardBaseChains([]byte(ruleset))
	if err != nil {
		t.Fatal(err)
	}
	want := []nftBaseChain{
		{family: "ip", table: "filter", name: "FORWARD"},
		{family: "inet", table: "firewalld", name: "filter_FORWARD"},
	}
	if len(chains) != len(want) {
		t.Fatalf("chains = %#v, want the two filter forward chains (not ip6, not mangle, not INPUT)", chains)
	}
	for i := range want {
		if chains[i] != want[i] {
			t.Fatalf("chain %d = %#v, want %#v", i, chains[i], want[i])
		}
	}
}

func TestForwardCommandForChain(t *testing.T) {
	chain := nftBaseChain{family: "inet", table: "firewalld", name: "filter_FORWARD"}
	cmd := insertRuleCommand(chain, `iifname "tun0" oifname "eth0" accept`)
	if strings.Join(cmd, " ") != `insert rule inet firewalld filter_FORWARD iifname "tun0" oifname "eth0" accept` {
		t.Fatalf("insert command = %q", strings.Join(cmd, " "))
	}
	del := deleteRuleCommand(chain, "12")
	if strings.Join(del, " ") != "delete rule inet firewalld filter_FORWARD handle 12" {
		t.Fatalf("delete command = %q", strings.Join(del, " "))
	}
}

func TestParseDefaultInterface(t *testing.T) {
	const procNetRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	0101A8C0	0003	0	0	100	00000000	0	0	0
eth0	0001A8C0	00000000	0001	0	0	100	00FFFFFF	0	0	0
wg0	0000AC0A	00000000	0001	0	0	0	00FFFFFF	0	0	0
`
	iface, ok := parseDefaultInterface([]byte(procNetRoute))
	if !ok || iface != "eth0" {
		t.Fatalf("default interface = %q, %v; want eth0", iface, ok)
	}
	// A table with no default route names no interface.
	if iface, ok := parseDefaultInterface([]byte("Iface\tDestination\nlo\t0000FE00\t")); ok || iface != "" {
		t.Fatalf("a non-default row produced an interface %q", iface)
	}
	if _, ok := parseDefaultInterface([]byte("")); ok {
		t.Fatal("an empty table produced an interface")
	}
}
