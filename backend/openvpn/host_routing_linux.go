//go:build linux

package openvpn

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strings"
)

// OpenVPN clients reach the internet through the host: their traffic leaves
// for the egress interface with the host's address (masquerade), and replies
// come back in. This follows the WireGuard backend's host routing, with one
// difference that matters for correctness: the masquerade rule matches on
// the instance's source network rather than on its tun device, so two
// instances never share a rule and each cleans up exactly its own.
//
// Every rule carries a comment naming an owner id generated per start, so a
// restart removes what it added by handle and never touches a rule it did
// not create, whoever else's it is.

const (
	ipv4ForwardPath     = "/proc/sys/net/ipv4/ip_forward"
	nftTableFamily      = "ip"
	nftTableName        = "pg_node_ovpn_nat"
	nftPostroutingChain = "postrouting"
	nftRuleComment      = "pg_node_ovpn "
	nftForwardHook      = "forward"
	nftManglePriority   = -150
)

// hostRoutingPlan is every nft command a start issues, as text. Building it
// is pure, so the rule set is tested without touching nftables.
type hostRoutingPlan struct {
	ownerID string
	// createTable and createChain are run once; the chain already exists
	// after the first start, which nft reports as "File exists".
	createTable  string
	createChain  string
	masquerade   []string // rule bodies for the nat chain, one per network
	forward      []string // rule bodies for every filter forward chain
	tunInterface string
	egress       string
}

// buildHostRoutingPlan lays out the rules for the given instance networks.
func newHostRoutingPlan(networks []string, tunInterface, egress, ownerID string) *hostRoutingPlan {
	plan := &hostRoutingPlan{
		ownerID:      ownerID,
		createTable:  fmt.Sprintf("add table %s %s", nftTableFamily, nftTableName),
		createChain:  fmt.Sprintf("add chain %s %s %s { type nat hook %s priority 100 ; policy accept ; }", nftTableFamily, nftTableName, nftPostroutingChain, nftPostroutingChain),
		tunInterface: tunInterface,
		egress:       egress,
	}
	for _, network := range networks {
		plan.masquerade = append(plan.masquerade,
			fmt.Sprintf(`%s comment %q`, strings.Join(masqueradeRuleArgs(network), " "), natRuleComment(ownerID, network)))
	}
	plan.forward = append(plan.forward,
		fmt.Sprintf(`%s comment %q`, strings.Join(forwardRuleArgs(tunInterface, egress, true), " "), forwardRuleComment(ownerID, tunInterface, egress, true)),
		fmt.Sprintf(`%s comment %q`, strings.Join(forwardRuleArgs(tunInterface, egress, false), " "), forwardRuleComment(ownerID, tunInterface, egress, false)),
	)
	return plan
}

func masqueradeRuleArgs(network string) []string {
	return []string{"ip", "saddr", network, "masquerade"}
}

func forwardRuleArgs(tunInterface, egress string, outbound bool) []string {
	if outbound {
		return []string{"iifname", nftString(tunInterface), "oifname", nftString(egress), "accept"}
	}
	return []string{"iifname", nftString(egress), "oifname", nftString(tunInterface), "ct", "state", "established,related", "accept"}
}

func natRuleComment(ownerID, network string) string {
	return fmt.Sprintf("%sowner=%s type=nat net=%s", nftRuleComment, ownerID, network)
}

func forwardRuleComment(ownerID, tunInterface, egress string, outbound bool) string {
	direction := "return"
	if outbound {
		direction = "outbound"
	}
	return fmt.Sprintf("%sowner=%s type=forward iface=%s out=%s direction=%s", nftRuleComment, ownerID, tunInterface, egress, direction)
}

func ownerCommentPrefix(ownerID string) string {
	return fmt.Sprintf("%sowner=%s ", nftRuleComment, ownerID)
}

// nftString quotes one nft token. Interface names only ever hold letters,
// digits, '-', '_' and '.', which need no escaping; the quoting is what keeps
// a name one token were that ever to change.
func nftString(s string) string {
	return fmt.Sprintf("%q", s)
}

// applyHostRouting installs the plan: forwarding, the nat chain with its
// rules, and the forward accepts in every existing filter forward chain.
// It returns the function that removes it all again, or nil when nothing
// was installed.
func applyHostRouting(plan *hostRoutingPlan) func() {
	if plan == nil {
		return nil
	}
	log.Printf("openvpn host routing: tun %q, NAT egress %q, owner %q", plan.tunInterface, plan.egress, plan.ownerID)

	if err := ensureIPv4Forwarding(); err != nil {
		log.Printf("openvpn host routing: enabling IPv4 forwarding failed: %v", err)
	}

	// The table and chain are created once and survive restarts, since
	// other instances may still use them; nft reports existing ones as "File
	// exists". Only a failure to create them stops the NAT rules.
	if err := runNFT(plan.createTable); err != nil && !nftAlreadyExists(err) {
		log.Printf("openvpn host routing: nftables table failed, clients will not reach the host network: %v", err)
	} else if err := runNFT(plan.createChain); err != nil && !nftAlreadyExists(err) {
		log.Printf("openvpn host routing: nftables nat chain failed, clients will not reach the host network: %v", err)
	} else {
		for _, rule := range plan.masquerade {
			if err := runNFT("add", "rule", nftTableFamily, nftTableName, nftPostroutingChain, rule); err != nil {
				log.Printf("openvpn host routing: masquerade rule failed: %v", err)
			}
		}
	}

	chains, err := nftForwardBaseChains()
	if err != nil {
		log.Printf("openvpn host routing: listing forward chains failed: %v", err)
	}
	for _, chain := range chains {
		for _, rule := range plan.forward {
			if err := runNFT(insertRuleCommand(chain, rule)...); err != nil {
				log.Printf("openvpn host routing: forward rule failed: %v", err)
			}
		}
	}

	return func() {
		if err := cleanupHostRouting(plan.ownerID, chains); err != nil {
			log.Printf("openvpn host routing: cleanup failed for owner %q: %v", plan.ownerID, err)
		}
	}
}

func insertRuleCommand(chain nftBaseChain, rule string) []string {
	return []string{"insert", "rule", chain.family, chain.table, chain.name, rule}
}

func deleteRuleCommand(chain nftBaseChain, handle string) []string {
	return []string{"delete", "rule", chain.family, chain.table, chain.name, "handle", handle}
}

// cleanupHostRouting removes every rule that carries the owner's comment.
func cleanupHostRouting(ownerID string, forwardChains []nftBaseChain) error {
	var errs []error
	natChain := nftBaseChain{family: nftTableFamily, table: nftTableName, name: nftPostroutingChain}
	if err := removeRulesWithComment(natChain, ownerCommentPrefix(ownerID)); err != nil {
		errs = append(errs, err)
	}
	if forwardChains == nil {
		if listed, err := nftForwardBaseChains(); err != nil {
			errs = append(errs, err)
		} else {
			forwardChains = listed
		}
	}
	for _, chain := range forwardChains {
		if err := removeRulesWithComment(chain, ownerCommentPrefix(ownerID)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

type nftBaseChain struct {
	family string
	table  string
	name   string
}

type nftListChain struct {
	Family string          `json:"family"`
	Table  string          `json:"table"`
	Name   string          `json:"name"`
	Hook   string          `json:"hook"`
	Prio   json.RawMessage `json:"prio"`
}

// nftForwardBaseChains lists the filter chains hooked at forward, where the
// accept rules must precede any drop. Mangle chains are skipped: they alter
// packets rather than filter them, and an accept at their top would end the
// chain before rules such as MSS clamping run.
func nftForwardBaseChains() ([]nftBaseChain, error) {
	out, err := exec.Command("nft", "-j", "list", "ruleset").CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft -j list ruleset: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return parseForwardBaseChains(out)
}

func parseForwardBaseChains(data []byte) ([]nftBaseChain, error) {
	var ruleset struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &ruleset); err != nil {
		return nil, fmt.Errorf("parse nft ruleset: %w", err)
	}
	chains := make([]nftBaseChain, 0)
	for _, item := range ruleset.NFTables {
		raw, ok := item["chain"]
		if !ok {
			continue
		}
		var chain nftListChain
		if err := json.Unmarshal(raw, &chain); err != nil {
			return nil, fmt.Errorf("parse nft chain: %w", err)
		}
		if chain.Hook != nftForwardHook || !(chain.Family == "ip" || chain.Family == "inet") || nftMangleChain(chain) {
			continue
		}
		chains = append(chains, nftBaseChain{family: chain.Family, table: chain.Table, name: chain.Name})
	}
	return chains, nil
}

func nftMangleChain(chain nftListChain) bool {
	if chain.Table == "mangle" {
		return true
	}
	var prio int
	return json.Unmarshal(chain.Prio, &prio) == nil && prio == nftManglePriority
}

// removeRulesWithComment deletes, by handle, every rule of the chain whose
// comment starts with prefix.
func removeRulesWithComment(chain nftBaseChain, prefix string) error {
	out, err := exec.Command("nft", "-a", "list", "chain", chain.family, chain.table, chain.name).CombinedOutput()
	if err != nil {
		if errors.Is(err, (*exec.ExitError)(nil)) && len(out) > 0 && strings.Contains(strings.ToLower(string(out)), "no such file") {
			return nil // the chain is gone already
		}
		return fmt.Errorf("nft -a list chain %s %s %s: %w: %s", chain.family, chain.table, chain.name, err, strings.TrimSpace(string(out)))
	}
	for _, handle := range ruleHandlesWithComment(out, prefix) {
		if err := runNFT(deleteRuleCommand(chain, handle)...); err != nil {
			return err
		}
	}
	return nil
}

// ruleHandlesWithComment reads the handles of the rules whose line carries
// prefix, from `nft -a list chain` output.
func ruleHandlesWithComment(data []byte, prefix string) []string {
	var handles []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, prefix) {
			continue
		}
		_, handle, ok := strings.Cut(line, "# handle ")
		if !ok {
			continue
		}
		fields := strings.Fields(handle)
		if len(fields) == 0 {
			continue
		}
		handles = append(handles, fields[0])
	}
	return handles
}

func ensureIPv4Forwarding() error {
	out, err := os.ReadFile(ipv4ForwardPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", ipv4ForwardPath, err)
	}
	if strings.TrimSpace(string(out)) == "1" {
		return nil
	}
	if err := os.WriteFile(ipv4ForwardPath, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", ipv4ForwardPath, err)
	}
	return nil
}

func runNFT(args ...string) error {
	out, err := exec.Command("nft", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// nftAlreadyExists reports whether err is nft refusing to create something
// that exists. nft exits 1 with "File exists" for this, as it does for other
// errors, so the text is what tells it apart.
func nftAlreadyExists(err error) bool {
	return err != nil && strings.Contains(err.Error(), "File exists")
}

// newHostRoutingOwnerID is a per-start identifier for the rule comments: the
// interface, the pid and random bytes, from a character set that cannot end
// an nft comment or start another token.
func newHostRoutingOwnerID(tunInterface string) string {
	var b [8]byte
	safe := sanitizeOwnerPart(tunInterface)
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s_%d_%d", safe, os.Getpid(), os.Getpid()^int(b[0]))
	}
	return fmt.Sprintf("%s_%d_%x", safe, os.Getpid(), b[:])
}

func sanitizeOwnerPart(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "tun"
	}
	return b.String()
}
