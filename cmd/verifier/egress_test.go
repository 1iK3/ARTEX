package main

import (
	"strings"
	"testing"
)

// TestIsolationRulesOrder guards the rule-ordering bug that broke
// app↔sidecar traffic: every iptables -I inserts at position 1, so the
// bridge-local ACCEPT must be inserted AFTER the blanket REJECT to win the
// top slot. If the REJECT comes first in the chain, all bridge forwarding
// (including app→mysql-svc) is denied and the run silently returns empty
// responses (SQLException swallowed by the app).
func TestIsolationRulesOrder(t *testing.T) {
	rules := isolationRules("br-test123456", 9394, "172.30.0.1")
	if len(rules) != 3 {
		t.Fatalf("want 3 rules, got %d: %v", len(rules), rules)
	}

	var rejects, accepts, dnats int
	var rejectIdx, acceptIdx int
	for idx, args := range rules {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "-j REJECT"):
			rejects++
			rejectIdx = idx
		case strings.Contains(joined, "-o br-test123456 -j ACCEPT"):
			accepts++
			acceptIdx = idx
		case strings.Contains(joined, "-t nat -A PREROUTING") && strings.Contains(joined, "DNAT"):
			dnats++
		}
	}
	if rejects != 1 || accepts != 1 || dnats != 1 {
		t.Fatalf("want exactly one REJECT/ACCEPT/DNAT rule, got rejects=%d accepts=%d dnats=%d: %v", rejects, accepts, dnats, rules)
	}
	if rejectIdx > acceptIdx {
		t.Fatalf("REJECT (idx %d) must be inserted before ACCEPT (idx %d): -I inserts at position 1, so the last-inserted rule wins the top slot; current order leaves ACCEPT after REJECT and all bridge-local traffic is denied", rejectIdx, acceptIdx)
	}

	// The DNAT must target the bridge gateway and only tcp/9394.
	for _, args := range rules {
		if strings.Contains(strings.Join(args, " "), "DNAT") {
			if !strings.Contains(strings.Join(args, " "), "--to-destination 172.30.0.1:9394") {
				t.Fatalf("DNAT rule must point at bridge gateway:9394: %v", args)
			}
		}
	}
}
