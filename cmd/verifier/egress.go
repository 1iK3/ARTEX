package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/verifier"
)

// egressSink records outbound connection attempts from the app container
// (after DNAT) and denies them. It is the M0 replacement for the mitmproxy
// whitelist: deny-all by default, attempts observable as evidence.
type egressSink struct {
	port int
	mu   sync.Mutex
	recs []verifier.EgressRecord
	ln   net.Listener
	done chan struct{}
}

func newEgressSink(port int) *egressSink {
	return &egressSink{port: port, done: make(chan struct{})}
}

func (s *egressSink) start() error {
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", s.port))
	if err != nil {
		return fmt.Errorf("egress sink listen :%d: %w", s.port, err)
	}
	s.ln = ln
	go s.acceptLoop()
	return nil
}

func (s *egressSink) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
			}
			continue
		}
		go s.handle(conn)
	}
}

func (s *egressSink) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	line := ""
	if br := bufio.NewReader(conn); br != nil {
		b, _ := br.ReadString('\n')
		line = trimN(b, 200)
	}
	rec := verifier.EgressRecord{
		TS:     time.Now().UnixMilli(),
		From:   conn.RemoteAddr().String(),
		Target: line,
		Action: "denied",
	}
	s.mu.Lock()
	if len(s.recs) < 64 {
		s.recs = append(s.recs, rec)
	}
	s.mu.Unlock()
	fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (s *egressSink) records() []verifier.EgressRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]verifier.EgressRecord, len(s.recs))
	copy(out, s.recs)
	return out
}

func (s *egressSink) close() {
	close(s.done)
	if s.ln != nil {
		s.ln.Close()
	}
}

// isolation owns the iptables rules for one run's bridge.
type isolation struct {
	bridgeIface string
	gatewayIP   string
	sinkPort    int
}

// isolationRules returns the iptables argv lists in insertion order.
//
// Order matters: docker enables net.bridge.bridge-nf-call-iptables, so
// bridge-local traffic (app ↔ sidecar services on the same bridge) traverses
// the FORWARD chain. Every -I inserts at position 1, so the last -I wins the
// top slot. The blanket REJECT must therefore be inserted FIRST and the
// bridge-local ACCEPT LAST, yielding FORWARD = [ACCEPT br→br, REJECT from
// br, docker rules…] — bridge-local traffic allowed, all other container
// egress denied, and 9394-targeting outbound lands on the egress sink via
// the nat PREROUTING DNAT (host-destined, so it never reaches FORWARD).
func isolationRules(bridgeIface string, sinkPort int, gatewayIP string) [][]string {
	return [][]string{
		{"-I", "FORWARD", "-i", bridgeIface, "-j", "REJECT"},
		{"-t", "nat", "-A", "PREROUTING", "-i", bridgeIface,
			"-p", "tcp", "--dport", fmt.Sprint(sinkPort),
			"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", gatewayIP, sinkPort)},
		{"-I", "FORWARD", "-i", bridgeIface, "-o", bridgeIface, "-j", "ACCEPT"},
	}
}

// setup installs the isolation rules: bridge-local ACCEPT (sidecar services
// talk to the app and vice versa over docker DNS on the same bridge), DNAT of
// tcp/9394 from the bridge → host gateway (so any 9394-targeting outbound
// lands on the egress sink), and a blanket REJECT of all other forwarded
// traffic leaving the bridge (container egress = deny).
func (i *isolation) setup(ctx context.Context) error {
	for _, args := range isolationRules(i.bridgeIface, i.sinkPort, i.gatewayIP) {
		if err := iptables(ctx, args...); err != nil {
			return fmt.Errorf("iptables rule %v: %w", args, err)
		}
	}
	return nil
}

func (i *isolation) teardown(ctx context.Context) {
	_ = iptables(ctx, "-D", "FORWARD", "-i", i.bridgeIface, "-j", "REJECT")
	_ = iptables(ctx, "-t", "nat", "-D", "PREROUTING", "-i", i.bridgeIface,
		"-p", "tcp", "--dport", fmt.Sprint(i.sinkPort),
		"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", i.gatewayIP, i.sinkPort))
	_ = iptables(ctx, "-D", "FORWARD", "-i", i.bridgeIface, "-o", i.bridgeIface, "-j", "ACCEPT")
}

func iptables(ctx context.Context, args ...string) error {
	_, err := execOutput(ctx, "iptables", args...)
	return err
}

// ensureIsolationChains recreates docker's DOCKER-ISOLATION-STAGE-1/2 filter
// chains when they are missing. Docker removes both chains when the last
// custom bridge network is removed, and the next `docker network create`
// then fails with "add inter-network communication rule: Chain
// 'DOCKER-ISOLATION-STAGE-2' does not exist" (moby setup is skipped when
// STAGE-1 exists and STAGE-2 is never re-created). The RETURN base rule
// mirrors docker's own initial chain state; docker appends its rules on top.
// Idempotent and cheap — call it before every network create.
func ensureIsolationChains(ctx context.Context) error {
	for _, name := range []string{"DOCKER-ISOLATION-STAGE-1", "DOCKER-ISOLATION-STAGE-2"} {
		if err := iptablesChainEnsure(ctx, name); err != nil {
			return fmt.Errorf("isolation chain %s: %w", name, err)
		}
	}
	return nil
}

func iptablesChainEnsure(ctx context.Context, name string) error {
	if err := iptables(ctx, "-n", "-L", name); err == nil {
		return nil // chain exists
	}
	if err := iptables(ctx, "-N", name); err != nil {
		return err
	}
	return iptables(ctx, "-A", name, "-j", "RETURN")
}

// execOutput runs an argv command (no shell) and returns trimmed stdout.
func execOutput(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(out.String()), nil
}

// hostBridgeIface resolves the host interface for a docker network (br-<id>).
func hostBridgeIface(netID string) string {
	// docker bridge networks are named br-<network-id-prefix>.
	return "br-" + trimN(netID, 12)
}

func trimN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
