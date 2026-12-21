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

// setup installs: (1) DNAT of tcp/9394 from the bridge → host gateway (so any
// 9394-targeting outbound lands on the egress sink), (2) a blanket REJECT of
// all other forwarded traffic leaving the bridge (container egress = deny).
func (i *isolation) setup(ctx context.Context) error {
	if err := iptables(ctx,
		"-t", "nat", "-A", "PREROUTING", "-i", i.bridgeIface,
		"-p", "tcp", "--dport", fmt.Sprint(i.sinkPort),
		"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", i.gatewayIP, i.sinkPort)); err != nil {
		return fmt.Errorf("nat DNAT rule: %w", err)
	}
	if err := iptables(ctx,
		"-I", "FORWARD", "-i", i.bridgeIface, "-j", "REJECT"); err != nil {
		return fmt.Errorf("FORWARD reject rule: %w", err)
	}
	return nil
}

func (i *isolation) teardown(ctx context.Context) {
	_ = iptables(ctx, "-D", "FORWARD", "-i", i.bridgeIface, "-j", "REJECT")
	_ = iptables(ctx, "-t", "nat", "-D", "PREROUTING", "-i", i.bridgeIface,
		"-p", "tcp", "--dport", fmt.Sprint(i.sinkPort),
		"-j", "DNAT", "--to-destination", fmt.Sprintf("%s:%d", i.gatewayIP, i.sinkPort))
}

func iptables(ctx context.Context, args ...string) error {
	_, err := execOutput(ctx, "iptables", args...)
	return err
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
