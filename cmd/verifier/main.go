// Command verifier is the IAST dynamic-verification execution daemon. It runs
// on the docker host (kali 部署 = WSL 宿主), exposes a token-authenticated
// loopback control API, and executes verification plans in isolated throwaway
// containers. It never holds application data or verdicts — ARTEX computes
// those from the raw evidence this daemon returns.
//
// Usage:
//
//	artex-verifier --config verifier.json [--addr 127.0.0.1:9393] [--token <t>]
//
// The token may also come from ARTEX_VERIFIER_TOKEN.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/verifier"
)

var version = "dev"

type server struct {
	cfg     Config
	docker  dockerRunner
	token   string
	mu      sync.Mutex // serializes runs (M0: one run at a time)
	runCtx  context.Context
	runDone chan struct{}
}

func main() {
	var (
		addr     = flag.String("addr", "127.0.0.1:9393", "control API listen address (loopback only)")
		cfgP     = flag.String("config", "", "daemon config JSON path")
		token    = flag.String("token", "", "shared control token (env ARTEX_VERIFIER_TOKEN overrides)")
		ver      = flag.Bool("version", false, "print version and exit")
		selftest = flag.Bool("self-check", false, "check docker + config and exit")
	)
	flag.Parse()
	if *ver {
		fmt.Printf("artex-verifier %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}
	if tok := os.Getenv("ARTEX_VERIFIER_TOKEN"); tok != "" {
		*token = tok
	}
	if *token == "" {
		log.Fatalf("--token or ARTEX_VERIFIER_TOKEN is required")
	}
	cfg, err := loadConfig(*cfgP)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.RequireRoot && os.Geteuid() != 0 {
		log.Fatalf("refusing to run without root (iptables isolation + docker): uid=%d; set require_root=false only on test hosts", os.Geteuid())
	}
	d := execDocker{}
	if *selftest {
		runSelfCheck(d, cfg)
		return
	}
	s := &server{cfg: cfg, docker: d, token: *token, runDone: make(chan struct{})}
	log.Printf("artex-verifier %s — control API on %s (allowlist %d images, sink :%d)",
		version, *addr, len(cfg.Allowlist), cfg.SinkPort)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("control API: %v", err)
		}
	}()
	sig, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sig.Done()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	log.Printf("verifier stopped")
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/verify", s.handleVerify)
	return s.auth(mux)
}

func (s *server) auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") || subtle.ConstantTimeCompare([]byte(strings.TrimPrefix(h, "Bearer ")), []byte(s.token)) != 1 {
			http.Error(w, `{"error":"`+verifier.ErrToken+`"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handleHealth(w http.ResponseWriter, r *http.Request) {
	res := verifier.HealthResponse{
		ProtocolVersion: verifier.ProtocolVersion,
		Version:         version,
		Allowlist:       make([]string, 0, len(s.cfg.Allowlist)),
	}
	for _, e := range s.cfg.Allowlist {
		res.Allowlist = append(res.Allowlist, e.Name)
	}
	if v, err := s.docker.run(r.Context(), "version", "--format", "{{.Server.Version}}"); err == nil {
		res.DockerOK = true
		res.DockerVersion = v
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, `{"error":"read body"}`, http.StatusBadRequest)
		return
	}
	var p verifier.Plan
	if err := json.Unmarshal(body, &p); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"bad plan: %v"}`, err), http.StatusBadRequest)
		return
	}
	if err := validatePlan(&p, s.cfg.allowlistIndex()); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusBadRequest)
		return
	}
	if p.Egress.SinkPort == 0 {
		p.Egress.SinkPort = s.cfg.SinkPort
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), p.Budget.TimeoutNS)
	defer cancel()
	res := runVerification(ctx, s.docker, s.cfg, &p)
	writeJSON(w, http.StatusOK, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func runSelfCheck(d execDocker, cfg Config) {
	fmt.Printf("verifier self-check (protocol v%d)\n", verifier.ProtocolVersion)
	if v, err := d.run(context.Background(), "version", "--format", "{{.Server.Version}}"); err == nil {
		fmt.Printf("docker server: %s OK\n", v)
	} else {
		fmt.Printf("docker: FAIL — %v\n", err)
		os.Exit(1)
	}
	for _, e := range cfg.Allowlist {
		if id, err := imageDigest(context.Background(), d, e.Name); err == nil {
			fmt.Printf("image %s: %s OK\n", e.Name, id)
		} else {
			fmt.Printf("image %s: MISSING — %v\n", e.Name, err)
		}
	}
	if os.Geteuid() != 0 {
		fmt.Println("iptables isolation: SKIP (not root)")
	} else if _, err := execOutput(context.Background(), "iptables", "-L", "-n", "-t", "nat", "-v"); err == nil {
		fmt.Println("iptables isolation: OK")
	} else {
		fmt.Printf("iptables isolation: FAIL — %v\n", err)
		os.Exit(1)
	}
	fmt.Println("self-check done")
}
