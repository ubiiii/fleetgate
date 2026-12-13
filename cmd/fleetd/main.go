// Command fleetd is the fleetgate control plane.
//
//	fleetd serve  -data-dir ./data [-store memory|postgres] ...
//	fleetd token  -data-dir ./data -sub alice -role tenant_admin -tenant ten_...
//
// Key material is read from environment variables if set (how the container
// gets it from a secrets manager), otherwise from files in -data-dir. With
// -dev, missing files are generated: convenient locally, never in production.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"crypto/tls"

	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/server"
	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/memstore"
	"github.com/ubiiii/fleetgate/internal/store/pgstore"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  fleetd serve [flags]   run the control plane
  fleetd token [flags]   mint an operator API token (dev/bootstrap)
run "fleetd <command> -h" for flags
`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "token":
		err = token(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fleetd:", err)
		os.Exit(1)
	}
}

// keys is fleetd's secret material.
type keys struct {
	ca       *identity.CA
	tokenKey []byte
	auditKey ed25519.PrivateKey
}

// loadKeys reads keys from env vars or data-dir files, generating missing
// files only when dev is true.
func loadKeys(dataDir string, dev bool) (*keys, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	read := func(env, file string, gen func() ([]byte, error)) ([]byte, error) {
		if v := os.Getenv(env); v != "" {
			return []byte(v), nil
		}
		path := filepath.Join(dataDir, file)
		b, err := os.ReadFile(path)
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, os.ErrNotExist) || !dev || gen == nil {
			return nil, fmt.Errorf("%s not set and %s unreadable: %w", env, path, err)
		}
		b, err = gen()
		if err != nil {
			return nil, err
		}
		slog.Warn("generated development key material", "file", path)
		return b, os.WriteFile(path, b, 0o600)
	}

	var caKeyPEM []byte
	genCA := func() ([]byte, error) {
		ca, keyPEM, err := identity.NewCA("fleetgate device CA", time.Now(), 5*365*24*time.Hour)
		if err != nil {
			return nil, err
		}
		caKeyPEM = keyPEM
		if err := os.WriteFile(filepath.Join(dataDir, "ca.key"), keyPEM, 0o600); err != nil {
			return nil, err
		}
		return ca.CertPEM, nil
	}
	certPEM, err := read("FLEETGATE_CA_CERT_PEM", "ca.pem", genCA)
	if err != nil {
		return nil, err
	}
	if caKeyPEM == nil {
		if caKeyPEM, err = read("FLEETGATE_CA_KEY_PEM", "ca.key", nil); err != nil {
			return nil, err
		}
	}
	ca, err := identity.LoadCA(certPEM, caKeyPEM)
	if err != nil {
		return nil, err
	}
	randHex := func(n int) func() ([]byte, error) {
		return func() ([]byte, error) {
			b := make([]byte, n)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			return []byte(hex.EncodeToString(b)), nil
		}
	}
	tokHex, err := read("FLEETGATE_TOKEN_KEY", "token.key", randHex(32))
	if err != nil {
		return nil, err
	}
	tokenKey, err := hex.DecodeString(strings.TrimSpace(string(tokHex)))
	if err != nil {
		return nil, fmt.Errorf("token key: %w", err)
	}
	seedHex, err := read("FLEETGATE_AUDIT_KEY", "audit.key", randHex(ed25519.SeedSize))
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(seedHex)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("audit key: want hex-encoded 32-byte Ed25519 seed")
	}
	return &keys{ca: ca, tokenKey: tokenKey, auditKey: ed25519.NewKeyFromSeed(seed)}, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	adminAddr := fs.String("admin-addr", "127.0.0.1:8080", "operator API listen address (terminate TLS in front of it)")
	deviceAddr := fs.String("device-addr", "127.0.0.1:8443", "device mTLS listen address")
	dataDir := fs.String("data-dir", "./data", "directory for key files")
	dev := fs.Bool("dev", false, "generate missing key files (development only)")
	storeKind := fs.String("store", "memory", "store backend: memory or postgres")
	pgDSN := fs.String("pg-dsn", os.Getenv("FLEETGATE_PG_DSN"), "Postgres DSN (or FLEETGATE_PG_DSN)")
	hosts := fs.String("device-hosts", "localhost,127.0.0.1", "comma-separated names in the device endpoint certificate")
	certTTL := fs.Duration("cert-ttl", 24*time.Hour, "device certificate lifetime")
	cpEvery := fs.Duration("checkpoint-interval", time.Minute, "how often to sign audit checkpoints")
	hbFlush := fs.Duration("heartbeat-flush", time.Second, "batch device heartbeats and write them at this interval (0 = write each one through)")
	logLevel := fs.String("log-level", "info", "debug, info, warn, error")
	_ = fs.Parse(args)

	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(logger)

	k, err := loadKeys(*dataDir, *dev)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var st store.Store
	switch *storeKind {
	case "memory":
		logger.Warn("using in-memory store: all state is lost on exit")
		st = memstore.New()
	case "postgres":
		if *pgDSN == "" {
			return errors.New("-pg-dsn or FLEETGATE_PG_DSN required for postgres store")
		}
		pg, err := pgstore.Open(ctx, *pgDSN)
		if err != nil {
			return err
		}
		st = pg
	default:
		return fmt.Errorf("unknown store %q", *storeKind)
	}
	defer st.Close()

	issuer, err := authn.NewIssuer(k.tokenKey, time.Now)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Store: st, CA: k.ca, Tokens: issuer, AuditKey: k.auditKey, Logger: logger,
		DeviceCertTTL: *certTTL, DeviceHosts: strings.Split(*hosts, ","), HeartbeatFlushInterval: *hbFlush,
	})
	if err != nil {
		return err
	}
	tlsCfg, err := srv.DeviceTLSConfig()
	if err != nil {
		return err
	}

	adminSrv := &http.Server{
		Addr: *adminAddr, Handler: srv.AdminHandler(),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
	}
	deviceSrv := &http.Server{
		Addr: *deviceAddr, Handler: srv.DeviceHandler(), TLSConfig: tlsCfg,
		// WriteTimeout must exceed the config long-poll wait (30s).
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 16 << 10,
	}
	deviceLn, err := net.Listen("tcp", *deviceAddr)
	if err != nil {
		return err
	}
	errc := make(chan error, 2)
	go func() { errc <- adminSrv.ListenAndServe() }()
	go func() { errc <- deviceSrv.Serve(tls.NewListener(deviceLn, tlsCfg)) }()
	go srv.RunCheckpointer(ctx, *cpEvery)
	go srv.RunHeartbeatFlusher(ctx)
	logger.Info("fleetd started", "admin_addr", *adminAddr, "device_addr", *deviceAddr, "store", *storeKind,
		"cert_ttl", certTTL.String())

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	logger.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutCtx)
	_ = deviceSrv.Shutdown(shutCtx)
	return nil
}

func token(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	dataDir := fs.String("data-dir", "./data", "directory holding token.key")
	sub := fs.String("sub", "", "subject (user name)")
	role := fs.String("role", "", "operator, tenant_admin, tenant_viewer or support")
	tenant := fs.String("tenant", "", "tenant ID (tenant roles only)")
	ttl := fs.Duration("ttl", time.Hour, "token lifetime (max 12h)")
	_ = fs.Parse(args)

	var key []byte
	hexKey := os.Getenv("FLEETGATE_TOKEN_KEY")
	if hexKey == "" {
		b, err := os.ReadFile(filepath.Join(*dataDir, "token.key"))
		if err != nil {
			return err
		}
		hexKey = string(b)
	}
	key, err := hex.DecodeString(strings.TrimSpace(hexKey))
	if err != nil {
		return err
	}
	iss, err := authn.NewIssuer(key, time.Now)
	if err != nil {
		return err
	}
	tok, err := iss.Issue(*sub, *role, *tenant, *ttl)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}
