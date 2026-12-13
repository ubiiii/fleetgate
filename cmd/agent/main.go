// Command agent runs one simulated device against fleetd's device endpoint.
//
//	agent -server https://127.0.0.1:8443 -ca ca.pem -token fgenr_... \
//	      -name cam-01 -firmware 1.0.0 -tuf-root 1.root.json
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ubiiii/fleetgate/internal/agent"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
}

func run() error {
	serverURL := flag.String("server", "https://127.0.0.1:8443", "fleetd device endpoint")
	caFile := flag.String("ca", "ca.pem", "fleetgate CA certificate (PEM)")
	token := flag.String("token", os.Getenv("FLEETGATE_ENROLL_TOKEN"), "one-time enrollment token (or FLEETGATE_ENROLL_TOKEN)")
	name := flag.String("name", "", "device name")
	firmware := flag.String("firmware", "1.0.0", "initial firmware version")
	rootFile := flag.String("tuf-root", "", "trusted TUF root metadata shipped with the device (enables updates)")
	bad := flag.String("bad-firmware", "", "comma-separated firmware versions that fail the post-install health check (simulation)")
	interval := flag.Duration("heartbeat", 5*time.Second, "heartbeat interval")
	rotateFraction := flag.Float64("rotate-at", 2.0/3.0, "rotate the certificate after this fraction of its lifetime")
	flag.Parse()

	if *token == "" || *name == "" {
		return errors.New("-token and -name are required")
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	var root []byte
	if *rootFile != "" {
		if root, err = os.ReadFile(*rootFile); err != nil {
			return err
		}
	}
	var badVersions []string
	if *bad != "" {
		badVersions = strings.Split(*bad, ",")
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil)).With("agent", *name)
	a, err := agent.New(agent.Config{
		ServerURL: *serverURL, CACertPEM: caPEM, TrustedRoot: root, Name: *name, FirmwareVersion: *firmware,
		BadFirmwareVersions: badVersions, Logger: logger, RotateFraction: *rotateFraction,
	})
	if err != nil {
		return err
	}
	defer a.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Enroll(ctx, *token); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	err = a.Run(ctx, *interval)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
