// Command loadsim runs N simulated device agents (goroutines, each with its
// own key, certificate and TLS connection) against a running fleetd and
// reports measured throughput and latency.
//
// Phases:
//  1. enroll: mint N enrollment tokens, then enroll N devices concurrently
//     (key generation + CSR + mTLS-capable cert issuance per device).
//  2. heartbeat: every device heartbeats over its own mTLS connection for
//     -duration, either every -interval or back to back (-interval 0).
//  3. config fan-out: push a desired config to -fanout devices that are
//     long-polling and measure time until each device has applied it.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ubiiii/fleetgate/internal/agent"
	"github.com/ubiiii/fleetgate/internal/client"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "loadsim:", err)
		os.Exit(1)
	}
}

type latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

func (l *latencies) add(d time.Duration) { l.mu.Lock(); l.d = append(l.d, d); l.mu.Unlock() }

func (l *latencies) summary() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.d) == 0 {
		return "no samples"
	}
	sort.Slice(l.d, func(i, j int) bool { return l.d[i] < l.d[j] })
	p := func(q float64) time.Duration { return l.d[min(len(l.d)-1, int(q*float64(len(l.d))))] }
	return fmt.Sprintf("p50=%s p90=%s p99=%s max=%s (n=%d)", round(p(0.50)), round(p(0.90)), round(p(0.99)), round(l.d[len(l.d)-1]), len(l.d))
}

func round(d time.Duration) time.Duration {
	if d > 10*time.Millisecond {
		return d.Round(100 * time.Microsecond)
	}
	return d.Round(time.Microsecond)
}

func cpuModel() string {
	f, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return "unknown CPU"
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if k, v, ok := strings.Cut(s.Text(), ":"); ok && strings.TrimSpace(k) == "model name" {
			return strings.TrimSpace(v)
		}
	}
	return "unknown CPU"
}

func run() error {
	apiURL := flag.String("api", "http://127.0.0.1:8080", "fleetd operator API")
	deviceURL := flag.String("device", "https://127.0.0.1:8443", "fleetd device endpoint")
	caFile := flag.String("ca", "", "fleetgate CA certificate (PEM)")
	token := flag.String("token", os.Getenv("FLEETCTL_TOKEN"), "tenant_admin token for -tenant")
	tenant := flag.String("tenant", "", "tenant ID")
	n := flag.Int("devices", 1000, "number of simulated devices")
	concurrency := flag.Int("enroll-concurrency", 64, "parallel enrollments")
	duration := flag.Duration("duration", 30*time.Second, "heartbeat phase duration")
	interval := flag.Duration("interval", time.Second, "per-device heartbeat interval (0 = back to back)")
	fanout := flag.Int("fanout", 100, "devices in the config fan-out phase (0 to skip)")
	flag.Parse()
	if *caFile == "" || *token == "" || *tenant == "" {
		return errors.New("-ca, -token and -tenant are required")
	}
	caPEM, err := os.ReadFile(*caFile)
	if err != nil {
		return err
	}
	ctx := context.Background()
	admin := client.New(*apiURL, *token)

	fmt.Printf("loadsim: %d devices, %s %s/%s, GOMAXPROCS=%d, %s\n", *n, cpuModel(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0), time.Now().Format(time.RFC3339))
	fmt.Println("note: fleetd and loadsim share this machine; numbers are for this setup only")

	// --- phase 1: enrollment ---
	tokens := make([]string, *n)
	for i := range tokens {
		t, err := admin.CreateEnrollmentToken(ctx, *tenant, time.Hour)
		if err != nil {
			return fmt.Errorf("mint token %d: %w", i, err)
		}
		tokens[i] = t.Token
	}
	agents := make([]*agent.Agent, *n)
	var enrollLat latencies
	var enrollErrs atomic.Int64
	work := make(chan int)
	var wg sync.WaitGroup
	start := time.Now()
	for range *concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				a, err := agent.New(agent.Config{ServerURL: *deviceURL, CACertPEM: caPEM, Name: fmt.Sprintf("sim-%05d", i), FirmwareVersion: "1.0.0"})
				if err != nil {
					enrollErrs.Add(1)
					continue
				}
				t0 := time.Now()
				if err := a.Enroll(ctx, tokens[i]); err != nil {
					enrollErrs.Add(1)
					fmt.Fprintln(os.Stderr, "enroll:", err)
					continue
				}
				enrollLat.add(time.Since(t0))
				agents[i] = a
			}
		}()
	}
	for i := range *n {
		work <- i
	}
	close(work)
	wg.Wait()
	el := time.Since(start)
	fmt.Printf("\n[enroll]    %d ok, %d errors in %s -> %.0f enrollments/s\n", int64(*n)-enrollErrs.Load(), enrollErrs.Load(), el.Round(time.Millisecond), float64(int64(*n)-enrollErrs.Load())/el.Seconds())
	fmt.Printf("            latency per enrollment (device keygen + TLS handshake + CSR + issuance + store writes): %s\n", enrollLat.summary())

	var live []*agent.Agent
	for _, a := range agents {
		if a != nil {
			live = append(live, a)
		}
	}
	defer func() {
		for _, a := range live {
			a.Close()
		}
	}()

	// --- phase 2: heartbeats ---
	var hbLat latencies
	var hbOK, hbErr atomic.Int64
	hctx, cancel := context.WithTimeout(ctx, *duration)
	start = time.Now()
	for i, a := range live {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Spread the first heartbeats across one interval.
			if *interval > 0 {
				select {
				case <-time.After(time.Duration(int64(*interval) * int64(i) / int64(len(live)))):
				case <-hctx.Done():
					return
				}
			}
			for hctx.Err() == nil {
				t0 := time.Now()
				_, err := a.Heartbeat(hctx)
				if hctx.Err() != nil {
					return
				}
				if err != nil {
					hbErr.Add(1)
				} else {
					hbOK.Add(1)
					hbLat.add(time.Since(t0))
				}
				if *interval > 0 {
					select {
					case <-time.After(*interval):
					case <-hctx.Done():
					}
				}
			}
		}()
	}
	wg.Wait()
	cancel()
	el = time.Since(start)
	fmt.Printf("\n[heartbeat] %d devices, interval=%s, %s: %d ok, %d errors -> %.0f heartbeats/s\n",
		len(live), *interval, el.Round(time.Millisecond), hbOK.Load(), hbErr.Load(), float64(hbOK.Load())/el.Seconds())
	fmt.Printf("            latency: %s\n", hbLat.summary())

	// --- phase 3: config fan-out ---
	if *fanout > 0 {
		k := min(*fanout, len(live))
		var fanLat latencies
		var fanErr atomic.Int64
		pushed := make([]time.Time, k)
		var pushedMu sync.Mutex
		ready := make(chan struct{}, k)
		for i := range k {
			wg.Add(1)
			go func() {
				defer wg.Done()
				a := live[i]
				ready <- struct{}{}
				changed, err := a.PollConfig(ctx, 25*time.Second)
				done := time.Now()
				if err != nil || !changed {
					fanErr.Add(1)
					return
				}
				pushedMu.Lock()
				p := pushed[i]
				pushedMu.Unlock()
				fanLat.add(done.Sub(p))
			}()
		}
		for range k {
			<-ready
		}
		time.Sleep(500 * time.Millisecond) // let the long-polls reach the server
		doc := json.RawMessage(`{"stream":{"resolution":"1080p","fps":15},"retention_days":30}`)
		for i := range k {
			pushedMu.Lock()
			pushed[i] = time.Now()
			pushedMu.Unlock()
			if _, err := admin.SetConfig(ctx, *tenant, live[i].DeviceID(), doc); err != nil {
				return err
			}
		}
		wg.Wait()
		fmt.Printf("\n[config]    pushed to %d long-polling devices, %d errors\n", k, fanErr.Load())
		fmt.Printf("            operator PUT -> device applied + reported: %s\n", fanLat.summary())
	}
	return nil
}
