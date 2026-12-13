// Command fleetctl is the fleetgate operator CLI.
//
// Connection settings come from FLEETCTL_API (default http://127.0.0.1:8080)
// and FLEETCTL_TOKEN (a bearer token from "fleetd token" or your IdP), or the
// -api / -token flags placed before the command.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/client"
	"github.com/ubiiii/fleetgate/internal/tuf"
)

const usageText = `usage: fleetctl [-api URL] [-token TOKEN] <command> <subcommand> [flags]

commands:
  tenant create      -name NAME
  token create       -tenant ID [-ttl 1h] [-ca-out ca.pem]      mint a one-time device enrollment token
  device list        -tenant ID
  device get         -tenant ID -device ID
  device revoke      -tenant ID -device ID
  config set         -tenant ID -device ID -json '{...}'
  config get         -tenant ID -device ID
  tuf init           -repo DIR [-root-keys 3] [-threshold 2]     create offline signing keys + metadata
  tuf publish        -repo DIR                                   upload all signed metadata
  tuf timestamp      -repo DIR                                   re-sign and upload timestamp
  firmware add       -repo DIR -file PATH -version V [-name N]   upload image, sign targets, publish
  rollout create     -tenant ID -target NAME [-stages 10,50,100] [-threshold 0.2] [-min-reports 3]
  rollout get|advance|halt -tenant ID -id ROLLOUT
  rollout list       -tenant ID
  breakglass request -tenant ID -devices A,B -reason TEXT [-duration 30m]
  breakglass list    -tenant ID
  breakglass get|approve|deny|revoke -tenant ID -id GRANT
  audit verify       -tenant ID [-state FILE] [-pubkey HEX]
  audit log          -tenant ID
`

func main() {
	global := flag.NewFlagSet("fleetctl", flag.ExitOnError)
	apiURL := global.String("api", envOr("FLEETCTL_API", "http://127.0.0.1:8080"), "fleetd operator API URL")
	token := global.String("token", os.Getenv("FLEETCTL_TOKEN"), "bearer token")
	global.Usage = func() { fmt.Fprint(os.Stderr, usageText) }
	_ = global.Parse(os.Args[1:])
	args := global.Args()
	if len(args) < 2 {
		global.Usage()
		os.Exit(2)
	}
	c := client.New(*apiURL, *token)
	if err := run(context.Background(), c, args[0], args[1], args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "fleetctl:", err)
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// cmd is a parsed subcommand flag set with helpers for required flags.
type cmd struct {
	fs   *flag.FlagSet
	reqd []string
}

func newCmd(name string) *cmd { return &cmd{fs: flag.NewFlagSet(name, flag.ExitOnError)} }

func (c *cmd) req(name, usage string) *string {
	c.reqd = append(c.reqd, name)
	return c.fs.String(name, "", usage+" (required)")
}

func (c *cmd) parse(args []string) error {
	if err := c.fs.Parse(args); err != nil {
		return err
	}
	for _, n := range c.reqd {
		if c.fs.Lookup(n).Value.String() == "" {
			return fmt.Errorf("-%s is required", n)
		}
	}
	return nil
}

func run(ctx context.Context, c *client.Client, group, sub string, args []string) error {
	switch group + " " + sub {
	case "tenant create":
		f := newCmd("tenant create")
		name := f.req("name", "tenant name")
		if err := f.parse(args); err != nil {
			return err
		}
		t, err := c.CreateTenant(ctx, *name)
		if err != nil {
			return err
		}
		return printJSON(t)

	case "token create":
		f := newCmd("token create")
		tenant := f.req("tenant", "tenant ID")
		ttl := f.fs.Duration("ttl", time.Hour, "token lifetime")
		caOut := f.fs.String("ca-out", "", "also write the CA certificate (for the device) to this file")
		if err := f.parse(args); err != nil {
			return err
		}
		t, err := c.CreateEnrollmentToken(ctx, *tenant, *ttl)
		if err != nil {
			return err
		}
		if *caOut != "" {
			if err := os.WriteFile(*caOut, []byte(t.CACertPEM), 0o644); err != nil {
				return err
			}
		}
		fmt.Println(t.Token)
		fmt.Fprintf(os.Stderr, "one-time token for tenant %s, expires %s (shown once; not stored by fleetd)\n", t.TenantID, t.ExpiresAt.Format(time.RFC3339))
		return nil

	case "device list":
		f := newCmd("device list")
		tenant := f.req("tenant", "tenant ID")
		if err := f.parse(args); err != nil {
			return err
		}
		ds, err := c.ListDevices(ctx, *tenant)
		if err != nil {
			return err
		}
		return printJSON(ds)

	case "device get", "device revoke", "config get":
		f := newCmd(group + " " + sub)
		tenant := f.req("tenant", "tenant ID")
		device := f.req("device", "device ID")
		if err := f.parse(args); err != nil {
			return err
		}
		switch sub {
		case "get":
			if group == "config" {
				v, err := c.GetConfig(ctx, *tenant, *device)
				if err != nil {
					return err
				}
				return printJSON(v)
			}
			d, err := c.GetDevice(ctx, *tenant, *device)
			if err != nil {
				return err
			}
			return printJSON(d)
		default:
			if err := c.RevokeDevice(ctx, *tenant, *device); err != nil {
				return err
			}
			fmt.Println("revoked", *device)
			return nil
		}

	case "config set":
		f := newCmd("config set")
		tenant := f.req("tenant", "tenant ID")
		device := f.req("device", "device ID")
		doc := f.req("json", "desired config JSON object")
		if err := f.parse(args); err != nil {
			return err
		}
		v, err := c.SetConfig(ctx, *tenant, *device, json.RawMessage(*doc))
		if err != nil {
			return err
		}
		return printJSON(v)

	case "tuf init":
		f := newCmd("tuf init")
		dir := f.req("repo", "repository directory")
		nRoot := f.fs.Int("root-keys", 3, "number of root keys")
		threshold := f.fs.Int("threshold", 2, "root signature threshold")
		if err := f.parse(args); err != nil {
			return err
		}
		if _, err := os.Stat(filepath.Join(*dir, "state.json")); err == nil {
			return fmt.Errorf("%s already contains a repository", *dir)
		}
		ks, err := tuf.GenerateKeySet(*nRoot)
		if err != nil {
			return err
		}
		repo, err := tuf.NewRepository(ks, *threshold, time.Now())
		if err != nil {
			return err
		}
		if err := repo.Save(*dir); err != nil {
			return err
		}
		fmt.Printf("created TUF repository in %s: %d root keys (threshold %d), targets/snapshot/timestamp keys\n", *dir, *nRoot, *threshold)
		fmt.Printf("ship %s to devices as their trusted root\n", filepath.Join(*dir, "metadata", "1.root.json"))
		return nil

	case "tuf publish", "tuf timestamp":
		f := newCmd(group + " " + sub)
		dir := f.req("repo", "repository directory")
		if err := f.parse(args); err != nil {
			return err
		}
		repo, err := tuf.LoadRepository(*dir)
		if err != nil {
			return err
		}
		if sub == "timestamp" {
			if err := repo.RefreshTimestamp(time.Now()); err != nil {
				return err
			}
			if err := repo.Save(*dir); err != nil {
				return err
			}
			if err := c.PublishMetadata(ctx, repo.SignedTimestamp); err != nil {
				return err
			}
			fmt.Printf("published timestamp v%d (expires %s)\n", repo.Timestamp.Version, repo.Timestamp.Expires.Format(time.RFC3339))
			return nil
		}
		return publishAll(ctx, c, repo)

	case "firmware add":
		f := newCmd("firmware add")
		dir := f.req("repo", "repository directory")
		file := f.req("file", "firmware image")
		version := f.req("version", "firmware version, e.g. 1.2.0")
		name := f.fs.String("name", "", "target name (default: file base name)")
		if err := f.parse(args); err != nil {
			return err
		}
		if *name == "" {
			*name = filepath.Base(*file)
		}
		data, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		repo, err := tuf.LoadRepository(*dir)
		if err != nil {
			return err
		}
		if err := c.UploadFirmware(ctx, *name, data); err != nil {
			return err
		}
		if err := repo.AddTarget(*name, data, *version, time.Now()); err != nil {
			return err
		}
		if err := repo.Save(*dir); err != nil {
			return err
		}
		fmt.Printf("signed target %s: version %s, %d bytes, sha256 %s\n", *name, *version, len(data), tuf.SHA256Hex(data))
		return publishAll(ctx, c, repo)

	case "rollout create":
		f := newCmd("rollout create")
		tenant := f.req("tenant", "tenant ID")
		target := f.req("target", "target (firmware image) name")
		stages := f.fs.String("stages", "10,50,100", "stage percentages")
		threshold := f.fs.Float64("threshold", 0.2, "halt when a stage's failure rate exceeds this")
		minReports := f.fs.Int("min-reports", 3, "reports needed before the failure rate is trusted")
		if err := f.parse(args); err != nil {
			return err
		}
		var st []int
		for _, s := range strings.Split(*stages, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(s))
			if err != nil {
				return fmt.Errorf("bad stage %q", s)
			}
			st = append(st, n)
		}
		ro, err := c.CreateRollout(ctx, *tenant, api.CreateRolloutRequest{TargetName: *target, Stages: st, FailureThreshold: *threshold, MinReports: *minReports})
		if err != nil {
			return err
		}
		return printJSON(ro)

	case "rollout get", "rollout advance", "rollout halt":
		f := newCmd(group + " " + sub)
		tenant := f.req("tenant", "tenant ID")
		id := f.req("id", "rollout ID")
		if err := f.parse(args); err != nil {
			return err
		}
		var ro api.RolloutView
		var err error
		if sub == "get" {
			ro, err = c.GetRollout(ctx, *tenant, *id)
		} else {
			ro, err = c.RolloutOp(ctx, *tenant, *id, sub)
		}
		if err != nil {
			return err
		}
		return printJSON(ro)

	case "rollout list":
		f := newCmd("rollout list")
		tenant := f.req("tenant", "tenant ID")
		if err := f.parse(args); err != nil {
			return err
		}
		ros, err := c.ListRollouts(ctx, *tenant)
		if err != nil {
			return err
		}
		return printJSON(ros)

	case "breakglass request":
		f := newCmd("breakglass request")
		tenant := f.req("tenant", "tenant ID")
		devices := f.req("devices", "comma-separated device IDs")
		reason := f.req("reason", "justification (ticket number etc.)")
		dur := f.fs.Duration("duration", 30*time.Minute, "access duration after approval (max 1h)")
		if err := f.parse(args); err != nil {
			return err
		}
		g, err := c.RequestBreakGlass(ctx, *tenant, api.BreakGlassRequest{DeviceIDs: strings.Split(*devices, ","), Reason: *reason, DurationSeconds: int(dur.Seconds())})
		if err != nil {
			return err
		}
		return printJSON(g)

	case "breakglass list":
		f := newCmd("breakglass list")
		tenant := f.req("tenant", "tenant ID")
		if err := f.parse(args); err != nil {
			return err
		}
		gs, err := c.ListBreakGlass(ctx, *tenant)
		if err != nil {
			return err
		}
		return printJSON(gs)

	case "breakglass get", "breakglass approve", "breakglass deny", "breakglass revoke":
		f := newCmd(group + " " + sub)
		tenant := f.req("tenant", "tenant ID")
		id := f.req("id", "grant ID")
		if err := f.parse(args); err != nil {
			return err
		}
		var g api.GrantView
		var err error
		if sub == "get" {
			g, err = c.GetBreakGlass(ctx, *tenant, *id)
		} else {
			g, err = c.DecideBreakGlass(ctx, *tenant, *id, sub)
		}
		if err != nil {
			return err
		}
		return printJSON(g)

	case "audit verify":
		return auditVerify(ctx, c, args)

	case "audit log":
		f := newCmd("audit log")
		tenant := f.req("tenant", "tenant ID")
		if err := f.parse(args); err != nil {
			return err
		}
		for start := int64(0); ; {
			es, err := c.AuditEntries(ctx, *tenant, start, start+1000)
			if err != nil {
				return err
			}
			if len(es) == 0 {
				return nil
			}
			for _, e := range es {
				fmt.Printf("%d\t%s\n", e.Index, e.Data)
			}
			start = es[len(es)-1].Index + 1
		}
	}
	return fmt.Errorf("unknown command %q %q (run fleetctl -h)", group, sub)
}

func publishAll(ctx context.Context, c *client.Client, repo *tuf.Repository) error {
	// Roots first (all versions; fleetd ignores ones it already has), then
	// targets, snapshot, timestamp - so a device never sees a timestamp
	// pointing at metadata that is not uploaded yet.
	for v := int64(1); v <= repo.Root.Version; v++ {
		if err := c.PublishMetadata(ctx, repo.SignedRoots[v]); err != nil && client.StatusOf(err) != 409 {
			return fmt.Errorf("root v%d: %w", v, err)
		}
	}
	for _, m := range []struct {
		name string
		b    []byte
		v    int64
	}{{"targets", repo.SignedTargets, repo.Targets.Version}, {"snapshot", repo.SignedSnapshot, repo.Snapshot.Version}, {"timestamp", repo.SignedTimestamp, repo.Timestamp.Version}} {
		if err := c.PublishMetadata(ctx, m.b); err != nil && client.StatusOf(err) != 409 {
			return fmt.Errorf("%s v%d: %w", m.name, m.v, err)
		}
	}
	fmt.Printf("published root v%d, targets v%d, snapshot v%d, timestamp v%d\n",
		repo.Root.Version, repo.Targets.Version, repo.Snapshot.Version, repo.Timestamp.Version)
	return nil
}

// auditState is what a customer keeps between verifications: the pinned
// checkpoint key and the last checkpoint they verified.
type auditState struct {
	PublicKey  string            `json:"public_key"`
	Checkpoint *audit.Checkpoint `json:"checkpoint,omitempty"`
}

func auditVerify(ctx context.Context, c *client.Client, args []string) error {
	f := newCmd("audit verify")
	tenant := f.req("tenant", "tenant ID")
	stateFile := f.fs.String("state", "", "file to load/save the last verified checkpoint (enables consistency checks)")
	pubHex := f.fs.String("pubkey", "", "expected checkpoint public key (hex); default: pinned in -state, else fetched (trust on first use)")
	show := f.fs.Int("show", 0, "print the last N entries")
	if err := f.parse(args); err != nil {
		return err
	}
	var st auditState
	if *stateFile != "" {
		if b, err := os.ReadFile(*stateFile); err == nil {
			if err := json.Unmarshal(b, &st); err != nil {
				return fmt.Errorf("state file: %w", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var pub ed25519.PublicKey
	switch {
	case *pubHex != "":
		b, err := hex.DecodeString(*pubHex)
		if err != nil {
			return err
		}
		pub = b
	case st.PublicKey != "":
		b, err := hex.DecodeString(st.PublicKey)
		if err != nil {
			return err
		}
		pub = b
	default:
		k, err := c.AuditPublicKey(ctx)
		if err != nil {
			return err
		}
		pub = k
		fmt.Printf("WARNING: trusting checkpoint key %s on first use; pin it with -pubkey or -state\n", hex.EncodeToString(pub))
	}
	if st.PublicKey != "" && st.PublicKey != hex.EncodeToString(pub) {
		return errors.New("checkpoint key differs from the key pinned in the state file")
	}

	res, err := c.VerifyAudit(ctx, *tenant, pub, st.Checkpoint)
	if err != nil {
		return fmt.Errorf("VERIFICATION FAILED: %w", err)
	}
	cp := res.Checkpoint
	fmt.Printf("OK  signed checkpoint: tenant=%s size=%d root=%s time=%s\n", cp.TenantID, cp.Size, hex.EncodeToString(cp.RootHash), cp.Timestamp.Format(time.RFC3339))
	fmt.Printf("OK  all %d entries hash to the signed root\n", len(res.Entries))
	if st.Checkpoint != nil {
		fmt.Printf("OK  log is an append-only extension of the saved checkpoint (size %d -> %d)\n", st.Checkpoint.Size, cp.Size)
	}
	counts := map[string]int{}
	var actions []string
	for _, e := range res.Entries {
		if counts[e.Action] == 0 {
			actions = append(actions, e.Action)
		}
		counts[e.Action]++
	}
	sort.Strings(actions)
	for _, a := range actions {
		fmt.Printf("    %-26s %d\n", a, counts[a])
	}
	for i := max(0, len(res.Entries)-*show); i < len(res.Entries); i++ {
		e := res.Entries[i]
		fmt.Printf("    #%d %s %s (%s) %s %s\n", i, e.Time.Format(time.RFC3339), e.Actor, e.ActorRole, e.Action, e.Resource)
	}
	if *stateFile != "" {
		st.PublicKey = hex.EncodeToString(pub)
		st.Checkpoint = &cp
		b, _ := json.MarshalIndent(st, "", "  ")
		if err := os.WriteFile(*stateFile, b, 0o600); err != nil {
			return err
		}
	}
	return nil
}
