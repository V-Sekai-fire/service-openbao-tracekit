// Command postflight verifies that a finished tracekit run ended provably sound.
//
// Where preflight answers "can the service start?", postflight answers the mirror
// question "did this run finish clean?": the engine is reachable and unsealed, the
// run's .tkb export is fetchable, its bytes match the sha256 Bao sent, and the
// upstream independent Go verifier accepts the bundle against the trust config. The
// checks are wired into the generic runner in github.com/V-Sekai-fire/flightcheck.
//
// It reads nothing it should not: it never prints the bundle's payload, only the
// verifier's per-check status. Run it with an operator token after a run is closed.
//
// Usage:
//
//	BAO_TOKEN=<operator token> postflight --run <id> [--tenant default] [--mount tracekit] [--trust trust.json] [--timeout 60s]
//
// Environment: same BAO_* variables as preflight.
//
// Exit codes (from flightcheck):
//
//	0  run verified sound
//	1  OpenBao unreachable or sealed
//	2  export not available (run not closed, not found, or token lacks read)
//	3  bundle failed offline verification
package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	verifier "github.com/Cygnux-Labs/Tracekit/contrib/independent-go-verifier"

	"github.com/V-Sekai-fire/flightcheck"
	"github.com/V-Sekai-fire/service-openbao-tracekit/internal/baoclient"
)

// verifyBundle is the offline verification step, a package var so tests can inject a
// stub and exercise postflight's decision without a real signed bundle.
var verifyBundle = verifier.VerifyBundle

func main() {
	timeout := flag.Duration("timeout", 60*time.Second, "timeout for all checks")
	runID := flag.String("run", "", "run id to verify (required)")
	tenant := flag.String("tenant", "default", "tenant of the run")
	mount := flag.String("mount", "tracekit", "engine mount path")
	trustFile := flag.String("trust", "", "pinned trust.json; default: read from Bao")
	flag.Parse()

	if *runID == "" {
		fmt.Fprintln(os.Stderr, "postflight: --run is required")
		os.Exit(2)
	}
	token := os.Getenv("BAO_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "postflight: BAO_TOKEN is required (an operator token that may read the export)")
		os.Exit(2)
	}

	addr := os.Getenv("BAO_ADDR")
	if addr == "" {
		addr = "https://127.0.0.1:8200"
	}
	addr = strings.TrimSuffix(addr, "/")

	client, err := baoclient.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "postflight: failed to create HTTP client: %v\n", err)
		os.Exit(1)
	}

	var trust []byte
	if *trustFile != "" {
		if trust, err = os.ReadFile(*trustFile); err != nil {
			fmt.Fprintf(os.Stderr, "postflight: trust file: %v\n", err)
			os.Exit(2)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	os.Exit(postflight(ctx, client, addr, *mount, *tenant, *runID, token, trust, os.Stdout))
}

// postflight builds the checks and runs them through flightcheck. trust may be nil,
// in which case the trust config is read from Bao. out receives per-check progress.
func postflight(ctx context.Context, client *http.Client, addr, mount, tenant, runID, token string, trust []byte, out io.Writer) int {
	base := addr + "/v1/" + mount
	var tkb []byte // filled by the export check, read by the verify check

	return flightcheck.Run(ctx, out, "postflight",
		flightcheck.Check{
			Name: "OpenBao health",
			Run: func(ctx context.Context) flightcheck.Result {
				health, err := baoclient.CheckHealth(ctx, client, addr)
				if err != nil {
					return flightcheck.Down("%v", err)
				}
				if health.Sealed {
					return flightcheck.Down("OpenBao is sealed")
				}
				return flightcheck.Pass("version " + health.Version)
			},
		},
		flightcheck.Check{
			Name: "export for run " + runID,
			Run: func(ctx context.Context) flightcheck.Result {
				exportPath := base + "/runs/" + url.PathEscape(tenant) + "/" + url.PathEscape(runID) + "/export"
				b, status, err := fetchExport(ctx, client, exportPath, token)
				if err != nil {
					// 403/404 mean the run is not available to this caller or not
					// closed yet, not that Bao is down.
					if status == http.StatusForbidden || status == http.StatusNotFound {
						return flightcheck.Missing("export not available (status %d): run not closed, not found, or token lacks read", status)
					}
					return flightcheck.Missing("%v", err)
				}
				tkb = b
				return flightcheck.Pass(fmt.Sprintf("%d bytes, sha256 matched", len(tkb)))
			},
		},
		flightcheck.Check{
			Name: "offline verification",
			Run: func(ctx context.Context) flightcheck.Result {
				if trust == nil {
					t, _, err := fetchTrust(ctx, client, base+"/trust", token)
					if err != nil {
						return flightcheck.Missing("reading trust config from Bao: %v", err)
					}
					trust = t
				}
				res := verifyBundle(tkb, trust)
				var b strings.Builder
				for _, ck := range res.Checks {
					fmt.Fprintf(&b, "\n  [%s] %s %s", strings.ToUpper(ck.Status), ck.Check, ck.Detail)
				}
				if res.Detail != "" {
					fmt.Fprintf(&b, "\n  %s", res.Detail)
				}
				if res.ExitCode != 0 {
					return flightcheck.Failed("the run's bundle did not verify.%s\n  Integrity: %s", b.String(), res.Integrity)
				}
				return flightcheck.Pass("Integrity: " + res.Integrity)
			},
		},
	)
}

func fetchExport(ctx context.Context, client *http.Client, u, token string) ([]byte, int, error) {
	body, status, err := get(ctx, client, u, token)
	if err != nil {
		return nil, status, err
	}
	if status != http.StatusOK {
		return nil, status, fmt.Errorf("export: status %d: %.200s", status, body)
	}
	var env struct {
		Data struct {
			TKB    string `json:"tkb_base64"`
			SHA256 string `json:"sha256"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, status, fmt.Errorf("export reply is not JSON: %w", err)
	}
	tkb, err := base64.StdEncoding.DecodeString(env.Data.TKB)
	if err != nil || len(tkb) == 0 {
		return nil, status, fmt.Errorf("export bytes: %v", err)
	}
	if sum := sha256.Sum256(tkb); hex.EncodeToString(sum[:]) != env.Data.SHA256 {
		return nil, status, fmt.Errorf("the bundle does not match the sha256 Bao sent")
	}
	return tkb, status, nil
}

func fetchTrust(ctx context.Context, client *http.Client, u, token string) ([]byte, int, error) {
	body, status, err := get(ctx, client, u, token)
	if err != nil {
		return nil, status, err
	}
	if status != http.StatusOK {
		return nil, status, fmt.Errorf("trust: status %d", status)
	}
	return body, status, nil
}

func get(ctx context.Context, client *http.Client, u, token string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
	return b, resp.StatusCode, err
}
