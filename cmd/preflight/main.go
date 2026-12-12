// Command preflight checks that OpenBao is reachable and the github secrets
// engine is mounted before the tracekit service starts. It is a thin set of
// OpenBao-specific checks wired into the generic preflight runner in
// github.com/V-Sekai-fire/flightcheck.
//
// Usage:
//
//	preflight [--timeout=30s] [--org=V-Sekai-fire] [--skip-mint]
//
// Environment:
//
//	BAO_ADDR           OpenBao address (default https://127.0.0.1:8200)
//	BAO_SKIP_VERIFY    Skip TLS verification (default false)
//	BAO_CLIENT_CERT    Client certificate for mTLS
//	BAO_CLIENT_KEY     Client key for mTLS
//	BAO_CACERT         CA certificate
//	BAO_TOKEN          Auth token (optional; uses cert auth if not set)
//
// Exit codes (from flightcheck):
//
//	0  All checks passed
//	1  OpenBao unreachable or sealed
//	2  GitHub secrets engine not mounted
//	3  GitHub token mint failed
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/V-Sekai-fire/flightcheck"
	"github.com/V-Sekai-fire/service-openbao-tracekit/internal/baoclient"
)

type tokenResponse struct {
	Data struct {
		Token string `json:"token"`
	} `json:"data"`
}

func main() {
	timeout := flag.Duration("timeout", 30*time.Second, "timeout for all checks")
	org := flag.String("org", "V-Sekai-fire", "GitHub org to test token mint")
	skipMint := flag.Bool("skip-mint", false, "skip the token mint test (faster)")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	addr := os.Getenv("BAO_ADDR")
	if addr == "" {
		addr = "https://127.0.0.1:8200"
	}
	addr = strings.TrimSuffix(addr, "/")

	client, err := baoclient.New()
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight: failed to create HTTP client: %v\n", err)
		os.Exit(1)
	}

	// token is filled by the health/auth check and read by the later checks.
	var token string

	checks := []flightcheck.Check{{
		Name: "OpenBao health",
		Run: func(ctx context.Context) flightcheck.Result {
			health, err := baoclient.CheckHealth(ctx, client, addr)
			if err != nil {
				return flightcheck.Down("%v", err)
			}
			if health.Sealed {
				return flightcheck.Down("OpenBao is sealed")
			}
			if !health.Initialized {
				return flightcheck.Down("OpenBao is not initialized")
			}
			token = os.Getenv("BAO_TOKEN")
			if token == "" {
				if token, err = certLogin(ctx, client, addr); err != nil {
					return flightcheck.Down("certificate login: %v", err)
				}
			}
			return flightcheck.Pass("version " + health.Version)
		},
	}, {
		Name: "github secrets engine",
		Run: func(ctx context.Context) flightcheck.Result {
			mounted, err := checkGitHubEngine(ctx, client, addr, token)
			if err != nil {
				return flightcheck.Missing("%v", err)
			}
			if !mounted {
				return flightcheck.Missing("github secrets engine not mounted\n" +
					"  To mount it:\n" +
					"    bao secrets enable -path=github github\n" +
					"    bao write github/config app_id=<APP_ID> private_key=@<PEM_FILE>")
			}
			return flightcheck.Pass("")
		},
	}}

	if !*skipMint {
		checks = append(checks, flightcheck.Check{
			Name: "token mint for " + *org,
			Run: func(ctx context.Context) flightcheck.Result {
				tok, err := testMint(ctx, client, addr, token, *org)
				if err != nil {
					return flightcheck.Failed("%v", err)
				}
				// Don't print the actual token, just confirm it looks valid.
				if !looksLikeInstallationToken(tok) {
					return flightcheck.Failed("token doesn't look like a GitHub installation token")
				}
				return flightcheck.Pass(fmt.Sprintf("got %d-char ghs_ token", len(tok)))
			},
		})
	}

	os.Exit(flightcheck.Run(ctx, os.Stdout, "preflight", checks...))
}

// looksLikeInstallationToken reports whether s has the shape of a GitHub App
// installation token (a "ghs_" prefix and a plausible length). It never logs the
// token itself. Callers treat a false result as a failed mint.
func looksLikeInstallationToken(s string) bool {
	return len(s) >= 40 && strings.HasPrefix(s, "ghs_")
}

func certLogin(ctx context.Context, client *http.Client, addr string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", addr+"/v1/auth/cert/login", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cert login: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("cert login failed (%d): %s", resp.StatusCode, string(body))
	}

	var result struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("parsing login response: %w", err)
	}
	if result.Auth.ClientToken == "" {
		return "", fmt.Errorf("no token in login response")
	}
	return result.Auth.ClientToken, nil
}

func checkGitHubEngine(ctx context.Context, client *http.Client, addr, token string) (bool, error) {
	// Try to read the github config - if it succeeds or returns 403 (permission denied),
	// the engine is mounted. If it returns 404, the engine is not mounted.
	req, err := http.NewRequestWithContext(ctx, "GET", addr+"/v1/github/config", nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("X-Vault-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("checking github engine: %w", err)
	}
	defer resp.Body.Close()

	// 200 = engine exists and readable
	// 403 = engine exists but no permission to read config (still good)
	// 404 = engine not mounted
	if resp.StatusCode == 200 || resp.StatusCode == 403 {
		return true, nil
	}
	if resp.StatusCode == 404 {
		return false, nil
	}

	body, _ := io.ReadAll(resp.Body)
	return false, fmt.Errorf("unexpected response (%d): %s", resp.StatusCode, string(body))
}

func testMint(ctx context.Context, client *http.Client, addr, token, org string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr+"/v1/github/token?org_name="+org, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", token)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("minting token: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("mint failed (%d): %s", resp.StatusCode, string(body))
	}

	var result tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("parsing token response: %w", err)
	}
	return result.Data.Token, nil
}
