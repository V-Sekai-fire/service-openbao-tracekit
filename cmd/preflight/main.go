// Command preflight checks that OpenBao is reachable and the github secrets
// engine is mounted before the tracekit service starts.
//
// Usage:
//
//	preflight [--timeout=30s]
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
// Exit codes:
//
//	0  All checks passed
//	1  OpenBao unreachable or sealed
//	2  GitHub secrets engine not mounted
//	3  GitHub token mint failed
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type healthResponse struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Version     string `json:"version"`
}

type mountsResponse struct {
	Data map[string]struct {
		Type string `json:"type"`
	} `json:"data"`
}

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

	client, err := makeClient()
	if err != nil {
		fmt.Fprintf(os.Stderr, "preflight: failed to create HTTP client: %v\n", err)
		os.Exit(1)
	}

	// Check 1: OpenBao health
	fmt.Print("Checking OpenBao health... ")
	health, err := checkHealth(ctx, client, addr)
	if err != nil {
		fmt.Printf("FAIL\n  %v\n", err)
		os.Exit(1)
	}
	if health.Sealed {
		fmt.Printf("FAIL\n  OpenBao is sealed\n")
		os.Exit(1)
	}
	if !health.Initialized {
		fmt.Printf("FAIL\n  OpenBao is not initialized\n")
		os.Exit(1)
	}
	fmt.Printf("OK (version %s)\n", health.Version)

	// Get token for authenticated calls
	token := os.Getenv("BAO_TOKEN")
	if token == "" {
		fmt.Print("Authenticating with certificate... ")
		token, err = certLogin(ctx, client, addr)
		if err != nil {
			fmt.Printf("FAIL\n  %v\n", err)
			os.Exit(1)
		}
		fmt.Println("OK")
	}

	// Check 2: GitHub secrets engine mounted
	fmt.Print("Checking github secrets engine... ")
	mounted, err := checkGitHubEngine(ctx, client, addr, token)
	if err != nil {
		fmt.Printf("FAIL\n  %v\n", err)
		os.Exit(2)
	}
	if !mounted {
		fmt.Printf("FAIL\n  github secrets engine not mounted\n")
		fmt.Println("\n  To mount it:")
		fmt.Println("    bao secrets enable -path=github github")
		fmt.Println("    bao write github/config app_id=<APP_ID> private_key=@<PEM_FILE>")
		os.Exit(2)
	}
	fmt.Println("OK")

	// Check 3: Token mint works (optional)
	if !*skipMint {
		fmt.Printf("Testing token mint for %s... ", *org)
		mintedToken, err := testMint(ctx, client, addr, token, *org)
		if err != nil {
			fmt.Printf("FAIL\n  %v\n", err)
			os.Exit(3)
		}
		// Don't print the actual token, just confirm it looks valid
		if len(mintedToken) < 40 || !strings.HasPrefix(mintedToken, "ghs_") {
			fmt.Printf("FAIL\n  token doesn't look like a GitHub installation token\n")
			os.Exit(3)
		}
		fmt.Printf("OK (got %d-char ghs_ token)\n", len(mintedToken))
	}

	fmt.Println("\nAll preflight checks passed.")
}

func makeClient() (*http.Client, error) {
	tlsConfig := &tls.Config{}

	if os.Getenv("BAO_SKIP_VERIFY") == "1" || os.Getenv("BAO_SKIP_VERIFY") == "true" {
		tlsConfig.InsecureSkipVerify = true
	}

	if caFile := os.Getenv("BAO_CACERT"); caFile != "" {
		caCert, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caCert) {
			return nil, fmt.Errorf("failed to parse CA cert")
		}
		tlsConfig.RootCAs = pool
	}

	certFile := os.Getenv("BAO_CLIENT_CERT")
	keyFile := os.Getenv("BAO_CLIENT_KEY")
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("loading client cert: %w", err)
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if name := os.Getenv("BAO_TLS_SERVER_NAME"); name != "" {
		tlsConfig.ServerName = name
	}

	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:   30 * time.Second,
	}, nil
}

func checkHealth(ctx context.Context, client *http.Client, addr string) (*healthResponse, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr+"/v1/sys/health", nil)
	if err != nil {
		return nil, err
	}
	// sys/health returns 200 for healthy, 429/472/473/501/503 for various states
	// We accept any response and parse the JSON
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", addr, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}

	var health healthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		return nil, fmt.Errorf("parsing health response: %w", err)
	}
	return &health, nil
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
