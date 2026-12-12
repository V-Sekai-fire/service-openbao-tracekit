// Package baoclient builds the HTTP client both the preflight and postflight
// commands use to reach OpenBao, and a sys/health probe. It is the one place the
// BAO_* environment contract lives, so the two commands cannot drift apart.
package baoclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// Health is the subset of sys/health the checks read.
type Health struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Version     string `json:"version"`
}

// New builds an HTTP client from the BAO_* environment: BAO_SKIP_VERIFY,
// BAO_CACERT, BAO_CLIENT_CERT, BAO_CLIENT_KEY and BAO_TLS_SERVER_NAME.
func New() (*http.Client, error) {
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
		Timeout:   60 * time.Second,
	}, nil
}

// CheckHealth reads addr+/v1/sys/health. sys/health returns 200 for healthy and
// 429/472/473/501/503 for various states; the body is parsed regardless.
func CheckHealth(ctx context.Context, client *http.Client, addr string) (*Health, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr+"/v1/sys/health", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", addr, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	var h Health
	if err := json.Unmarshal(body, &h); err != nil {
		return nil, fmt.Errorf("parsing health response: %w", err)
	}
	return &h, nil
}
