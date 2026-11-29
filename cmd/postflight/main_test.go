package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	verifier "github.com/Cygnux-Labs/Tracekit/contrib/independent-go-verifier"
)

// baoStub is a configurable fake of the Bao surface postflight touches: sys/health,
// the run export, and the trust config.
type baoStub struct {
	sealed     bool
	version    string
	exportCode int    // status for the export endpoint
	tkb        []byte // raw bundle bytes the export serves (base64 + sha256 wrapped)
	breakSHA   bool   // serve a sha256 that does not match the bytes
	trustCode  int
	trust      []byte
}

func (b baoStub) server(t *testing.T) (*http.Client, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sys/health", func(w http.ResponseWriter, r *http.Request) {
		sealed := "false"
		if b.sealed {
			sealed = "true"
		}
		_, _ = w.Write([]byte(`{"initialized":true,"sealed":` + sealed + `,"version":"` + b.version + `"}`))
	})
	mux.HandleFunc("/v1/tracekit/runs/default/run-1/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") == "" {
			t.Error("export fetched without a token")
		}
		code := b.exportCode
		if code == 0 {
			code = 200
		}
		if code != 200 {
			w.WriteHeader(code)
			return
		}
		sum := sha256.Sum256(b.tkb)
		sha := hex.EncodeToString(sum[:])
		if b.breakSHA {
			sha = strings.Repeat("0", 64)
		}
		_, _ = w.Write([]byte(`{"data":{"tkb_base64":"` + base64.StdEncoding.EncodeToString(b.tkb) +
			`","sha256":"` + sha + `"}}`))
	})
	mux.HandleFunc("/v1/tracekit/trust", func(w http.ResponseWriter, r *http.Request) {
		if b.trustCode != 0 && b.trustCode != 200 {
			w.WriteHeader(b.trustCode)
			return
		}
		_, _ = w.Write(b.trust)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.Client(), srv.URL
}

func runPostflight(t *testing.T, b baoStub) (int, string) {
	t.Helper()
	client, addr := b.server(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var out bytes.Buffer
	code := postflight(ctx, client, addr, "tracekit", "default", "run-1", "op-token", nil, &out)
	return code, out.String()
}

// stubVerify swaps the offline verifier for the duration of a test.
func stubVerify(t *testing.T, v verifier.Verification) {
	t.Helper()
	orig := verifyBundle
	verifyBundle = func(bundle, trust []byte) verifier.Verification { return v }
	t.Cleanup(func() { verifyBundle = orig })
}

func TestPostflightHappyPath(t *testing.T) {
	stubVerify(t, verifier.Verification{ExitCode: 0, Integrity: "VERIFIED"})
	code, out := runPostflight(t, baoStub{version: "2.1.0", tkb: []byte("a sound bundle"), trust: []byte(`{"logs":[]}`)})
	if code != 0 {
		t.Fatalf("exit %d, want 0\n%s", code, out)
	}
	if !strings.Contains(out, "All postflight checks passed.") || !strings.Contains(out, "Integrity: VERIFIED") {
		t.Fatalf("missing success output:\n%s", out)
	}
}

func TestPostflightSealedExit1(t *testing.T) {
	stubVerify(t, verifier.Verification{ExitCode: 0, Integrity: "VERIFIED"}) // should never be reached
	code, out := runPostflight(t, baoStub{sealed: true, version: "2.1.0", tkb: []byte("x"), trust: []byte("{}")})
	if code != 1 {
		t.Fatalf("exit %d, want 1 (sealed)\n%s", code, out)
	}
	if !strings.Contains(out, "sealed") {
		t.Fatalf("want a sealed message:\n%s", out)
	}
}

func TestPostflightExportMissingExit2(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusNotFound} {
		stubVerify(t, verifier.Verification{ExitCode: 0, Integrity: "VERIFIED"})
		code, out := runPostflight(t, baoStub{version: "2.1.0", exportCode: status, trust: []byte("{}")})
		if code != 2 {
			t.Fatalf("status %d: exit %d, want 2\n%s", status, code, out)
		}
		if !strings.Contains(out, "export not available") {
			t.Fatalf("status %d: want 'export not available':\n%s", status, out)
		}
	}
}

func TestPostflightSHAMismatchExit2(t *testing.T) {
	stubVerify(t, verifier.Verification{ExitCode: 0, Integrity: "VERIFIED"})
	code, out := runPostflight(t, baoStub{version: "2.1.0", tkb: []byte("bytes"), breakSHA: true, trust: []byte("{}")})
	if code != 2 {
		t.Fatalf("exit %d, want 2 (sha mismatch)\n%s", code, out)
	}
}

// Falsifiability: a bundle the verifier rejects must make postflight fail with exit 3,
// never pass. If the verify result were ignored this test would catch it.
func TestPostflightVerifyFailsExit3(t *testing.T) {
	stubVerify(t, verifier.Verification{
		ExitCode:  1,
		Integrity: "TAMPERED",
		Checks:    []verifier.VerificationCheck{{Check: "signatures", Status: "fail", Detail: "hash does not match the event"}},
	})
	code, out := runPostflight(t, baoStub{version: "2.1.0", tkb: []byte("a tampered bundle"), trust: []byte("{}")})
	if code != 3 {
		t.Fatalf("exit %d, want 3 (verify failed)\n%s", code, out)
	}
	if !strings.Contains(out, "[FAIL] signatures") || !strings.Contains(out, "did not verify") {
		t.Fatalf("want the failing check surfaced:\n%s", out)
	}
}

func TestPostflightHealthUnreachableExit1(t *testing.T) {
	stubVerify(t, verifier.Verification{ExitCode: 0})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var out bytes.Buffer
	code := postflight(ctx, http.DefaultClient, "http://127.0.0.1:1", "tracekit", "default", "run-1", "tok", nil, &out)
	if code != 1 {
		t.Fatalf("exit %d, want 1 against a closed port\n%s", code, out.String())
	}
}
