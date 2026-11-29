package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newServer returns a client and address pointing at an httptest server whose handler
// is h. Preflight speaks plain HTTP here; TLS plumbing is covered in internal/baoclient.
func newServer(t *testing.T, h http.HandlerFunc) (*http.Client, string) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.Client(), srv.URL
}

func ctx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestCertLogin(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" || r.URL.Path != "/v1/auth/cert/login" {
				t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"auth":{"client_token":"s.abc123"}}`))
		})
		tok, err := certLogin(ctx(t), client, addr)
		if err != nil || tok != "s.abc123" {
			t.Fatalf("got (%q, %v), want (s.abc123, nil)", tok, err)
		}
	})
	t.Run("denied", func(t *testing.T) {
		client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["permission denied"]}`))
		})
		if _, err := certLogin(ctx(t), client, addr); err == nil {
			t.Fatal("want error on 403, got nil")
		}
	})
	t.Run("empty token", func(t *testing.T) {
		client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"auth":{"client_token":""}}`))
		})
		if _, err := certLogin(ctx(t), client, addr); err == nil {
			t.Fatal("want error on empty token, got nil")
		}
	})
}

func TestCheckGitHubEngine(t *testing.T) {
	cases := []struct {
		status      int
		wantMounted bool
		wantErr     bool
	}{
		{http.StatusOK, true, false},        // readable
		{http.StatusForbidden, true, false}, // mounted but no read cap: still mounted
		{http.StatusNotFound, false, false}, // not mounted
		{http.StatusInternalServerError, false, true},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Vault-Token") != "tok" {
					t.Errorf("token header not forwarded: %q", r.Header.Get("X-Vault-Token"))
				}
				if r.URL.Path != "/v1/github/config" {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				w.WriteHeader(tc.status)
			})
			mounted, err := checkGitHubEngine(ctx(t), client, addr, "tok")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("status %d: want error", tc.status)
				}
				return
			}
			if err != nil {
				t.Fatalf("status %d: unexpected error %v", tc.status, err)
			}
			if mounted != tc.wantMounted {
				t.Fatalf("status %d: mounted=%v, want %v", tc.status, mounted, tc.wantMounted)
			}
		})
	}
}

func TestTestMint(t *testing.T) {
	t.Run("ok", func(t *testing.T) {
		client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("org_name"); got != "V-Sekai-fire" {
				t.Errorf("org_name=%q", got)
			}
			_, _ = w.Write([]byte(`{"data":{"token":"ghs_` + strings.Repeat("x", 40) + `"}}`))
		})
		tok, err := testMint(ctx(t), client, addr, "tok", "V-Sekai-fire")
		if err != nil || !looksLikeInstallationToken(tok) {
			t.Fatalf("got (%q, %v), want a ghs_ token and nil error", tok, err)
		}
	})
	t.Run("denied", func(t *testing.T) {
		client, addr := newServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errors":["denied"]}`))
		})
		if _, err := testMint(ctx(t), client, addr, "tok", "org"); err == nil {
			t.Fatal("want error on 403, got nil")
		}
	})
}

func TestLooksLikeInstallationToken(t *testing.T) {
	good := "ghs_" + strings.Repeat("a", 40)
	cases := []struct {
		in   string
		want bool
	}{
		{good, true},
		{"ghs_short", false},                      // right prefix, too short
		{strings.Repeat("a", 44), false},          // long enough, wrong prefix
		{"ghp_" + strings.Repeat("a", 40), false}, // a PAT, not an installation token
		{"", false},
	}
	for _, tc := range cases {
		if got := looksLikeInstallationToken(tc.in); got != tc.want {
			t.Errorf("looksLikeInstallationToken(%.8q...) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
