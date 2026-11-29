package baoclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func testCtx(t *testing.T) context.Context {
	t.Helper()
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestCheckHealth(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantErr    bool
		wantSealed bool
		wantInit   bool
		wantVer    string
	}{
		{"healthy", `{"initialized":true,"sealed":false,"version":"2.1.0"}`, false, false, true, "2.1.0"},
		{"sealed", `{"initialized":true,"sealed":true,"version":"2.1.0"}`, false, true, true, "2.1.0"},
		{"uninitialized", `{"initialized":false,"sealed":true,"version":"2.1.0"}`, false, true, false, "2.1.0"},
		{"garbage", `not json`, true, false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/sys/health" {
					t.Errorf("unexpected path %s", r.URL.Path)
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			h, err := CheckHealth(testCtx(t), srv.Client(), srv.URL)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error for %q, got none", tc.name)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if h.Sealed != tc.wantSealed || h.Initialized != tc.wantInit || h.Version != tc.wantVer {
				t.Fatalf("got %+v, want sealed=%v init=%v ver=%q", h, tc.wantSealed, tc.wantInit, tc.wantVer)
			}
		})
	}

	// Falsifiability: a dead address must surface a connection error.
	t.Run("unreachable", func(t *testing.T) {
		if _, err := CheckHealth(testCtx(t), http.DefaultClient, "http://127.0.0.1:1"); err == nil {
			t.Fatal("want connection error against a closed port, got nil")
		}
	})
}

func TestNew(t *testing.T) {
	t.Run("skip verify", func(t *testing.T) {
		t.Setenv("BAO_SKIP_VERIFY", "true")
		c, err := New()
		if err != nil {
			t.Fatal(err)
		}
		tr, ok := c.Transport.(*http.Transport)
		if !ok || !tr.TLSClientConfig.InsecureSkipVerify {
			t.Fatal("BAO_SKIP_VERIFY=true did not set InsecureSkipVerify")
		}
	})
	t.Run("default verifies", func(t *testing.T) {
		os.Unsetenv("BAO_SKIP_VERIFY")
		c, err := New()
		if err != nil {
			t.Fatal(err)
		}
		if c.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
			t.Fatal("verification disabled without BAO_SKIP_VERIFY")
		}
	})
	t.Run("bad CA file", func(t *testing.T) {
		t.Setenv("BAO_CACERT", "/no/such/ca.pem")
		if _, err := New(); err == nil {
			t.Fatal("want error for an unreadable CA file, got nil")
		}
	})
}
