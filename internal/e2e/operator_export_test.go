package e2e

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/V-Sekai-fire/service-openbao-tracekit/internal/bundle"
	"github.com/V-Sekai-fire/service-openbao-tracekit/internal/checkpoint"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// get reads a path with a token and returns the raw body, for the zip the JSON helper cannot hold.
func (s *srv) get(t *testing.T, path, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest("GET", s.base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := s.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// rewriteZip returns a copy of a .tkb with fn applied to each file's bytes. The manifest hash of any
// changed file is recomputed, so only the signed chain can reject the edit.
func rewriteZip(t *testing.T, raw []byte, fn func(name string, data []byte) []byte) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	names, files := []string{}, map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		names = append(names, f.Name)
		files[f.Name] = b
	}
	hashes := map[string]string{}
	for _, n := range names {
		if n == "manifest.json" {
			continue
		}
		if nb := fn(n, files[n]); !bytes.Equal(nb, files[n]) {
			files[n] = nb
			sum := sha256.Sum256(nb)
			hashes[n] = hex.EncodeToString(sum[:])
		}
	}
	if len(hashes) == 0 {
		t.Fatal("the tamper changed no file")
	}
	var m map[string]any
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	for n, h := range hashes {
		m["files"].(map[string]any)[n] = h
	}
	files["manifest.json"], _ = json.Marshal(m)
	var fs []bundle.File
	for _, n := range names {
		fs = append(fs, bundle.File{Name: n, Data: files[n]})
	}
	out, err := bundle.Write(fs) // the strict writer upstream accepts: no data descriptors
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An operator, not the agent, pulls a closed run's .tkb and the trust config over real Bao, and the
// upstream verifier accepts the bundle against that trust config. A copy with one edited record fails.
func TestOperatorExportOverBao(t *testing.T) {
	ref := refDir(t)
	py := os.Getenv("TRACEKIT_PYTHON")
	if py == "" {
		t.Skip("TRACEKIT_PYTHON is needed: the upstream verifier is not run")
	}
	s := start(t)
	if st, m := s.do(t, "PUT", "/v1/sys/policies/acl/operator", rootToken, map[string]any{"policy": `
path "tracekit/trust" { capabilities = ["read"] }
path "tracekit/runs/+/+/export" { capabilities = ["read"] }`}); st >= 300 {
		t.Fatalf("operator policy: %d %v", st, m)
	}
	st, m := s.do(t, "POST", "/v1/auth/token/create", rootToken, map[string]any{
		"policies": []string{"operator"}, "no_default_policy": true})
	auth, _ := m["auth"].(map[string]any)
	op, _ := auth["client_token"].(string)
	if st >= 300 || op == "" {
		t.Fatalf("operator token: %d %v", st, m)
	}

	agent, _ := s.login(t, "alice")
	if st, m := s.do(t, "POST", "/v1/tracekit/policy", rootToken, map[string]any{"allow": []string{"bash"}}); st >= 300 {
		t.Fatalf("allow list: %d %v", st, m)
	}
	reg := register(t, s, agent, "op-1", "")
	runID, runTok := reg["run_id"].(string), reg["run_token"].(string)
	if d := decide(t, s, agent, "op-2", runID, runTok, "c1"); code(d) != "" {
		t.Fatalf("decide: %v", d)
	}
	cl := s.rpc(t, agent, `{"method":"close_run","request_id":"op-3","run_id":"`+runID+`","run_token":"`+runTok+`","reason":"done"}`)
	if code(cl) != "" {
		t.Fatalf("close_run: %v", cl)
	}

	path := "/v1/tracekit/runs/default/" + runID + "/export"
	// The agent may not read its own bundle; the operator may.
	if st, _ := s.get(t, path, agent); st != 403 {
		t.Errorf("agent read export: %d, want 403", st)
	}
	st, body := s.get(t, path, op)
	if st != 200 {
		t.Fatalf("operator export: %d %s", st, body)
	}
	var env struct {
		Data struct {
			TKB    string `json:"tkb_base64"`
			SHA256 string `json:"sha256"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("export reply is not JSON: %v", err)
	}
	zipped, err := base64.StdEncoding.DecodeString(env.Data.TKB)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(zipped); hex.EncodeToString(sum[:]) != env.Data.SHA256 {
		t.Fatal("the bundle does not match the sha256 the engine sent")
	}
	st, trustBody := s.get(t, "/v1/tracekit/trust", op)
	if st != 200 {
		t.Fatalf("operator trust: %d %s", st, trustBody)
	}

	dir := t.TempDir()
	trust := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trust, trustBody, 0o600); err != nil {
		t.Fatal(err)
	}
	verify := func(name string, b []byte) (string, int) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(py, "-m", "tracekit", "verify", p, "--trust", trust)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "PYTHONPATH=" + ref, "PYTHONDONTWRITEBYTECODE=1"}
		out, err := cmd.CombinedOutput()
		rc := 0
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(out), rc
	}
	if out, rc := verify("clean.tkb", zipped); rc != 0 || !strings.Contains(out, "Integrity: VERIFIED.") {
		t.Fatalf("operator's export rejected (rc %d):\n%s", rc, out)
	}

	bad := rewriteZip(t, zipped, func(name string, data []byte) []byte {
		if strings.HasPrefix(name, "runs/") {
			return bytes.Replace(data, []byte(`"run_id":"`+runID+`"`), []byte(`"run_id":"`+runID+`X"`), 1)
		}
		return data
	})
	out, rc := verify("tampered.tkb", bad)
	if rc == 0 || !strings.Contains(out, "[FAIL] signatures") || !strings.Contains(out, "hash does not match the event") {
		t.Fatalf("tampered copy not rejected (rc %d):\n%s", rc, out)
	}

	// The same fetch as one command: verifies, and saves only a bundle that verified.
	cli := filepath.Join(dir, "tkbao-fetch")
	if b, err := exec.Command("go", "build", "-o", cli, "../../cmd/tkbao-fetch").CombinedOutput(); err != nil {
		t.Fatalf("build tkbao-fetch: %v\n%s", err, b)
	}
	fetch := func(out string, extra ...string) (string, int) {
		args := append([]string{"-bao", s.base, "-run", runID, "-out", out}, extra...)
		cmd := exec.Command(cli, args...)
		cmd.Env = []string{"BAO_TOKEN=" + op}
		b, err := cmd.CombinedOutput()
		rc := 0
		if ee, ok := err.(*exec.ExitError); ok {
			rc = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return string(b), rc
	}
	saved := filepath.Join(dir, "saved.tkb")
	if o, rc := fetch(saved); rc != 0 || !strings.Contains(o, "Integrity: VERIFIED.") {
		t.Fatalf("tkbao-fetch (rc %d):\n%s", rc, o)
	}
	if b, err := os.ReadFile(saved); err != nil || !bytes.Equal(b, zipped) {
		t.Fatalf("the saved bundle is not the exported bytes: %v", err)
	}
	// A pinned trust config naming another log key must fail, and nothing is saved.
	wrong := filepath.Join(dir, "wrong-trust.json")
	pub, _, _ := ed25519.GenerateKey(nil)
	vk, err := checkpoint.VKey("another-log", checkpoint.TypeEd25519, pub)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := json.Marshal(map[string]any{"logs": []string{vk}, "algs": []string{"ed25519"}, "witnesses_required": 0})
	os.WriteFile(wrong, other, 0o600)
	notSaved := filepath.Join(dir, "not-saved.tkb")
	if o, rc := fetch(notSaved, "-trust", wrong); rc == 0 {
		t.Fatalf("a wrong pinned trust config verified:\n%s", o)
	}
	if _, err := os.Stat(notSaved); err == nil {
		t.Fatal("a bundle that failed verification was saved")
	}
	// An agent token cannot fetch.
	cmd := exec.Command(cli, "-bao", s.base, "-run", runID, "-out", filepath.Join(dir, "x.tkb"))
	cmd.Env = []string{"BAO_TOKEN=" + agent}
	if err := cmd.Run(); err == nil {
		t.Fatal("the agent token fetched a bundle")
	}
}
