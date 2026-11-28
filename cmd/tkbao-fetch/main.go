// Command tkbao-fetch pulls one closed run's .tkb from the engine through Bao, verifies it
// offline with the upstream independent Go verifier, and saves it. Exit status is the verifier's:
// 0 verified, 1 failed, 2 unusable. A fetch or decode error exits 2 and saves nothing.
//
//	BAO_TOKEN=... tkbao-fetch -bao https://127.0.0.1:8200 -run <id> -out run.tkb [-trust trust.json]
//
// Without -trust the trust config is read from Bao itself, which trusts Bao for the log key.
// Pin a trust.json you obtained another way to remove that trust.
package main

import (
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
)

func main() { os.Exit(run()) }

func get(c *http.Client, u, token string) ([]byte, int, error) {
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
	return b, resp.StatusCode, err
}

func run() int {
	fs := flag.NewFlagSet("tkbao-fetch", flag.ContinueOnError)
	bao := fs.String("bao", "", "Bao address, https only unless loopback")
	mount := fs.String("mount", "tracekit", "engine mount")
	tenant := fs.String("tenant", "default", "tenant of the run")
	runID := fs.String("run", "", "run id")
	out := fs.String("out", "", "where to save the verified .tkb")
	trustFile := fs.String("trust", "", "pinned trust.json; default: read from Bao")
	if err := fs.Parse(os.Args[1:]); err != nil {
		return 2
	}
	die := func(f string, a ...any) int { fmt.Fprintf(os.Stderr, "tkbao-fetch: "+f+"\n", a...); return 2 }
	token := os.Getenv("BAO_TOKEN")
	if *bao == "" || *runID == "" || *out == "" || token == "" {
		return die("need -bao, -run, -out and BAO_TOKEN")
	}
	u, err := url.Parse(*bao)
	if err != nil {
		return die("bad -bao: %v", err)
	}
	loop := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loop) {
		return die("refusing %s: plain http is accepted only on loopback", u.Scheme)
	}
	c := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}
	base := strings.TrimRight(*bao, "/") + "/v1/" + *mount

	body, st, err := get(c, base+"/runs/"+url.PathEscape(*tenant)+"/"+url.PathEscape(*runID)+"/export", token)
	if err != nil || st != 200 {
		return die("export: status %d, %v, %.200s", st, err, body)
	}
	var env struct {
		Data struct {
			TKB    string `json:"tkb_base64"`
			SHA256 string `json:"sha256"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return die("export reply: %v", err)
	}
	tkb, err := base64.StdEncoding.DecodeString(env.Data.TKB)
	if err != nil || len(tkb) == 0 {
		return die("export bytes: %v", err)
	}
	if sum := sha256.Sum256(tkb); hex.EncodeToString(sum[:]) != env.Data.SHA256 {
		return die("the bundle does not match the sha256 Bao sent")
	}

	var trust []byte
	if *trustFile != "" {
		trust, err = os.ReadFile(*trustFile)
		if err != nil {
			return die("trust file: %v", err)
		}
	} else {
		trust, st, err = get(c, base+"/trust", token)
		if err != nil || st != 200 {
			return die("trust: status %d, %v", st, err)
		}
	}

	res := verifier.VerifyBundle(tkb, trust)
	for _, ck := range res.Checks {
		fmt.Printf("[%s] %s %s\n", strings.ToUpper(ck.Status), ck.Check, ck.Detail)
	}
	if res.Detail != "" {
		fmt.Println(res.Detail)
	}
	fmt.Printf("Integrity: %s.\n", res.Integrity)
	if res.ExitCode != 0 {
		return res.ExitCode
	}
	if err := os.WriteFile(*out, tkb, 0o600); err != nil {
		return die("save: %v", err)
	}
	fmt.Println("saved", *out)
	return 0
}
