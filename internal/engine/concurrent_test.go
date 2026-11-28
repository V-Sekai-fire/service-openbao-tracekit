package engine

import (
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

// checkLog asserts the one global chain and every run's chain are intact: seq contiguous from 0,
// each record's prev_hash is the previous record's hash, and per run the run_seq is contiguous
// with run_prev_hash naming the earlier record of that run.
func checkLog(es []entry) error {
	lastRun := map[string]entry{}
	for i, en := range es {
		if en.Seq != i {
			return fmt.Errorf("record %d has seq %d: a gap or a duplicate", i, en.Seq)
		}
		var rec struct {
			Event map[string]any `json:"event"`
		}
		if err := json.Unmarshal([]byte(en.Record), &rec); err != nil {
			return fmt.Errorf("record %d: %v", i, err)
		}
		ev := rec.Event
		if i > 0 && ev["prev_hash"] != es[i-1].Hash {
			return fmt.Errorf("record %d: prev_hash %v is not the hash of record %d (%s)", i, ev["prev_hash"], i-1, es[i-1].Hash)
		}
		key := en.Tenant + "\x00" + en.RunID
		want, wantPrev := 0, zeroHash
		if p, ok := lastRun[key]; ok {
			want, wantPrev = p.RunSeq+1, p.Hash
		}
		prevOK := want == 0 || ev["run_prev_hash"] == wantPrev // a run's first record has no earlier one to name
		if en.RunSeq != want || !prevOK {
			return fmt.Errorf("record %d of run %s: run_seq %d (want %d), run_prev_hash %v (want %s)",
				i, en.RunID, en.RunSeq, want, ev["run_prev_hash"], wantPrev)
		}
		lastRun[key] = en
	}
	return nil
}

// Many agents in parallel against one engine: every request is answered, every run closes, and
// both chains stay intact. Run under -race by the frontier.
func TestConcurrentAgentsKeepTheChains(t *testing.T) {
	r := newRig(t)
	const agents, calls = 8, 6
	var wg sync.WaitGroup
	errs := make(chan string, agents*(calls+3))
	for a := 0; a < agents; a++ {
		wg.Add(1)
		go func(a int) {
			defer wg.Done()
			id := &Identity{Scheme: "token", Subject: fmt.Sprintf("entity-agent-%d", a)}
			do := func(frame string) map[string]any {
				status, body := r.e.Serve(t.Context(), r.s, id, frame)
				if status != 200 {
					errs <- fmt.Sprintf("agent %d: status %d %s", a, status, body)
					return nil
				}
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				if c := code(m); c != "" {
					errs <- fmt.Sprintf("agent %d: error %s: %s", a, c, body)
					return nil
				}
				return m
			}
			reg := do(fmt.Sprintf(`{"method":"register_run","request_id":"a%d-r","agent":"hermes"}`, a))
			if reg == nil {
				return
			}
			runID, tok := reg["run_id"].(string), reg["run_token"].(string)
			for c := 0; c < calls; c++ {
				do(decideFrame(runID, tok, fmt.Sprintf("a%d-d%d", a, c), fmt.Sprintf("a%d-c%d", a, c)))
			}
			do(closeFrame(runID, tok, fmt.Sprintf("a%d-x", a)))
		}(a)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	es := entriesOf(t, r.s)
	if err := checkLog(es); err != nil {
		t.Fatal(err)
	}
	finals := 0
	for _, en := range es {
		if en.Type == "run.final" && en.RunID != "signer" {
			finals++
		}
	}
	if finals != agents {
		t.Fatalf("%d runs reached run.final, want %d", finals, agents)
	}
}

// Two engine instances on one storage (a second plugin process, or a standby taking over) must
// never write the same seq twice or break a chain. A request may be refused (fail closed); it may
// not corrupt the log. The first instance's cached head is stale once the second writes.
func TestTwoEnginesOnOneStorageDoNotCorruptTheLog(t *testing.T) {
	r := newRig(t)
	a, b := r.e, NewEngine()
	// The log exists before the second process joins: two first starts on empty storage is a
	// different case, and not tested here.
	if st, body := a.Serve(t.Context(), r.s, &Identity{Scheme: "token", Subject: "entity-init"},
		`{"method":"register_run","request_id":"init","agent":"hermes"}`); st != 200 {
		t.Fatalf("init: %d %s", st, body)
	}
	idA := &Identity{Scheme: "token", Subject: "entity-a"}
	idB := &Identity{Scheme: "token", Subject: "entity-b"}
	var wg sync.WaitGroup
	var okN, refusedN atomic.Int32
	for i, side := range []struct {
		e  *Engine
		id *Identity
	}{{a, idA}, {b, idB}} {
		wg.Add(1)
		go func(i int, e *Engine, id *Identity) {
			defer wg.Done()
			for n := 0; n < 5; n++ {
				status, body := e.Serve(t.Context(), r.s, id, fmt.Sprintf(`{"method":"register_run","request_id":"e%d-%d","agent":"hermes"}`, i, n))
				if status != 200 {
					t.Errorf("engine %d: status %d %s", i, status, body)
				}
				var m map[string]any
				_ = json.Unmarshal(body, &m)
				if code(m) == "" {
					okN.Add(1)
				} else {
					refusedN.Add(1)
				}
			}
		}(i, side.e, side.id)
	}
	wg.Wait()
	es := entriesOf(t, r.s)
	if err := checkLog(es); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d registered, %d refused, %d records", okN.Load(), refusedN.Load(), len(es))
	if okN.Load() == 0 {
		t.Fatal("no request succeeded")
	}
	registered := 0
	for _, en := range es {
		if en.Type == "run.registered" {
			registered++
		}
	}
	if registered != int(okN.Load())+1 { // +1: the init run
		t.Fatalf("%d run.registered records for %d successful requests: an answered request left no record, or a refused one did", registered, okN.Load())
	}
}

// The chain check can fail: a duplicated record and a reordered pair are each caught.
func TestCheckLogCatchesBrokenChains(t *testing.T) {
	r := newRig(t)
	id, tok := r.register(alice, "r1")
	r.call(alice, decideFrame(id, tok, "d1", "c1"))
	es := entriesOf(t, r.s)
	if err := checkLog(es); err != nil {
		t.Fatalf("the intact log was refused: %v", err)
	}
	dup := append(append([]entry{}, es[:2]...), es[1:]...)
	swapped := append([]entry{}, es...)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	for name, bad := range map[string][]entry{"duplicate": dup, "swapped": swapped} {
		if checkLog(bad) == nil {
			t.Errorf("checkLog accepted a %s log", name)
		}
	}
}
