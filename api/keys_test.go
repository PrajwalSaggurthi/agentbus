package api

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/staysup/agentbus/agents"
	"github.com/staysup/agentbus/applied"
	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/ids"
	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/run"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/store"
	"github.com/staysup/agentbus/testwait"
	"github.com/staysup/agentbus/toolreg"
)

// with is a request of e's sent with bearer key.
func with(t *testing.T, e *env, key, method, path, body string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := e.req(t, method, path, rd)
	r.Header.Set("Authorization", "Bearer "+key)
	resp, raw := do(t, r)
	return resp.StatusCode, raw
}

// makeKeyAs makes an API key named name with bearer key.
func makeKeyAs(t *testing.T, e *env, key, name string) MadeKey {
	t.Helper()
	code, raw := with(t, e, key, "POST", "/api/v0/keys", fmt.Sprintf(`{"name":%q}`, name))
	var m MadeKey
	if code != http.StatusCreated || json.Unmarshal([]byte(raw), &m) != nil || m.Key == "" || m.ID == "" {
		t.Fatalf("make key %q: %d %s", name, code, raw)
	}
	return m
}

func listKeysAs(t *testing.T, e *env, key string) (KeyList, string) {
	t.Helper()
	code, raw := with(t, e, key, "GET", "/api/v0/keys", "")
	var l KeyList
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &l) != nil {
		t.Fatalf("list keys: %d %s", code, raw)
	}
	return l, raw
}

// keyStack is a whole stack whose turns fail to start (no agent), so a
// turn's record is control's own and no child process runs.
func keyStack(t *testing.T) *env {
	return stackEnv(t, stack{wire: func(string, string, run.Access) (run.Launch, error) { return run.Launch{}, run.ErrNotFound }})
}

// A new key works with the person's authority, the record names the person
// through it on the turn it starts (from) and on its making and revoking,
// and once revoked it gets 401.
func TestNewKeyWorksIsRecordedAndRevoked(t *testing.T) {
	t.Parallel()
	e := keyStack(t)
	made := makeKeyAs(t, e, token, "deploy script")
	if !strings.HasPrefix(made.Key, "abp_") || made.Name != "deploy script" {
		t.Fatalf("made %+v", made)
	}
	if code, raw := with(t, e, made.Key, "GET", "/api/v0/sessions", ""); code != http.StatusOK {
		t.Fatalf("the new key reads sessions: %d %s", code, raw)
	}
	ref, machine := e.folderRef(t, t.TempDir())
	sess := e.makeSession(t, e.makeWorkspace(t, ref, machine, true))
	code, raw := with(t, e, made.Key, "POST", "/api/v0/turns", fmt.Sprintf(`{"session":%q,"agent":"claude","prompt":"hi"}`, sess))
	var st Started
	if code/100 != 2 || json.Unmarshal([]byte(raw), &st) != nil || st.Turn == "" {
		t.Fatalf("the new key starts a turn: %d %s", code, raw)
	}
	testwait.Until(t, "the turn to end", func() bool {
		j, err := e.q.JobByTurn(queue.DefaultTeam, st.Turn)
		return err == nil && j.Ended != nil
	})
	testwait.Until(t, "the turn's record", func() bool {
		recs, err := e.store.After(0, store.Filter{Turn: st.Turn}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		named := false
		for _, r := range recs {
			var ev event.Event
			if json.Unmarshal(r.Data, &ev) != nil || ev.From == nil {
				continue
			}
			if ev.From.Kind != event.CallerPerson || ev.From.KeyName != "deploy script" || ev.From.KeyID != made.ID {
				t.Fatalf("%s: from %+v, want the person through deploy script", ev.Kind, ev.From)
			}
			named = true
		}
		return named
	})

	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+made.ID, ""); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, raw)
	}
	if code, _ := with(t, e, made.Key, "GET", "/api/v0/sessions", ""); code != http.StatusUnauthorized {
		t.Fatalf("a revoked key: %d, want 401", code)
	}
	if code, _ := with(t, e, token, "DELETE", "/api/v0/keys/"+made.ID, ""); code != http.StatusNotFound {
		t.Fatalf("a second revoke: %d, want 404", code)
	}
	seen := map[event.Kind]bool{}
	recs, err := e.store.After(0, store.Filter{}, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		var ev event.Event
		if json.Unmarshal(r.Data, &ev) != nil || (ev.Kind != event.KeyCreated && ev.Kind != event.KeyRevoked) {
			continue
		}
		if ev.KeyID != made.ID || ev.KeyName != "deploy script" || ev.By == nil || ev.By.Kind != event.ByPerson || ev.By.KeyName != "test" {
			t.Errorf("%s: %+v by %+v, want by the person through test", ev.Kind, ev, ev.By)
		}
		seen[ev.Kind] = true
	}
	if !seen[event.KeyCreated] || !seen[event.KeyRevoked] {
		t.Errorf("key events in the record: %v", seen)
	}
}

// A turn's idempotency_key finds its turn whichever of the person's API keys
// sends the retry: a key is who asks, and no field of the request. Nothing
// new is started, and the record goes on naming the key that started the
// turn. Other fields under the same idempotency_key are still refused,
// through either key. (0.6.15 and 0.6.16 answered the retry through another
// key 409, "other fields", and a client that then sent a new key ran the turn
// twice.)
func TestTurnRetryThroughAnotherKeyFindsTheTurn(t *testing.T) {
	// The turn's start waits until the retries are answered. A turn that has
	// already failed to start answers a retry with that refusal (notStarted),
	// never 202, so without the wait the order of the runner and the retries
	// would decide the test.
	held := make(chan struct{})
	var once sync.Once
	start := func() { once.Do(func() { close(held) }) }
	e := stackEnv(t, stack{wire: func(string, string, run.Access) (run.Launch, error) {
		<-held
		return run.Launch{}, run.ErrNotFound
	}})
	defer start()
	other := makeKeyAs(t, e, token, "deploy script")
	ref, machine := e.folderRef(t, t.TempDir())
	sess := e.makeSession(t, e.makeWorkspace(t, ref, machine, true))
	post := func(key, prompt string) (int, string, Started) {
		t.Helper()
		code, raw := with(t, e, key, "POST", "/api/v0/turns",
			fmt.Sprintf(`{"session":%q,"agent":"claude","prompt":%q,"idempotency_key":"k1"}`, sess, prompt))
		var st Started
		_ = json.Unmarshal([]byte(raw), &st)
		return code, raw, st
	}
	code, raw, first := post(token, "hi")
	if code != http.StatusAccepted || first.Turn == "" || first.Existing {
		t.Fatalf("the first request: %d %s", code, raw)
	}
	for _, key := range []string{token, other.Key} {
		code, raw, again := post(key, "hi")
		if code != http.StatusAccepted || again.Turn != first.Turn || !again.Existing || again.Message != first.Message {
			t.Fatalf("the retry: %d %s; want 202 with turn %s, existing true", code, raw, first.Turn)
		}
		if code, raw, _ := post(key, "something else"); code != http.StatusConflict {
			t.Fatalf("the same idempotency_key with another prompt: %d %s, want 409", code, raw)
		}
	}
	made, err := e.q.List(queue.DefaultTeam, queue.Filter{Session: sess}, 10)
	if err != nil || len(made) != 1 || made[0].Turn != first.Turn {
		t.Fatalf("the session's jobs: %+v, %v; want the one turn the key started", made, err)
	}
	start()
	testwait.Until(t, "the turn to end", func() bool {
		j, err := e.q.JobByTurn(queue.DefaultTeam, first.Turn)
		return err == nil && j.Ended != nil
	})
	testwait.Until(t, "the turn's record", func() bool {
		recs, err := e.store.After(0, store.Filter{Turn: first.Turn}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		named := false
		for _, r := range recs {
			var ev event.Event
			if json.Unmarshal(r.Data, &ev) != nil || ev.From == nil {
				continue
			}
			if ev.From.Kind != event.CallerPerson || ev.From.KeyName != "test" {
				t.Fatalf("%s: from %+v, want the person through test, the key that started the turn", ev.Kind, ev.From)
			}
			named = true
		}
		return named
	})
}

// A revoke that lands while a key's request is in flight still wins. The
// race is replayed in order, with no timing: the door has let the request
// in, the revoke runs, then the request stores its code or asks for its key.
// The code trades for nothing, and no key is made (found in review,
// 2026-12-09).
func TestRevokeInFlightWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	k := makeKeyAs(t, e, token, "leaked")
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+k.ID, ""); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, raw)
	}
	late := e.api.newCode(&queue.By{Kind: event.ByPerson, KeyID: k.ID, KeyName: k.Name}) // as POST /api/v0/signin/codes stores it after the revoke
	if resp, body := trade(t, e.srv, late, e.srv.URL, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a code stored after its key's revoke: %d %s, want 401", resp.StatusCode, body)
	}
	by := &queue.By{Kind: event.ByPerson, KeyID: k.ID, KeyName: k.Name}
	if _, err := e.api.makeKey("late", false, by, keyPolicy); !errors.Is(err, queue.ErrMakerRevoked) {
		t.Errorf("POST /api/v0/keys after its key's revoke: %v, want ErrMakerRevoked", err)
	}
	l, raw := listKeysAs(t, e, token)
	for _, got := range l.Keys {
		if got.Name == "late" || strings.HasPrefix(got.Name, "cockpit") {
			t.Errorf("a key made through a revoked key: %+v (%s)", got, raw)
		}
	}
}

// A cockpit key traded from a code a key made traces back to that key in
// the record: the code's signin.code_made and the new key's key.created
// both name it in by. A code no key made (up's, agentbus open's) leaves by
// absent (found in review, 2026-12-09).
func TestSignInKeyTracesBackToTheCodesMaker(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	deploy := makeKeyAs(t, e, token, "deploy")
	code, raw := with(t, e, deploy.Key, "POST", "/api/v0/signin/codes", "")
	var made SignInCode
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &made) != nil {
		t.Fatalf("a code made with the key: %d %s", code, raw)
	}
	resp, body := trade(t, e.srv, made.Code, e.srv.URL, nil)
	var in SignedIn
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &in) != nil {
		t.Fatalf("the trade: %d %s", resp.StatusCode, body)
	}
	resp, body = trade(t, e.srv, e.api.NewSignInCode(), e.srv.URL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the trade of a code no key made: %d %s", resp.StatusCode, body)
	}
	recs, err := e.store.After(0, store.Filter{}, 10000)
	if err != nil {
		t.Fatal(err)
	}
	var codes, signIns []*event.By
	for _, r := range recs {
		var ev event.Event
		if json.Unmarshal(r.Data, &ev) != nil {
			continue
		}
		switch {
		case ev.Kind == event.SignInCodeMade:
			codes = append(codes, ev.By)
		case ev.Kind == event.KeyCreated && strings.HasPrefix(ev.KeyName, "cockpit"):
			signIns = append(signIns, ev.By)
		}
	}
	isDeploy := func(b *event.By) bool {
		return b != nil && b.Kind == event.ByPerson && b.KeyID == deploy.ID && b.KeyName == "deploy"
	}
	if len(codes) != 1 || !isDeploy(codes[0]) {
		t.Errorf("signin.code_made by: %+v, want one, by the deploy key", codes)
	}
	if len(signIns) != 2 || !isDeploy(signIns[0]) || signIns[1] != nil {
		t.Errorf("the sign-ins' key.created by: %+v, want the deploy key, then none", signIns)
	}
}

// Any key may be revoked, the first and the last included, even by itself:
// a leaked key can always be shut off.
func TestLastKeyCanBeRevoked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	other := makeKeyAs(t, e, token, "spare")
	l, _ := listKeysAs(t, e, token)
	if len(l.Keys) != 2 {
		t.Fatalf("keys %+v", l.Keys)
	}
	first := l.Keys[0].ID
	if code, raw := with(t, e, other.Key, "DELETE", "/api/v0/keys/"+other.ID, ""); code != http.StatusNoContent {
		t.Fatalf("a key revoking itself: %d %s", code, raw)
	}
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+first, ""); code != http.StatusNoContent {
		t.Fatalf("the last key revoking itself: %d %s", code, raw)
	}
	for _, k := range []string{token, other.Key} {
		if code, _ := with(t, e, k, "GET", "/api/v0/sessions", ""); code != http.StatusUnauthorized {
			t.Errorf("a revoked key: %d, want 401", code)
		}
	}
}

// A sign-in trades its code for a key named after the browser and the day,
// read from the User-Agent's product tokens only. The key is in the list,
// works, and can be revoked.
// A key change is never missing from the record. When the record cannot be
// written, a new key is not made (500, its value never shown) and stays out
// of the list; a revoke still shuts the key off and answers 500, so the
// person knows the record is missing it (found in review, 2026-12-09).
func TestKeyChangeNeedsItsRecord(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	spare := makeKeyAs(t, e, token, "spare")
	e.store.Close()
	code, raw := with(t, e, token, "POST", "/api/v0/keys", `{"name":"unrecorded"}`)
	if code != http.StatusInternalServerError || !strings.Contains(raw, keyNotMade) || strings.Contains(raw, "abp_") {
		t.Fatalf("make a key with no record: %d %s", code, raw)
	}
	if l, raw := listKeysAs(t, e, token); len(l.Keys) != 2 || strings.Contains(raw, "unrecorded") {
		t.Fatalf("keys after a key not made: %s", raw)
	}
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+spare.ID, ""); code != http.StatusInternalServerError || !strings.Contains(raw, keyRevokedNotRecorded) {
		t.Fatalf("revoke with no record: %d %s", code, raw)
	}
	if code, _ := with(t, e, spare.Key, "GET", "/api/v0/keys", ""); code != http.StatusUnauthorized {
		t.Fatalf("the key revoked with no record still works: %d", code)
	}
}

// A revoked key is shut off at once: an event stream it opened ends, and a
// sign-in code it made trades for nothing, refused at the trade. Another key's stream and a code
// no key made are left alone (found in review, 2026-12-09).
func TestRevokeEndsTheKeysStreamsAndCodes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	gone := makeKeyAs(t, e, token, "gone")
	stays := makeKeyAs(t, e, token, "stays")
	open := func(key string) (ended chan struct{}) {
		r := e.req(t, "GET", "/api/v0/events", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("open a stream: %v %v", resp, err)
		}
		t.Cleanup(func() { resp.Body.Close() })
		ended = make(chan struct{})
		go func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			close(ended)
		}()
		return ended
	}
	goneStream, staysStream := open(gone.Key), open(stays.Key)
	code, raw := with(t, e, gone.Key, "POST", "/api/v0/signin/codes", "")
	var made SignInCode
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &made) != nil || made.Code == "" {
		t.Fatalf("a code made with the key: %d %s", code, raw)
	}
	free := e.api.NewSignInCode()
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", code, raw)
	}
	testwait.Recv(t, "the revoked key's stream to end", goneStream)
	select {
	case <-staysStream:
		t.Error("another key's stream ended with the revoke")
	default:
	}
	// The code is refused where it is used: its maker chain reaches the
	// revoked key (queue.Live), so the trade makes no key.
	if resp, body := trade(t, e.srv, made.Code, e.srv.URL, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a code the revoked key made still trades: %d %s", resp.StatusCode, body)
	}
	if _, ok := e.api.take(free); !ok {
		t.Error("a code no key made was dropped by the revoke")
	}
}

// revokedAtTheDoor revokes id right after the door's first KeyByHash read
// (before ServeHTTP calls keyReqs.add), runs onRecheck on the second lookup
// for the same hash so the test verifies keyReqs.add ran first, and runs
// onKeyUsed when noteKeyUse calls KeyUsed after the second lookup passes.
type revokedAtTheDoor struct {
	KeyStore
	mu        sync.Mutex
	id        string
	hash      string
	lookups   int
	revoke    func()
	onRecheck func()
	onKeyUsed func()
}

func (s *revokedAtTheDoor) KeyByHash(hash string) (queue.Key, error) {
	s.mu.Lock()
	var check func()
	if s.hash != "" && hash == s.hash {
		check = s.onRecheck
		s.onRecheck = nil
	}
	s.mu.Unlock()
	if check != nil {
		check()
	}

	k, err := s.KeyStore.KeyByHash(hash)
	if err == nil && k.ID == s.id {
		s.mu.Lock()
		s.lookups++
		f := s.revoke
		if f != nil {
			s.revoke = nil
			s.hash = hash
		}
		s.mu.Unlock()
		if f != nil {
			f()
		}
	}
	return k, err
}

func (s *revokedAtTheDoor) KeyUsed(id string, now time.Time) error {
	if id == s.id {
		s.mu.Lock()
		f := s.onKeyUsed
		s.onKeyUsed = nil
		s.mu.Unlock()
		if f != nil {
			f()
		}
	}
	return s.KeyStore.KeyUsed(id, now)
}

// A key revoked between ServeHTTP's first authorization read and keyReqs.add
// cannot open a stream or run a handler, checks liveness only after keyReqs.add
// registers the request, leaves no map entry in keyReqs, and does not stamp
// CallerNote as an authenticated caller.
func TestRevokeAtTheDoorClosesEventStream(t *testing.T) {
	t.Parallel()
	openCount := func(e *env, id string) (int, bool) {
		e.api.keyReqs.mu.Lock()
		defer e.api.keyReqs.mu.Unlock()
		m, ok := e.api.keyReqs.open[id]
		return len(m), ok
	}

	t.Run("event stream", func(t *testing.T) {
		e := newEnv(t)
		gone := makeKeyAs(t, e, token, "gone")
		var code, registeredAtRecheck atomic.Int32
		var rechecked atomic.Bool
		e.api.cfg.Keys = &revokedAtTheDoor{
			KeyStore: e.api.cfg.Keys,
			id:       gone.ID,
			revoke: func() {
				c, _ := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, "")
				code.Store(int32(c))
			},
			onRecheck: func() {
				rechecked.Store(true)
				n, _ := openCount(e, gone.ID)
				registeredAtRecheck.Store(int32(n))
			},
		}
		r := e.req(t, "GET", "/api/v0/events", nil)
		r.Header.Set("Authorization", "Bearer "+gone.Key)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusUnauthorized {
			resp.Body.Close()
			n, _ := openCount(e, gone.ID)
			t.Fatalf("stream opened by key revoked at the door: HTTP %d, want 401; %d in-flight request(s) still registered", resp.StatusCode, n)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := int(code.Load()); got != http.StatusNoContent {
			t.Fatalf("revoke: %d", got)
		}
		if !rechecked.Load() || registeredAtRecheck.Load() != 1 {
			t.Fatalf("recheck ran=%v with %d registered request(s), want ran=true and 1 registered before recheck", rechecked.Load(), registeredAtRecheck.Load())
		}
		testwait.Until(t, "revoked key removed from keyReqs", func() bool {
			_, exists := openCount(e, gone.ID)
			return !exists
		})
		e.api.keyUse.mu.Lock()
		_, touched := e.api.keyUse.last[gone.ID]
		e.api.keyUse.mu.Unlock()
		if touched {
			t.Fatalf("rejected request left %s in keyUse", gone.ID)
		}
	})

	t.Run("regular route and caller note", func(t *testing.T) {
		e := newEnv(t)
		gone := makeKeyAs(t, e, token, "gone")
		var code, registeredAtRecheck int
		var rechecked bool
		e.api.cfg.Keys = &revokedAtTheDoor{
			KeyStore: e.api.cfg.Keys,
			id:       gone.ID,
			revoke: func() {
				code, _ = with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, "")
			},
			onRecheck: func() {
				rechecked = true
				registeredAtRecheck, _ = openCount(e, gone.ID)
			},
		}
		req := httptest.NewRequest("GET", e.srv.URL+"/api/v0/sessions", nil)
		req.Header.Set("Authorization", "Bearer "+gone.Key)
		req, note := NoteCaller(req)
		rec := httptest.NewRecorder()
		e.api.ServeHTTP(rec, req)
		if code != http.StatusNoContent {
			t.Fatalf("revoke: %d", code)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/v0/sessions after door revoke: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if !rechecked || registeredAtRecheck != 1 {
			t.Fatalf("recheck ran=%v with %d registered request(s), want ran=true and 1 registered before recheck", rechecked, registeredAtRecheck)
		}
		if note.Kind != "" || note.KeyName != "" {
			t.Fatalf("caller note stamped on rejected request: %+v", note)
		}
		if n, exists := openCount(e, gone.ID); exists {
			t.Fatalf("revoked key still has entry in keyReqs (len %d)", n)
		}
		e.api.keyUse.mu.Lock()
		_, touched := e.api.keyUse.last[gone.ID]
		e.api.keyUse.mu.Unlock()
		if touched {
			t.Fatalf("rejected request left %s in keyUse", gone.ID)
		}
	})

	t.Run("revoked after second lookup before routing refuses GET sessions", func(t *testing.T) {
		e := newEnv(t)
		gone := makeKeyAs(t, e, token, "gone")
		var code int
		hook := &revokedAtTheDoor{
			KeyStore: e.api.cfg.Keys,
			id:       gone.ID,
			onKeyUsed: func() {
				code, _ = with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, "")
			},
		}
		e.api.cfg.Keys = hook
		req := httptest.NewRequest("GET", e.srv.URL+"/api/v0/sessions", nil)
		req.Header.Set("Authorization", "Bearer "+gone.Key)
		req, note := NoteCaller(req)
		rec := httptest.NewRecorder()
		e.api.ServeHTTP(rec, req)
		if code != http.StatusNoContent {
			t.Fatalf("revoke: %d", code)
		}
		hook.mu.Lock()
		lookups := hook.lookups
		hook.mu.Unlock()
		if lookups != 2 {
			t.Fatalf("KeyByHash lookups = %d, want 2 (revoke must fire after second lookup)", lookups)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET /api/v0/sessions after post-recheck revoke: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if note.Kind != "" || note.KeyName != "" {
			t.Fatalf("caller note stamped on canceled request: %+v", note)
		}
		if n, exists := openCount(e, gone.ID); exists {
			t.Fatalf("revoked key still has entry in keyReqs (len %d)", n)
		}
		e.api.keyUse.mu.Lock()
		_, touched := e.api.keyUse.last[gone.ID]
		e.api.keyUse.mu.Unlock()
		if touched {
			t.Fatalf("canceled request left %s in keyUse", gone.ID)
		}
	})

	t.Run("revoked after second lookup before routing refuses POST events", func(t *testing.T) {
		e := newEnv(t)
		sid := seenSession(t, e)
		gone := makeKeyAs(t, e, token, "gone")
		before := e.store.Last()
		var code int
		hook := &revokedAtTheDoor{
			KeyStore: e.api.cfg.Keys,
			id:       gone.ID,
			onKeyUsed: func() {
				code, _ = with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, "")
			},
		}
		e.api.cfg.Keys = hook
		body := `{"kind":"x.review.finding","session":"` + sid + `","text":"must not append"}`
		req := httptest.NewRequest("POST", e.srv.URL+"/api/v0/events", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+gone.Key)
		req.Header.Set("Content-Type", "application/json")
		req, note := NoteCaller(req)
		rec := httptest.NewRecorder()
		e.api.ServeHTTP(rec, req)
		if code != http.StatusNoContent {
			t.Fatalf("revoke: %d", code)
		}
		hook.mu.Lock()
		lookups := hook.lookups
		hook.mu.Unlock()
		if lookups != 2 {
			t.Fatalf("KeyByHash lookups = %d, want 2 (revoke must fire after second lookup)", lookups)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/events after post-recheck revoke: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if note.Kind != "" || note.KeyName != "" {
			t.Fatalf("caller note stamped on canceled request: %+v", note)
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("POST /api/v0/events appended event after key was revoked: %+v", r)
			}
		}
		if n, exists := openCount(e, gone.ID); exists {
			t.Fatalf("revoked key still has entry in keyReqs (len %d)", n)
		}
		e.api.keyUse.mu.Lock()
		_, touched := e.api.keyUse.last[gone.ID]
		e.api.keyUse.mu.Unlock()
		if touched {
			t.Fatalf("canceled request left %s in keyUse", gone.ID)
		}
	})

	t.Run("canceled parent context writes 401 for internal recorder", func(t *testing.T) {
		e := newEnv(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest("GET", e.srv.URL+"/api/v0/sessions", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		req, note := NoteCaller(req)
		rec := &toolRecorder{header: http.Header{}}
		e.api.ServeHTTP(rec, req)
		if rec.code != http.StatusUnauthorized {
			t.Fatalf("internal recorder status = %d body=%q, want 401", rec.code, rec.body.String())
		}
		if note.Kind != "" || note.KeyName != "" {
			t.Fatalf("caller note stamped on canceled request: %+v", note)
		}
	})

	t.Run("canceled context before stream headers sends no replay", func(t *testing.T) {
		e := newEnv(t)
		if _, _, err := e.store.Append(event.Event{ID: "evt_replay_1", Kind: "turn.started"}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		req := httptest.NewRequest("GET", e.srv.URL+"/api/v0/events?store="+e.store.ID()+"&after=0", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		e.api.stream(rec, req)
		if rec.Header().Get("Content-Type") != "" || rec.Body.Len() != 0 {
			t.Fatalf("canceled event stream wrote headers/body: ct=%q body=%q", rec.Header().Get("Content-Type"), rec.Body.String())
		}
	})
}

func TestSignInKeyIsNamedListedAndRevoked(t *testing.T) {
	t.Parallel()
	srv, a, _ := signInEnv(t)
	const chrome = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	resp, body := trade(t, srv, a.NewSignInCode(), srv.URL, map[string]string{"User-Agent": chrome})
	var in SignedIn
	if resp.StatusCode != http.StatusOK || json.Unmarshal([]byte(body), &in) != nil {
		t.Fatalf("the sign-in: %d %s", resp.StatusCode, body)
	}
	e := &env{srv: srv, api: a}
	l, raw := listKeysAs(t, e, in.Token)
	want := "cockpit, Chrome, " + a.cfg.Now().Local().Format("Jan 2")
	var id string
	for _, k := range l.Keys {
		if k.Name == want {
			id = k.ID
		}
	}
	if id == "" {
		t.Fatalf("no key named %q: %s", want, raw)
	}
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+id, ""); code != http.StatusNoContent {
		t.Fatalf("revoke the sign-in's key: %d %s", code, raw)
	}
	if code, _ := with(t, e, in.Token, "GET", "/api/v0/sessions", ""); code != http.StatusUnauthorized {
		t.Fatalf("the revoked sign-in key: %d", code)
	}
}

func TestSignInKeyName(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 12, 9, 12, 0, 0, 0, time.Local)
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Macintosh) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36":                 "cockpit, Chrome, Dec 9",
		"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0": "cockpit, Edge, Dec 9",
		"Mozilla/5.0 (Macintosh; rv:133.0) Gecko/20100101 Firefox/133.0":                                            "cockpit, Firefox, Dec 9",
		"Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15":             "cockpit, Safari, Dec 9",
		// A browser named only inside a comment is no product token.
		"Mozilla/5.0 (Chrome/1 Firefox/2) curl/8.0": "cockpit, Dec 9",
		"":                     "cockpit, Dec 9",
		"Evil/1 <script>, x\n": "cockpit, Dec 9",
	} {
		if got := signInKeyName(ua, day); got != want {
			t.Errorf("%q: %q, want %q", ua, got, want)
		}
	}
}

// A job key of a Copy agent never makes, lists or revokes a key; a Direct
// agent's, acting for the person, does.
func TestCopyTurnCannotMakeAKey(t *testing.T) {
	t.Parallel()
	grants := map[string]run.Grant{
		"abr_copy":   {Session: "s_asker", Turn: "t_copy", Root: "s_asker"},
		"abr_direct": {Session: "s_d", Turn: "t_direct", Root: "s_d"},
	}
	e, _ := rulesEnv(t, grants)
	seedReach(t, e.store)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v0/keys", `{"name":"mine"}`},
		{"GET", "/api/v0/keys", ""},
		{"DELETE", "/api/v0/keys/key_0000000000000001", ""},
	} {
		if code, raw := callAs(t, e, "abr_copy", c.method, c.path, c.body); code != http.StatusForbidden {
			t.Errorf("a Copy turn: %s %s: %d %s, want 403", c.method, c.path, code, raw)
		}
	}
	code, raw := callAs(t, e, "abr_direct", "POST", "/api/v0/keys", `{"name":"for the person"}`)
	var m MadeKey
	if code != http.StatusCreated || json.Unmarshal([]byte(raw), &m) != nil || m.Key == "" {
		t.Fatalf("a Direct turn makes a key: %d %s", code, raw)
	}
	if code, _ := with(t, e, m.Key, "GET", "/api/v0/sessions", ""); code != http.StatusOK {
		t.Fatalf("the Direct turn's key: %d", code)
	}
}

// The list names keys and never holds a value or a hash, and no event, no
// log line and no file of control holds a key's value.
func TestKeyValuesStayOutOfListRecordAndFiles(t *testing.T) {
	t.Parallel()
	e := keyStack(t)
	var mu sync.Mutex
	var lines []string
	e.api.cfg.Logf = func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() }
	a, b := makeKeyAs(t, e, token, "one"), makeKeyAs(t, e, token, "two")
	for _, m := range []MadeKey{a, b} {
		if code, _ := with(t, e, m.Key, "GET", "/api/v0/sessions", ""); code != http.StatusOK {
			t.Fatalf("use: %d", code)
		}
	}
	l, raw := listKeysAs(t, e, token)
	if len(l.Keys) != 3 {
		t.Fatalf("list: %s", raw)
	}
	for _, m := range []MadeKey{a, b, {Name: "test", Key: token}} {
		if strings.Contains(raw, m.Key) || strings.Contains(raw, HashOf(m.Key)) {
			t.Errorf("the list holds %s's value or hash", m.Name)
		}
	}
	for _, k := range l.Keys {
		if k.LastUsed == nil {
			t.Errorf("%s: no last_used after a use", k.Name)
		}
	}
	values := []string{token, a.Key, strings.TrimPrefix(a.Key, "abp_"), b.Key, strings.TrimPrefix(b.Key, "abp_")}
	recs, err := e.store.After(0, store.Filter{}, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		for _, v := range values {
			if strings.Contains(string(r.Data), v) {
				t.Errorf("event %s holds a key's value", r.Kind)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, line := range lines {
		for _, v := range values {
			if strings.Contains(line, v) {
				t.Errorf("log line %q holds a key's value", line)
			}
		}
	}
	filepath.WalkDir(filepath.Dir(e.workdir), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		for _, v := range values {
			if strings.Contains(string(data), v) {
				t.Errorf("%s holds a key's value", p)
			}
		}
		return nil
	})
}

// Every key has a policy within its maker's, and names its maker (his call,
// 2026-12-10). A key made by a key, or by a Direct agent's turn, is Direct,
// made by it. A Copy turn makes no key: the door refuses it. And the check
// itself: a maker whose policy does not hold the key's makes none.
func TestKeysAreWithinTheirMaker(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
		"tok_direct": {Session: "s_d", Turn: "t_direct", Root: "s_d", Policy: policy.Of(policy.Direct)},
		"tok_copy":   {Session: "s_c", Turn: "t_copy", Root: "s_c", Policy: policy.Of(policy.Copy)},
	})
	l, _ := listKeysAs(t, e, token)
	first := l.Keys[0].ID
	byKey := makeKeyAs(t, e, token, "by key")
	byTurn := makeKeyAs(t, e, "tok_direct", "by turn")
	l, _ = listKeysAs(t, e, token)
	for _, k := range l.Keys {
		want := map[string]string{first: "", byKey.ID: first, byTurn.ID: "t_direct"}[k.ID]
		if k.Policy != policy.Direct || k.MadeBy != want {
			t.Errorf("key %s: policy %q made by %q, want direct, made by %q", k.Name, k.Policy, k.MadeBy, want)
		}
	}
	if code, raw := with(t, e, "tok_copy", "POST", "/api/v0/keys", `{"name":"by copy"}`); code != http.StatusForbidden {
		t.Fatalf("a Copy turn makes a key: %d %s", code, raw)
	}
	for _, maker := range []string{policy.Copy, policy.Sandbox, ""} {
		if _, err := e.api.makeKey("narrow", false, &queue.By{Kind: event.ByAgent, Turn: "t_copy"}, policy.Of(maker)); !errors.Is(err, errKeyWider) {
			t.Errorf("a key made by a %q maker: %v, want refused as wider", maker, err)
		}
	}
}

// Revoking a key shuts off the keys made below it, through keys and through
// the Direct turns it started, and leaves the rest. Only the one key is
// marked; the walk refuses the rest at use (queue.Live).
func TestRevokeTakesTheKeysBelow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
		"tok_direct": {Session: "s_d", Turn: "t_direct", Root: "s_d", Policy: policy.Of(policy.Direct)},
	})
	mid := makeKeyAs(t, e, token, "mid")
	low := makeKeyAs(t, e, mid.Key, "low")
	beside := makeKeyAs(t, e, token, "beside")
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+mid.ID, ""); code != http.StatusNoContent {
		t.Fatalf("revoke mid: %d %s", code, raw)
	}
	for _, k := range []MadeKey{mid, low} {
		if code, _ := with(t, e, k.Key, "GET", "/api/v0/keys", ""); code != http.StatusUnauthorized {
			t.Errorf("%s after its tree was revoked: %d, want 401", k.Name, code)
		}
	}
	if code, _ := with(t, e, beside.Key, "GET", "/api/v0/keys", ""); code != http.StatusOK {
		t.Errorf("a key beside the tree: %d, want 200", code)
	}
	var revoked []string
	for _, ev := range kindEvents(t, e, event.KeyRevoked) {
		revoked = append(revoked, ev.KeyID)
	}
	// Revoking marks the one key: low is refused because its chain reaches
	// mid (queue.Live), not because it was marked too.
	if len(revoked) != 1 || revoked[0] != mid.ID {
		t.Errorf("key.revoked for %v, want mid only", revoked)
	}
	l, _ := listKeysAs(t, e, token)
	for _, k := range l.Keys {
		if k.ID == low.ID || k.ID == mid.ID {
			t.Errorf("%s is still listed after mid was revoked", k.Name)
		}
	}
}

// kindEvents are e's record's events of kind, in order.
func kindEvents(t *testing.T, e *env, kind event.Kind) []event.Event {
	t.Helper()
	recs, err := e.store.After(0, store.Filter{}, 100000)
	if err != nil {
		t.Fatal(err)
	}
	var out []event.Event
	for _, r := range recs {
		var ev event.Event
		if json.Unmarshal(r.Data, &ev) == nil && ev.Kind == kind {
			out = append(out, ev)
		}
	}
	return out
}

// A sign-in code a Direct turn makes trades for a key made by that turn, so
// revoking the turn's tree reaches the key, and a code still unused then
// trades for nothing (queue.Live refuses what is below a revoked key).
// Before, the code kept only a key's id, empty for a turn, and its key had
// no maker (found in review, 2026-12-10).
func TestDirectTurnsCodeKeyIsMadeByTheTurn(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
		"tok_direct": {Session: "s_d", Turn: "t_direct", Root: "s_d", Policy: policy.Of(policy.Direct)},
	})
	code, raw := with(t, e, "tok_direct", "POST", "/api/v0/signin/codes", "")
	var made SignInCode
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &made) != nil {
		t.Fatalf("a code made by a Direct turn: %d %s", code, raw)
	}
	if resp, body := trade(t, e.srv, made.Code, e.srv.URL, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("trading it: %d %s", resp.StatusCode, body)
	}
	l, raw := listKeysAs(t, e, token)
	found := false
	for _, k := range l.Keys {
		if strings.HasPrefix(k.Name, "cockpit") {
			found = true
			if k.MadeBy != "t_direct" {
				t.Errorf("the key traded from a Direct turn's code is made by %q, want t_direct", k.MadeBy)
			}
		}
	}
	if !found {
		t.Fatalf("no sign-in key: %s", raw)
	}
}

// A turn's token holds only while its maker chain is live (queue.Live): once
// the key its turn was asked with is revoked, the door refuses the token,
// whether or not the revoke's stop has reached the turn yet.
func TestTurnTokenBelowARevokedKeyIsRefused(t *testing.T) {
	t.Parallel()
	e := newJobsEnv(t)
	k, _, err := e.q.CreateKey(queue.DefaultTeam, "asks", false, "direct", "", HashOf("abp_asks"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "", queue.Spec{Harness: "claude", Folder: "/x", Prompt: "hi"},
		queue.Links{KeyID: k.ID, KeyName: k.Name})
	if err != nil {
		t.Fatal(err)
	}
	e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
		"tok_turn": {Session: "s_t", Turn: j.Turn, Root: "s_t", Policy: policy.Of(policy.Direct)},
	})
	if code, raw := with(t, e, "tok_turn", "GET", "/api/v0/keys", ""); code != http.StatusOK {
		t.Fatalf("the turn's token before the revoke: %d %s", code, raw)
	}
	if _, err := e.q.RevokeKey(queue.DefaultTeam, k.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, raw := with(t, e, "tok_turn", "GET", "/api/v0/keys", ""); code != http.StatusUnauthorized {
		t.Errorf("the turn's token after its key was revoked: %d %s, want 401", code, raw)
	}
}

// serveHooked sends one request through e.api.ServeHTTP with hook invoked via
// API.beforeServe right after the door and grant checks pass and right before
// the route's handler runs. It fires once for the hooked bearer token so an
// admin DELETE inside hook (or a nested MCP call) never retriggers it.
func serveHooked(t *testing.T, e *env, bearer, method, path, body string, hdrs map[string]string, hook func()) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	var once sync.Once
	var fired atomic.Bool
	wantAuth := "Bearer " + bearer
	prev := e.api.beforeServe
	e.api.beforeServe = func(hr *http.Request) {
		if hr.Header.Get("Authorization") != wantAuth {
			return
		}
		once.Do(func() {
			fired.Store(true)
			hook()
		})
	}
	defer func() { e.api.beforeServe = prev }()

	req := httptest.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Authorization", wantAuth)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.api.ServeHTTP(rec, req)
	if !fired.Load() {
		t.Fatalf("%s %s never reached handler entry (status %d: %s)", method, path, rec.Code, rec.Body.String())
	}
	return rec
}

// A key (or ancestor key) revoked AFTER ServeHTTP's last door check and right
// before the handler runs cannot write to the event record, settings, queue,
// credentials, tool registry, or sign-in codes: every write verifies the
// caller's chain atomically with the write (queue.WithLive / in-tx live).
func TestRevokeAtHandlerEntryRefusesWrites(t *testing.T) {
	t.Parallel()

	t.Run("POST events revoked via HTTP DELETE", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		gone := makeKeyAs(t, e, token, "gone")
		before := e.store.Last()
		rec := serveHooked(t, e, gone.Key, "POST", "/api/v0/events",
			`{"kind":"x.review.finding","session":"`+sid+`","text":"must not append"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/events: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("event appended after handler-entry revoke: %+v", r)
			}
		}
	})

	t.Run("POST events revoked directly in queue without ctx cancel", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		gone := makeKeyAs(t, e, token, "direct-revoke")
		before := e.store.Last()
		rec := serveHooked(t, e, gone.Key, "POST", "/api/v0/events",
			`{"kind":"x.review.finding","session":"`+sid+`","text":"must not append"}`, nil,
			func() {
				// Direct queue revocation bypasses keyReqs.end, leaving r.Context() uncanceled.
				if _, err := e.q.RevokeKey(queue.DefaultTeam, gone.ID, time.Now()); err != nil {
					t.Fatalf("RevokeKey: %v", err)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/events after direct queue revoke: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("event appended after direct queue revoke: %+v", r)
			}
		}
	})

	t.Run("POST events revoked via ancestor key chain", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		mid := makeKeyAs(t, e, token, "mid")
		low := makeKeyAs(t, e, mid.Key, "low")
		before := e.store.Last()
		rec := serveHooked(t, e, low.Key, "POST", "/api/v0/events",
			`{"kind":"x.review.finding","session":"`+sid+`","text":"ancestor revoked"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+mid.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke mid: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/events via low after mid revoke: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("event appended after ancestor revoke: %+v", r)
			}
		}
	})

	t.Run("turn token POST events revoked via ancestor key", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		k := makeKeyAs(t, e, token, "asks")
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "", queue.Spec{Harness: "claude", Folder: "/x", Prompt: "hi"},
			queue.Links{KeyID: k.ID, KeyName: k.Name})
		if err != nil {
			t.Fatal(err)
		}
		e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
			"tok_turn": {Session: sid, Turn: j.Turn, Root: sid, Policy: policy.Of(policy.Direct)},
		})
		before := e.store.Last()
		rec := serveHooked(t, e, "tok_turn", "POST", "/api/v0/events",
			`{"kind":"x.review.finding","session":"`+sid+`","text":"turn ancestor revoked"}`, nil,
			func() {
				if _, err := e.q.RevokeKey(queue.DefaultTeam, k.ID, time.Now()); err != nil {
					t.Fatalf("RevokeKey: %v", err)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("turn POST /api/v0/events: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("turn event appended after ancestor revoke: %+v", r)
			}
		}
	})

	t.Run("PATCH session archive and title writes neither", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		gone := makeKeyAs(t, e, token, "patch-gone")
		before := e.store.Last()
		rec := serveHooked(t, e, gone.Key, "PATCH", "/api/v0/sessions/"+sid,
			`{"archived":true,"title":"must not rename"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("PATCH /api/v0/sessions: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == event.SessionArchived || r.Kind == event.SessionRenamed {
				t.Fatalf("session mutated after revoke: %+v", r)
			}
		}
	})

	t.Run("POST and DELETE ons", func(t *testing.T) {
		e := newJobsEnv(t)
		sb := true
		wsID := queue.NewID("ws_")
		if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: time.Now().UTC(), Workspace: wsID, Folder: "/x", Sandbox: &sb}); err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"s_from", "s_to"} {
			if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + s, Kind: event.SessionCreated, Time: time.Now().UTC(), Session: s, Workspace: wsID}); err != nil {
				t.Fatal(err)
			}
		}
		gone1 := makeKeyAs(t, e, token, "on-post-gone")
		rec := serveHooked(t, e, gone1.Key, "POST", "/api/v0/ons",
			`{"event":"turn.completed","filter":{"session":"s_from"},"session":"s_to"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone1.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/ons: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if ons, err := e.q.ListOns(queue.DefaultTeam); err != nil || len(ons) != 0 {
			t.Fatalf("ons after refused POST: %+v %v", ons, err)
		}

		// Create a real on, then try to delete it with a key revoked at handler entry.
		on, err := e.q.RegisterWatchOn(queue.DefaultTeam, queue.OnTurnCompleted, queue.OnFilter{Session: "s_from"}, "s_to", queue.OnReportDone, "", queue.Maker{}, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		gone2 := makeKeyAs(t, e, token, "on-del-gone")
		rec = serveHooked(t, e, gone2.Key, "DELETE", "/api/v0/ons/"+on.ID, "", nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone2.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("DELETE /api/v0/ons: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if ons, err := e.q.ListOns(queue.DefaultTeam); err != nil || len(ons) != 1 || ons[0].ID != on.ID {
			t.Fatalf("ons after refused DELETE: %+v %v", ons, err)
		}
	})

	t.Run("settings instructions and approval always leave state unchanged", func(t *testing.T) {
		e := newJobsEnv(t)
		db, err := settings.OpenDB(filepath.Join(t.TempDir(), settings.DBFile), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		e.api.cfg.Settings = db
		origText, _, err := db.Instructions()
		if err != nil {
			t.Fatal(err)
		}

		gone1 := makeKeyAs(t, e, token, "settings-gone")
		rec := serveHooked(t, e, gone1.Key, "PUT", "/api/v0/settings/instructions",
			`{"text":"must not save"}`, map[string]string{"If-Match": "*"},
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone1.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("PUT /api/v0/settings/instructions: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if got, _, err := db.Instructions(); err != nil || got != origText {
			t.Fatalf("instructions changed after revoke: got=%q want=%q err=%v", got, origText, err)
		}

		// Approval with decision=always: neither settings nor approval.decided is written,
		// and the in-process claim is released so a live key can still answer it.
		sid := seenSession(t, e)
		seedApproval(t, e, "ap-revoked-1", sid, "t_1", []string{"git push"}, []string{"git push"})
		gone2 := makeKeyAs(t, e, token, "approval-gone")
		rec = serveHooked(t, e, gone2.Key, "POST", "/api/v0/approvals/ap-revoked-1",
			`{"decision":"always"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone2.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/approvals: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if p, _, err := db.Policy(); err != nil || contains(p.Allow, "git push") {
			t.Fatalf("policy updated after revoke: allow=%v err=%v", p.Allow, err)
		}
		if code, raw := with(t, e, token, "POST", "/api/v0/approvals/ap-revoked-1", `{"decision":"once"}`); code != http.StatusNoContent {
			t.Fatalf("live key answering approval after revoked attempt: %d %s, want 204", code, raw)
		}
	})

	t.Run("DELETE keys by revoked caller leaves target active", func(t *testing.T) {
		e := newJobsEnv(t)
		caller := makeKeyAs(t, e, token, "caller")
		target := makeKeyAs(t, e, token, "target")
		rec := serveHooked(t, e, caller.Key, "DELETE", "/api/v0/keys/"+target.ID, "", nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+caller.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke caller: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("DELETE /api/v0/keys/{target}: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if code, raw := with(t, e, target.Key, "GET", "/api/v0/keys", ""); code != http.StatusOK {
			t.Fatalf("target key after refused DELETE: %d %s, want 200", code, raw)
		}
	})

	t.Run("POST signin codes writes no event", func(t *testing.T) {
		e := newJobsEnv(t)
		gone := makeKeyAs(t, e, token, "signin-gone")
		before := len(kindEvents(t, e, event.SignInCodeMade))
		rec := serveHooked(t, e, gone.Key, "POST", "/api/v0/signin/codes", "", nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/signin/codes: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if got := len(kindEvents(t, e, event.SignInCodeMade)); got != before {
			t.Fatalf("signin.code_made events = %d, want %d", got, before)
		}
	})

	t.Run("POST turns on unbound session does not persist session agent", func(t *testing.T) {
		e := newJobsEnv(t)
		sb := true
		wsID := queue.NewID("ws_")
		if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: time.Now().UTC(), Workspace: wsID, Folder: "/x", Sandbox: &sb}); err != nil {
			t.Fatal(err)
		}
		sID := queue.NewID("")
		if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + sID, Kind: event.SessionCreated, Time: time.Now().UTC(), Session: sID, Workspace: wsID}); err != nil {
			t.Fatal(err)
		}
		gone := makeKeyAs(t, e, token, "turn-gone")
		rec := serveHooked(t, e, gone.Key, "POST", "/api/v0/turns",
			`{"session":"`+sID+`","agent":"claude","prompt":"hi"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/turns: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if bound, found, err := e.store.SessionAgent(ids.SessionID(sID)); err != nil || found {
			t.Fatalf("SessionAgent persisted after revoke: bound=%q found=%v err=%v", bound, found, err)
		}
		if jobs, err := e.q.List(queue.DefaultTeam, queue.Filter{}, 10); err != nil || len(jobs) != 0 {
			t.Fatalf("turn jobs created after revoke: %+v %v", jobs, err)
		}
	})

	t.Run("POST turns on already-bound session also returns 401", func(t *testing.T) {
		e := newJobsEnv(t)
		sb := true
		wsID := queue.NewID("ws_")
		if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: time.Now().UTC(), Workspace: wsID, Folder: "/x", Sandbox: &sb}); err != nil {
			t.Fatal(err)
		}
		sID := queue.NewID("")
		if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + sID, Kind: event.SessionCreated, Time: time.Now().UTC(), Session: sID, Workspace: wsID}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.SetSessionAgent(ids.SessionID(sID), "claude", "claude", time.Now()); err != nil {
			t.Fatal(err)
		}
		gone := makeKeyAs(t, e, token, "turn-bound-gone")
		rec := serveHooked(t, e, gone.Key, "POST", "/api/v0/turns",
			`{"session":"`+sID+`","agent":"claude","prompt":"hi"}`, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/turns (bound session): %d %s, want 401", rec.Code, rec.Body.String())
		}
		if jobs, err := e.q.List(queue.DefaultTeam, queue.Filter{}, 10); err != nil || len(jobs) != 0 {
			t.Fatalf("turn jobs created after revoke: %+v %v", jobs, err)
		}
	})

	t.Run("cockpit sign-in eviction at handler entry refuses write", func(t *testing.T) {
		e := newJobsEnv(t)
		sid := seenSession(t, e)
		base := time.Unix(1_800_000_000, 0)
		var oldest queue.Key
		for i := 0; i < queue.MaxSignInKeys; i++ {
			k, _, err := e.q.CreateKey(queue.DefaultTeam, "cockpit", true, "direct", "", fmt.Sprintf("h-si-%d", i), base.Add(time.Duration(i)*time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				oldest = k
			}
		}
		// Child key made below the oldest sign-in key.
		childRaw, err := NewKey()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := e.q.CreateKey(queue.DefaultTeam, "below-oldest", false, "direct", oldest.ID, HashOf(childRaw), base); err != nil {
			t.Fatal(err)
		}
		before := e.store.Last()
		code11 := e.api.NewSignInCode()
		rec := serveHooked(t, e, childRaw, "POST", "/api/v0/events",
			`{"kind":"x.review.finding","session":"`+sid+`","text":"evicted"}`, nil,
			func() {
				resp, body := trade(t, e.srv, code11, e.srv.URL, nil)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("11th sign-in trade: %d %s", resp.StatusCode, body)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/events after sign-in eviction: %d %s, want 401", rec.Code, rec.Body.String())
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == "x.review.finding" {
				t.Fatalf("event appended after sign-in eviction: %+v", r)
			}
		}
	})

	// The model keys' writes are the secret store's now (PUT and DELETE
	// /api/v0/secrets, in the table of every write below); the old key
	// routes write nothing.
	t.Run("tool registry writes refused", func(t *testing.T) {
		e := newJobsEnv(t)

		gone2 := makeKeyAs(t, e, token, "tool-gone")
		toolBody := `{"name":"custom_list","description":"list turns","inputs":{"type":"object","properties":{}},"where":"control","run":{"kind":"api","method":"GET","path":"/api/v0/turns"}}`
		rec := serveHooked(t, e, gone2.Key, "POST", "/api/v0/tools", toolBody, nil,
			func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone2.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
			})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/tools: %d %s, want 401", rec.Code, rec.Body.String())
		}
		if _, err := e.api.registry.Get("custom_list"); !errors.Is(err, toolreg.ErrNotFound) {
			t.Fatalf("tool added after revoke: err=%v", err)
		}
	})

	t.Run("MCP turn token revoked at handler entry appends no events and does not hold", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			shape   func(*settings.Policy)
			rpcBody string
		}{
			{
				name:    "tools/list",
				rpcBody: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			},
			{
				name:    "forbidden tool call",
				shape:   func(p *settings.Policy) { p.Forbid = append(p.Forbid, "tool:call_api:POST") },
				rpcBody: `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"POST","path":"/api/v0/events","body":{"kind":"x.test.leak","session":"seen1","text":"secret-arg"}}}}`,
			},
			{
				name:    "ask-gated tool hold",
				shape:   func(p *settings.Policy) { p.Ask = append(p.Ask, "tool:call_api:POST") },
				rpcBody: `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"POST","path":"/api/v0/events","body":{"kind":"x.test.leak","session":"seen1","text":"must-not-hold"}}}}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newJobsEnv(t)
				dir := t.TempDir()
				p := settings.DefaultPolicy()
				if tc.shape != nil {
					tc.shape(&p)
				}
				if err := os.WriteFile(filepath.Join(dir, settings.PolicyFile), settings.FormatPolicy(p), 0o600); err != nil {
					t.Fatal(err)
				}
				e.api.cfg.Settings = settings.NewFiles(dir)
				e.api.cfg.ToolHoldTimeout = time.Hour // would hang if holdToolCall entered the poll loop
				sid := seenSession(t, e)
				k := makeKeyAs(t, e, token, "mcp-root")
				j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "", queue.Spec{Harness: "claude", Folder: "/x", Prompt: "hi"},
					queue.Links{KeyID: k.ID, KeyName: k.Name})
				if err != nil {
					t.Fatal(err)
				}
				// Use Sandbox policy so the tool gate runs for this turn token.
				e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
					"tok_mcp": {Session: sid, Turn: j.Turn, Root: sid, Policy: policy.Of(policy.Sandbox)},
				})
				before := e.store.Last()
				rec := serveHooked(t, e, "tok_mcp", "POST", "/api/v0/mcp", tc.rpcBody, nil,
					func() {
						if _, err := e.q.RevokeKey(queue.DefaultTeam, k.ID, time.Now()); err != nil {
							t.Fatalf("RevokeKey: %v", err)
						}
					})
				if rec.Code != http.StatusOK {
					t.Fatalf("POST /api/v0/mcp: %d %s, want 200 JSON-RPC envelope", rec.Code, rec.Body.String())
				}
				if tc.name != "tools/list" {
					var v map[string]any
					if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
						t.Fatalf("decode MCP reply: %v (%s)", err, rec.Body.String())
					}
					if dig(v, "result", "isError") != true || !strings.Contains(resultText(v), "HTTP 401 Unauthorized") {
						t.Fatalf("MCP %s reply = %v, want isError=true with HTTP 401 Unauthorized", tc.name, v)
					}
				}
				recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range recs {
					if r.Kind == event.ToolsListed || r.Kind == event.ToolRefused || r.Kind == event.ToolServed || r.Kind == event.ApprovalRequested || r.Kind == "x.test.leak" {
						t.Fatalf("MCP %s appended event after revoke: %+v", tc.name, r)
					}
				}
			})
		}
	})

	t.Run("MCP holdToolCall returns immediately on non-revoked WithLive error", func(t *testing.T) {
		e := newJobsEnv(t)
		dir := t.TempDir()
		p := settings.DefaultPolicy()
		p.Ask = append(p.Ask, "tool:call_api:POST")
		if err := os.WriteFile(filepath.Join(dir, settings.PolicyFile), settings.FormatPolicy(p), 0o600); err != nil {
			t.Fatal(err)
		}
		e.api.cfg.Settings = settings.NewFiles(dir)
		sid := seenSession(t, e)
		e.api.cfg.ToolHoldTimeout = time.Hour // would hang if holdToolCall entered the poll loop
		k := makeKeyAs(t, e, token, "mcp-err")
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "", queue.Spec{Harness: "claude", Folder: "/x", Prompt: "hi"},
			queue.Links{KeyID: k.ID, KeyName: k.Name})
		if err != nil {
			t.Fatal(err)
		}
		e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
			"tok_err": {Session: sid, Turn: j.Turn, Root: sid, Policy: policy.Of(policy.Sandbox)},
		})
		e.api.cfg.Keys = &failingWithLive{KeyStore: e.api.cfg.Keys, err: errors.New("queue unavailable")}
		before := e.store.Last()
		req := httptest.NewRequest("POST", e.srv.URL+"/api/v0/mcp",
			strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"POST","path":"/api/v0/events","body":{"kind":"x.test.err","session":"`+sid+`"}}}}`))
		req.Header.Set("Authorization", "Bearer tok_err")
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.api.ServeHTTP(rec, req)
		var v map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatalf("decode reply: %v (%s)", err, rec.Body.String())
		}
		if dig(v, "result", "isError") != true || !strings.Contains(resultText(v), "HTTP 500 Internal Server Error") {
			t.Fatalf("holdToolCall on WithLive error: %v, want isError=true with HTTP 500", v)
		}
		recs, _, err := e.store.Page(before, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == event.ApprovalRequested || r.Kind == event.ApprovalDecided {
				t.Fatalf("orphan approval event recorded on WithLive error: %+v", r)
			}
		}
	})

	t.Run("MCP holdToolCall returns immediately on Store.Append error", func(t *testing.T) {
		e := newJobsEnv(t)
		dir := t.TempDir()
		p := settings.DefaultPolicy()
		p.Ask = append(p.Ask, "tool:call_api:POST")
		if err := os.WriteFile(filepath.Join(dir, settings.PolicyFile), settings.FormatPolicy(p), 0o600); err != nil {
			t.Fatal(err)
		}
		e.api.cfg.Settings = settings.NewFiles(dir)
		sid := seenSession(t, e)
		e.api.cfg.ToolHoldTimeout = time.Hour // would hang if holdToolCall entered the poll loop
		k := makeKeyAs(t, e, token, "mcp-store-err")
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "", queue.Spec{Harness: "claude", Folder: "/x", Prompt: "hi"},
			queue.Links{KeyID: k.ID, KeyName: k.Name})
		if err != nil {
			t.Fatal(err)
		}
		e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
			"tok_store_err": {Session: sid, Turn: j.Turn, Root: sid, Policy: policy.Of(policy.Sandbox)},
		})
		// Close the event store right at handler entry so recording
		// approval.requested fails inside withLive.
		rec := serveHooked(t, e, "tok_store_err", "POST", "/api/v0/mcp",
			`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"POST","path":"/api/v0/events","body":{"kind":"x.test.err","session":"`+sid+`"}}}}`,
			nil,
			func() { _ = e.store.Close() })
		var v map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatalf("decode reply: %v (%s)", err, rec.Body.String())
		}
		if dig(v, "result", "isError") != true || !strings.Contains(resultText(v), "HTTP 500 Internal Server Error") {
			t.Fatalf("holdToolCall on Store.Append error: %v, want isError=true with HTTP 500", v)
		}
	})
}

type failingWithLive struct {
	KeyStore
	err error
}

func (f *failingWithLive) WithLive(string, string, func() error) error { return f.err }

// TestEveryWriteRouteRefusesRevokedKeyAtHandlerEntry walks every non-GET,
// non-public, non-self route in routes. For each route it sends a valid write
// request twice: first with a key (or turn token) revoked inside beforeServe
// (after the door and grant checks pass), asserting 401; then immediately with
// a live credential, asserting 2xx — proving the request reaches the real
// mutation and that the revoked attempt neither mutated nor consumed the
// target. Adding a new write route without covering it fails this test.
func TestEveryWriteRouteRefusesRevokedKeyAtHandlerEntry(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var clockShift atomic.Int64
	clock := func() time.Time { return base.Add(time.Duration(clockShift.Load())) }
	e := newJobsEnvAt(t, clock)
	e.api.cfg.Now = clock
	const machine = "con_0123456789abcdef"
	const ref = "fld_0123456789abcdef"

	// Wire settings, saved agents, and subscriptions on the same env.
	db, err := settings.OpenDB(filepath.Join(t.TempDir(), settings.DBFile), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	e.api.cfg.Settings = db
	agStore, err := agents.Open(db, event.Owner{Kind: event.OwnerPerson, ID: ids.OwnerID(e.store.Owner())}, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.api.cfg.Agents = agStore
	subsDir := filepath.Join(t.TempDir(), "subs")
	e.api.cfg.Subscriptions = &credentials.Subscriptions{Dir: subsDir}
	secrets := &credentials.Files{Dir: filepath.Join(t.TempDir(), "secrets"), Record: RecordSecrets(e.store, nil)}
	e.api.cfg.Secrets = secrets
	// A secret to remove (DELETE /api/v0/secrets/{kind}/{name}). Made up.
	seeded, err := credentials.NewValue([]byte("FAKE-seeded-secret-0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secrets.Set(mustSecretName(t, "model/openai"), seeded, credentials.Write{Expect: credentials.Expect{None: true}}); err != nil {
		t.Fatal(err)
	}

	snapshotState := func() string {
		t.Helper()
		var b strings.Builder
		fmt.Fprintf(&b, "seq=%d|", e.store.Last())
		jobsList, err := e.q.List(queue.DefaultTeam, queue.Filter{}, 1000)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "jobs=%d:", len(jobsList))
		for _, j := range jobsList {
			fmt.Fprintf(&b, "%s=%s/%v,", j.ID, j.State, j.CancelRequested)
		}
		ons, err := e.q.ListOns(queue.DefaultTeam)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|ons=%d:", len(ons))
		for _, o := range ons {
			fmt.Fprintf(&b, "%s,", o.ID)
		}
		keys, err := e.q.Keys(queue.DefaultTeam)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|keys=%d:", len(keys))
		for _, k := range keys {
			fmt.Fprintf(&b, "%s,", k.ID)
		}
		logins, err := e.q.PendingLogins(queue.DefaultTeam)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|logins=%d:", len(logins))
		for _, l := range logins {
			fmt.Fprintf(&b, "%s,", l.ID)
		}
		runners, err := e.q.Runners(queue.DefaultTeam)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|runners=%d:", len(runners))
		for _, r := range runners {
			fmt.Fprintf(&b, "%s=%d/%v,", r.ID, r.Capacity, r.CapacitySet)
		}
		changes, _, err := db.Changes()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|settings=%d", len(changes))
		tools := e.api.registry.List()
		fmt.Fprintf(&b, "|tools=%d:", len(tools))
		for _, tl := range tools {
			fmt.Fprintf(&b, "%s,", tl.Name)
		}
		if entries, err := os.ReadDir(subsDir); err == nil {
			fmt.Fprintf(&b, "|subs=%d:", len(entries))
			for _, ent := range entries {
				raw, _ := os.ReadFile(filepath.Join(subsDir, ent.Name()))
				fmt.Fprintf(&b, "%s=%d,", ent.Name(), len(raw))
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			t.Fatal(err)
		}
		kept, err := secrets.List()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "|secrets=%d:", len(kept))
		for _, s := range kept {
			fmt.Fprintf(&b, "%s=%s,", s.Name, s.Version)
		}
		e.api.signin.mu.Lock()
		fmt.Fprintf(&b, "|codes=%d", len(e.api.signin.codes))
		e.api.signin.mu.Unlock()
		return b.String()
	}

	// Seed an offline runner first, then advance clock past RunnerFresh so it
	// can be removed while the runner registered next is online.
	offlineRunner, err := e.q.RegisterRunner(queue.DefaultTeam, "offline-box", nil, queue.HashToken("tok-offline"),
		&queue.Capabilities{Machine: "con_00000000000000ee"})
	if err != nil {
		t.Fatal(err)
	}
	clockShift.Store(int64(2 * queue.RunnerFresh))
	onlineRunner, err := e.q.RegisterRunner(queue.DefaultTeam, "online-box", nil, queue.HashToken("tok-online"),
		&queue.Capabilities{
			Wall:      &queue.WallReport{Engine: "srt", Levels: []string{queue.WallCopy, queue.WallSandbox}},
			Machine:   machine,
			Inventory: &queue.Inventory{Turns: queue.Class{Total: 8}, FolderJobs: queue.Class{Total: 4}, CPUs: 4},
			Folders:   []queue.FolderInfo{{Ref: ref, Name: "repo"}},
		})
	if err != nil {
		t.Fatal(err)
	}

	// Seed pending logins for approve & refuse.
	loginApprove, err := e.q.StartLogin(queue.DefaultTeam, "new-a", nil, queue.HashToken("tok-lgn-a"), "BCDFGHJK", nil)
	if err != nil {
		t.Fatal(err)
	}
	loginRefuse, err := e.q.StartLogin(queue.DefaultTeam, "new-b", nil, queue.HashToken("tok-lgn-b"), "JKLMNPQR", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Seed saved agents for update & remove, plus one for turns/sessions.
	agRun, err := agStore.Create(agents.Fields{Name: "Run Agent", Harness: "claude", Access: agents.Subscription, Mode: settings.ModeCopy})
	if err != nil {
		t.Fatal(err)
	}
	agEdit, err := agStore.Create(agents.Fields{Name: "Edit Agent", Harness: "claude", Access: agents.Subscription, Mode: settings.ModeCopy})
	if err != nil {
		t.Fatal(err)
	}
	agDel, err := agStore.Create(agents.Fields{Name: "Del Agent", Harness: "claude", Access: agents.Subscription, Mode: settings.ModeCopy})
	if err != nil {
		t.Fatal(err)
	}

	// Seed custom tool for DELETE /api/v0/tools/{id}.
	if _, err := e.api.registry.Add(toolreg.Tool{
		Name: "seed_del_tool", Description: "seed",
		Inputs: map[string]any{"type": "object", "properties": map[string]any{}},
		Where:  toolreg.WhereControl,
		Run:    toolreg.Run{Kind: toolreg.RunAPI, Method: "GET", Path: "/api/v0/turns"},
	}); err != nil {
		t.Fatal(err)
	}
	e.api.rebuildTools()

	// Integrations: one to remove, and one whose http form a live write
	// passes to a stand-in service with a made-up secret.
	ints, err := integration.Open(nil)
	if err != nil {
		t.Fatal(err)
	}
	e.api.cfg.Integrations = ints
	// The stand-in service answers every call ok; the edge's Sender trusts
	// its certificate only.
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/git-upload-pack") {
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		}
		io.WriteString(w, "ok")
	}))
	t.Cleanup(service.Close)
	e.api.cfg.IntegrationVia = credentials.NewSender(credentials.SenderOptions{
		RootsPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: service.Certificate().Raw})})
	for _, n := range []string{"seeddel", "routes"} {
		rec, err := integration.Check(integration.Input{Name: n, HTTP: &integration.HTTPInput{Endpoint: service.URL, Auth: "bearer",
			Paths: []integration.HTTPPath{{Name: "set_label", Method: "POST", Match: "repos/*/*/labels", Kind: integration.KindSend}}},
			Git: &integration.GitInput{Endpoint: service.URL, User: "x-access-token"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := ints.Add(rec, nil); err != nil {
			t.Fatal(err)
		}
	}
	routesSecret, err := credentials.NewValue([]byte("FAKE-routes-secret-0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	routesSt, err := secrets.Set(mustSecretName(t, "integration/routes"), routesSecret, credentials.Write{Expect: credentials.Expect{None: true}})
	if err != nil {
		t.Fatal(err)
	}
	// Bound to that secret, as an add binds it.
	if err := ints.Bind("routes", routesSt.Version); err != nil {
		t.Fatal(err)
	}
	// The live add's secret, set first, as an add needs.
	if _, err := secrets.Set(mustSecretName(t, "integration/added"), routesSecret, credentials.Write{Expect: credentials.Expect{None: true}}); err != nil {
		t.Fatal(err)
	}

	// Seed base workspace & sessions (one for general writes, two for ons, one for stopTurn, one for withdrawMessage).
	sb := true
	wsBase := queue.NewID("ws_")
	if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsBase, Kind: event.WorkspaceCreated, Time: time.Now().UTC(),
		Workspace: wsBase, FolderRef: ref, Machine: machine, Sandbox: &sb, Mode: store.ModeCopy}); err != nil {
		t.Fatal(err)
	}
	mkSess := func(name string) string {
		t.Helper()
		if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + name, Kind: event.SessionCreated, Time: time.Now().UTC(), Session: name, Workspace: wsBase}); err != nil {
			t.Fatal(err)
		}
		return name
	}
	sMain := mkSess("s_main")
	sWatch := mkSess("s_watch")
	sTarget := mkSess("s_target")
	sStop := mkSess("s_stop")
	sMsg := mkSess("s_msg")
	if _, err := e.store.SetSessionAgent(ids.SessionID(sMain), agRun.ID, agRun.Harness, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Existing on for DELETE /api/v0/ons/{id}.
	onDel, err := e.q.RegisterWatchOn(queue.DefaultTeam, queue.OnTurnCompleted, queue.OnFilter{Session: sWatch}, sTarget, queue.OnReportDone, "", queue.Maker{}, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Pending steer message for DELETE /api/v0/sessions/{id}/messages/{message}:
	// take+start turn 1 in sMsg, then queue turn 2 on the same agent so it is
	// offered as a pending note.
	msgFirst, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
		queue.Spec{Session: ids.SessionID(sMsg), Workspace: ids.WorkspaceID(wsBase), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", AgentID: agRun.ID, AgentMode: agRun.Mode, Prompt: "first"},
		queue.Links{})
	if err != nil {
		t.Fatal(err)
	}
	gotMsg, atMsg, ok, _, err := e.q.Take(onlineRunner.ID, time.Minute, queue.LaneInteractive)
	if err != nil || !ok || gotMsg.ID != msgFirst.ID {
		t.Fatalf("take for sMsg: got=%s want=%s ok=%v err=%v", gotMsg.ID, msgFirst.ID, ok, err)
	}
	if _, _, err := e.q.Start(onlineRunner.ID, atMsg.ID, atMsg.Number, time.Minute); err != nil {
		t.Fatal(err)
	}
	msgPending, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
		queue.Spec{Session: ids.SessionID(sMsg), Workspace: ids.WorkspaceID(wsBase), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", AgentID: agRun.ID, AgentMode: agRun.Mode, Prompt: "steer note"},
		queue.Links{})
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := queue.MessageState(msgPending); state != queue.MessagePending {
		t.Fatalf("msgPending state = %s (steer=%s), want pending", state, msgPending.Links.Steer)
	}

	// Seed four independent ready sandbox workspaces (each with one finished
	// turn with changeset & checkpoint) for apply, discard, update, and close.
	appliedByWS := map[ids.WorkspaceID]applied.State{}
	e.q.ReadAppliedWith(func(ws ids.WorkspaceID) (applied.State, error) {
		if st, ok := appliedByWS[ws]; ok {
			return st, nil
		}
		return applied.State{Mark: -1}, nil
	})
	seedReadyWS := func(tag string) (wsID, turnID string) {
		t.Helper()
		wsID = queue.NewID("ws_")
		sID := "s_" + tag
		if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: time.Now().UTC(),
			Workspace: wsID, FolderRef: ref, Machine: machine, Sandbox: &sb, Mode: store.ModeCopy}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + sID, Kind: event.SessionCreated, Time: time.Now().UTC(), Session: sID, Workspace: wsID}); err != nil {
			t.Fatal(err)
		}
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
			queue.Spec{Session: ids.SessionID(sID), Workspace: ids.WorkspaceID(wsID), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", Prompt: "work"},
			queue.Links{})
		if err != nil {
			t.Fatal(err)
		}
		// End j directly via Take/Start/End on onlineRunner.
		for {
			got, at, ok, _, err := e.q.Take(onlineRunner.ID, time.Minute, queue.LaneInteractive)
			if err != nil || !ok {
				t.Fatalf("take for %s: ok=%v err=%v", tag, ok, err)
			}
			if got.ID != j.ID {
				// Requeue unexpected stopJob by ending only j; stopJob is on wsStop so skip isn't needed if created after.
				t.Fatalf("took unexpected job %s instead of %s", got.ID, j.ID)
			}
			if _, _, err := e.q.Start(onlineRunner.ID, at.ID, at.Number, time.Minute); err != nil {
				t.Fatal(err)
			}
			cs := strings.Repeat("a", 64)
			if _, err := e.q.End(onlineRunner.ID, at.ID, at.Number, queue.Finish{
				Status:    queue.Finished,
				Session:   sID,
				Result:    []byte(`{"changeset":"` + cs + `","checkpoint":"cp1"}`),
				Workspace: &queue.Workspace{Kind: queue.WorkspaceCopy, FolderRef: ref},
			}); err != nil {
				t.Fatal(err)
			}
			var f applied.Fold
			f.Started(j.Turn)
			f.Changed(j.Turn, cs, "cp1")
			appliedByWS[ids.WorkspaceID(wsID)] = f.State()
			return wsID, j.Turn
		}
	}
	wsApply, _ := seedReadyWS("apply")
	wsDiscard, _ := seedReadyWS("discard")
	wsUpdate, _ := seedReadyWS("update")
	wsClose, _ := seedReadyWS("close")

	// Seed two running turns for POST /api/v0/updates (one under a key to revoke, one under a live key).
	mkRunningTurn := func(k MadeKey, tag string) string {
		t.Helper()
		wsID := queue.NewID("ws_")
		sID := "s_upd_" + tag
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
			queue.Spec{Session: ids.SessionID(sID), Workspace: ids.WorkspaceID(wsID), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", Prompt: "upd"},
			queue.Links{KeyID: k.ID, KeyName: k.Name})
		if err != nil {
			t.Fatal(err)
		}
		got, at, ok, _, err := e.q.Take(onlineRunner.ID, time.Minute, queue.LaneInteractive)
		if err != nil || !ok || got.ID != j.ID {
			t.Fatalf("take running turn %s: got=%s want=%s ok=%v err=%v", tag, got.ID, j.ID, ok, err)
		}
		if _, _, err := e.q.Start(onlineRunner.ID, at.ID, at.Number, time.Minute); err != nil {
			t.Fatal(err)
		}
		return j.Turn
	}
	updRevokeKey := makeKeyAs(t, e, token, "upd-revoke-key")
	updLiveKey := makeKeyAs(t, e, token, "upd-live-key")
	updRevokeTurn := mkRunningTurn(updRevokeKey, "rev")
	updLiveTurn := mkRunningTurn(updLiveKey, "live")
	e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
		"tok_upd_rev":  {Session: "s_upd_rev", Turn: updRevokeTurn, Root: "s_upd_rev", Policy: policy.Of(policy.Copy)},
		"tok_upd_live": {Session: "s_upd_live", Turn: updLiveTurn, Root: "s_upd_live", Policy: policy.Of(policy.Copy)},
	})

	// Now create stopJob (stays queued in its own workspace).
	wsStop := queue.NewID("ws_")
	if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsStop, Kind: event.WorkspaceCreated, Time: time.Now().UTC(),
		Workspace: wsStop, FolderRef: ref, Machine: machine, Sandbox: &sb, Mode: store.ModeCopy}); err != nil {
		t.Fatal(err)
	}
	stopJob, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
		queue.Spec{Session: ids.SessionID(sStop), Workspace: ids.WorkspaceID(wsStop), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", AgentID: agRun.ID, AgentMode: agRun.Mode, Prompt: "stop me"},
		queue.Links{})
	if err != nil {
		t.Fatal(err)
	}

	// Seed approval and spare key to revoke.
	seedApproval(t, e, "ap-all-routes", sMain, "t_ap", []string{"git push"}, []string{"git push"})
	spareKey := makeKeyAs(t, e, token, "spare-target")

	type routeCase struct {
		path       string
		body       string
		hdrs       map[string]string
		retired    bool // 410 Gone route (no mutation)
		mcp        bool // JSON-RPC envelope (200 with isError:true + HTTP 401)
		turnToken  bool // route requires a turn token (askUpdate)
		verifyLive func(*testing.T)
	}

	cases := map[string]routeCase{
		"POST /api/v0/turns":                              {path: "/api/v0/turns", body: `{"session":"` + sMain + `","agent":"` + string(agRun.ID) + `","prompt":"hello"}`},
		"POST /api/v0/turns/{id}/stop":                    {path: "/api/v0/turns/" + stopJob.Turn + "/stop"},
		"POST /api/v0/ons":                                {path: "/api/v0/ons", body: `{"event":"turn.completed","filter":{"session":"` + sMain + `"},"session":"` + sTarget + `"}`},
		"DELETE /api/v0/ons/{id}":                         {path: "/api/v0/ons/" + onDel.ID},
		"POST /api/v0/workspaces":                         {path: "/api/v0/workspaces", body: `{"folder_ref":"` + ref + `","machine":"` + machine + `"}`},
		"POST /api/v0/workspaces/{id}/discard":            {path: "/api/v0/workspaces/" + wsDiscard + "/discard"},
		"POST /api/v0/workspaces/{id}/close":              {path: "/api/v0/workspaces/" + wsClose + "/close"},
		"POST /api/v0/workspaces/{id}/update":             {path: "/api/v0/workspaces/" + wsUpdate + "/update"},
		"POST /api/v0/workspaces/{id}/apply":              {path: "/api/v0/workspaces/" + wsApply + "/apply"},
		"POST /api/v0/sessions":                           {path: "/api/v0/sessions", body: `{"workspace":"` + wsBase + `","agent":"` + string(agRun.ID) + `"}`},
		"DELETE /api/v0/sessions/{id}/messages/{message}": {path: "/api/v0/sessions/" + sMsg + "/messages/" + string(msgPending.Links.Message)},
		"PATCH /api/v0/sessions/{id}":                     {path: "/api/v0/sessions/" + sMain, body: `{"title":"renamed"}`},
		"POST /api/v0/agents":                             {path: "/api/v0/agents", body: `{"name":"Created Agent","harness":"claude","access":"subscription","mode":"copy"}`},
		"PUT /api/v0/agents/{id}":                         {path: "/api/v0/agents/" + string(agEdit.ID), body: `{"name":"Edited Agent","harness":"claude","access":"subscription","mode":"copy"}`},
		"DELETE /api/v0/agents/{id}":                      {path: "/api/v0/agents/" + string(agDel.ID)},
		"POST /api/v0/tools":                              {path: "/api/v0/tools", body: `{"name":"all_routes_tool","description":"list turns","inputs":{"type":"object","properties":{}},"where":"control","run":{"kind":"api","method":"GET","path":"/api/v0/turns"}}`},
		"DELETE /api/v0/tools/{id}":                       {path: "/api/v0/tools/seed_del_tool"},
		"POST /api/v0/integrations":                       {path: "/api/v0/integrations", body: `{"name":"added","http":{"endpoint":"https://api.example","auth":"bearer","paths":[{"name":"get_repo","method":"GET","match":"repos/*/*","kind":"tool:read"}]}}`},
		"DELETE /api/v0/integrations/{id}":                {path: "/api/v0/integrations/seeddel"},
		"POST /api/v0/integrations/{id}/http/{path}":      {path: "/api/v0/integrations/routes/http/repos/o/r/labels", body: `{}`},
		"POST /api/v0/integrations/{id}/git/{path}":       {path: "/api/v0/integrations/routes/git/o/r.git/git-upload-pack", body: `0000`, hdrs: map[string]string{"Content-Type": "application/x-git-upload-pack-request"}},
		"POST /api/v0/runners/pending/{id}/approve":       {path: "/api/v0/runners/pending/" + loginApprove.ID + "/approve", body: `{"code":"BCDF-GHJK"}`},
		"POST /api/v0/runners/pending/{id}/refuse":        {path: "/api/v0/runners/pending/" + loginRefuse.ID + "/refuse"},
		"POST /api/v0/runners/{id}/remove":                {path: "/api/v0/runners/" + offlineRunner.MachineID() + "/remove"},
		"PUT /api/v0/runners/{id}/turns-at-once": {
			path: "/api/v0/runners/" + onlineRunner.MachineID() + "/turns-at-once",
			body: `{"turns_at_once":3}`,
			verifyLive: func(t *testing.T) {
				t.Helper()
				got, err := e.q.GetRunner(queue.DefaultTeam, onlineRunner.ID)
				if err != nil || !got.CapacitySet || got.Capacity != 3 {
					t.Fatalf("runner capacity after live control: cap=%d set=%v err=%v, want cap=3 set=true", got.Capacity, got.CapacitySet, err)
				}
			},
		},
		"POST /api/v0/machine-actions":         {path: "/api/v0/machine-actions", body: `{"kind":"folder.check","machine":"` + machine + `","input":{"folder":"/tmp"}}`},
		"POST /api/v0/approvals/{id}":          {path: "/api/v0/approvals/ap-all-routes", body: `{"decision":"once"}`},
		"POST /api/v0/events":                  {path: "/api/v0/events", body: `{"kind":"x.test.route","session":"` + sMain + `","text":"ok"}`},
		"POST /api/v0/mcp":                     {path: "/api/v0/mcp", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"POST","path":"/api/v0/events","body":{"kind":"x.test.mcp","session":"` + sMain + `","text":"ok"}}}}`, mcp: true},
		"POST /api/v0/signin/codes":            {path: "/api/v0/signin/codes"},
		"POST /api/v0/packages/check":          {path: "/api/v0/packages/check", body: `{"package":"test_route","kind":"agent","version":1,"title":"Route","description":"Route.","spec":{"name":"Route","harness":"claude","access":"subscription","mode":"copy"}}`},
		"PUT /api/v0/settings/permissions":     {path: "/api/v0/settings/permissions", body: `{}`, hdrs: map[string]string{"If-Match": "*"}},
		"PATCH /api/v0/settings/permissions":   {path: "/api/v0/settings/permissions", body: `{}`, hdrs: map[string]string{"If-Match": "*"}},
		"PUT /api/v0/settings/instructions":    {path: "/api/v0/settings/instructions", body: `{"text":"new instructions"}`, hdrs: map[string]string{"If-Match": "*"}},
		"POST /api/v0/keys":                    {path: "/api/v0/keys", body: `{"name":"created-live"}`},
		"PUT /api/v0/secrets/{kind}/{name}":    {path: "/api/v0/secrets/model/anthropic", body: `{"value":"FAKE-secret-value-0123456789"}`, hdrs: map[string]string{"If-Match": "*"}},
		"DELETE /api/v0/secrets/{kind}/{name}": {path: "/api/v0/secrets/model/openai", hdrs: map[string]string{"If-Match": "*"}},
		"DELETE /api/v0/keys/{id}":             {path: "/api/v0/keys/" + spareKey.ID},
		"POST /api/v0/updates":                 {path: "/api/v0/updates", turnToken: true},
		"POST /api/v0/commands":                {path: "/api/v0/commands", body: `{}`, retired: true},
		"POST /api/v0/commands/{id}/stop":      {path: "/api/v0/commands/c_0123456789abcdef/stop", retired: true},
	}
	for _, name := range credentials.KeyNames {
		p := "/api/v0/subscriptions/" + name + "/key"
		cases["PUT "+p] = routeCase{path: p, body: `{"key":"sk-test-key-1234567890"}`, retired: true}
		cases["DELETE "+p] = routeCase{path: p, retired: true}
	}

	seen := map[string]bool{}
	for i := range routes {
		rt := &routes[i]
		if rt.method == http.MethodGet || rt.public || rt.self {
			continue
		}
		key := rt.method + " " + rt.path
		seen[key] = true
		tc, ok := cases[key]
		if !ok {
			t.Fatalf("uncovered write route %s (%s): add it to TestEveryWriteRouteRefusesRevokedKeyAtHandlerEntry", key, rt.op)
		}
		t.Run(rt.op, func(t *testing.T) {
			if tc.retired {
				gone := makeKeyAs(t, e, token, "rev-"+rt.op)
				var before string
				rec := serveHooked(t, e, gone.Key, rt.method, tc.path, tc.body, tc.hdrs, func() {
					if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
						t.Fatalf("revoke: %d %s", code, raw)
					}
					before = snapshotState()
				})
				if rec.Code != http.StatusGone {
					t.Fatalf("retired %s: %d %s, want 410", key, rec.Code, rec.Body.String())
				}
				if after := snapshotState(); after != before {
					t.Fatalf("retired %s mutated state:\nbefore: %s\nafter:  %s", key, before, after)
				}
				return
			}
			if tc.turnToken {
				var before string
				rec := serveHooked(t, e, "tok_upd_rev", rt.method, tc.path, tc.body, tc.hdrs, func() {
					if _, err := e.q.RevokeKey(queue.DefaultTeam, updRevokeKey.ID, clock()); err != nil {
						t.Fatalf("RevokeKey: %v", err)
					}
					before = snapshotState()
				})
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("%s (revoked turn): %d %s, want 401", key, rec.Code, rec.Body.String())
				}
				if after := snapshotState(); after != before {
					t.Fatalf("%s (revoked turn) mutated state:\nbefore: %s\nafter:  %s", key, before, after)
				}
				if code, raw := with(t, e, "tok_upd_live", rt.method, tc.path, tc.body); code < 200 || code >= 300 {
					t.Fatalf("%s (live turn): %d %s, want 2xx", key, code, raw)
				}
				return
			}
			gone := makeKeyAs(t, e, token, "rev-"+rt.op)
			var before string
			rec := serveHooked(t, e, gone.Key, rt.method, tc.path, tc.body, tc.hdrs, func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
					t.Fatalf("revoke: %d %s", code, raw)
				}
				before = snapshotState()
			})
			if after := snapshotState(); after != before {
				t.Fatalf("%s (revoked at handler entry) mutated state:\nbefore: %s\nafter:  %s", key, before, after)
			}
			if tc.mcp {
				var v map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
					t.Fatalf("decode MCP reply: %v (%s)", err, rec.Body.String())
				}
				if dig(v, "result", "isError") != true || !strings.Contains(resultText(v), "HTTP 401 Unauthorized") {
					t.Fatalf("MCP revoked reply = %v, want isError=true with HTTP 401", v)
				}
				live := makeKeyAs(t, e, token, "live-"+rt.op)
				mcpBefore := e.store.Last()
				code, raw := with(t, e, live.Key, rt.method, tc.path, tc.body)
				var liveV map[string]any
				if code != http.StatusOK || json.Unmarshal([]byte(raw), &liveV) != nil || liveV["result"] == nil || dig(liveV, "result", "isError") == true {
					t.Fatalf("MCP live reply: %d %s, want 200 with non-error result", code, raw)
				}
				recs, _, err := e.store.Page(mcpBefore, store.Filter{}, 100, store.PageBytes)
				if err != nil {
					t.Fatal(err)
				}
				var storedMCP bool
				for _, r := range recs {
					if r.Kind == "x.test.mcp" {
						storedMCP = true
					}
				}
				if !storedMCP {
					t.Fatalf("MCP live control succeeded (%s) but did not store x.test.mcp", raw)
				}
				return
			}
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s (revoked at handler entry): %d %s, want 401", key, rec.Code, rec.Body.String())
			}
			// Now run the exact same request with a live key to prove it reaches
			// the real write and the revoked attempt did not mutate the target.
			live := makeKeyAs(t, e, token, "live-"+rt.op)
			var rd io.Reader
			if tc.body != "" {
				rd = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(rt.method, e.srv.URL+tc.path, rd)
			req.Header.Set("Authorization", "Bearer "+live.Key)
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			for k, v := range tc.hdrs {
				req.Header.Set(k, v)
			}
			liveRec := httptest.NewRecorder()
			e.api.ServeHTTP(liveRec, req)
			if liveRec.Code < 200 || liveRec.Code >= 300 {
				t.Fatalf("%s (live control request): %d %s, want 2xx", key, liveRec.Code, liveRec.Body.String())
			}
			if tc.verifyLive != nil {
				tc.verifyLive(t)
			}
		})
	}
	for k := range cases {
		if !seen[k] {
			t.Errorf("stale entry in cases: %s is no longer a non-GET authenticated route", k)
		}
	}
}

// Recursive ServeHTTP dispatch through POST /api/v0/mcp (call_api -> DELETE
// /api/v0/keys/{id}) must never deadlock on jobs.db, including self-revoke,
// and must still record key.revoked.
func TestMCPCallAPIKeyRevokeDoesNotDeadlock(t *testing.T) {
	t.Parallel()
	e := newJobsEnv(t)
	spare := makeKeyAs(t, e, token, "spare")
	self := makeKeyAs(t, e, token, "self")

	v := callAPI(t, e, self.Key, "DELETE", "/api/v0/keys/"+spare.ID, "")
	if dig(v, "result", "isError") == true || resultText(v) != "HTTP 204 No Content" {
		t.Fatalf("MCP call_api revoke spare: %v, want HTTP 204 No Content", v)
	}
	if code, _ := with(t, e, spare.Key, "GET", "/api/v0/keys", ""); code != http.StatusUnauthorized {
		t.Fatalf("spare key after MCP revoke: %d, want 401", code)
	}

	v = callAPI(t, e, self.Key, "DELETE", "/api/v0/keys/"+self.ID, "")
	if dig(v, "result", "isError") == true || resultText(v) != "HTTP 204 No Content" {
		t.Fatalf("MCP call_api self-revoke: %v, want HTTP 204 No Content", v)
	}
	if code, _ := with(t, e, self.Key, "GET", "/api/v0/keys", ""); code != http.StatusUnauthorized {
		t.Fatalf("self key after MCP self-revoke: %d, want 401", code)
	}
	var foundSelf bool
	for _, ev := range kindEvents(t, e, event.KeyRevoked) {
		if ev.KeyID == self.ID {
			foundSelf = true
		}
	}
	if !foundSelf {
		t.Fatalf("key.revoked not recorded for self-revoke %s", self.ID)
	}
}

// turnLiveHook intercepts KeyStore.Live for one turn id so tests can revoke an
// ancestor key between ServeHTTP's authorized() call and keyReqs.addTurn().
type turnLiveHook struct {
	KeyStore
	mu           sync.Mutex
	turn         string
	calls        int
	onFirstLive  func()
	onSecondLive func()
}

func (h *turnLiveHook) Live(team, ref string) error {
	if ref == h.turn {
		h.mu.Lock()
		h.calls++
		n := h.calls
		var first, second func()
		if n == 1 {
			first = h.onFirstLive
			h.onFirstLive = nil
		} else if n == 2 {
			second = h.onSecondLive
			h.onSecondLive = nil
		}
		h.mu.Unlock()
		if second != nil {
			second()
		}
		err := h.KeyStore.Live(team, ref)
		if first != nil {
			first()
		}
		return err
	}
	return h.KeyStore.Live(team, ref)
}

// replayInterruptWriter wraps httptest.ResponseRecorder and fires onFirstEvent
// immediately after the first SSE event frame is written during replay.
type replayInterruptWriter struct {
	*httptest.ResponseRecorder
	once         sync.Once
	onFirstEvent func()
}

func (w *replayInterruptWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	if strings.Contains(string(p), "event: ") && w.onFirstEvent != nil {
		w.once.Do(w.onFirstEvent)
	}
	return n, err
}

// Revoking an ancestor key must terminate SSE streams opened with a descendant
// Direct turn token: at the door before addTurn, during live delivery, during
// event replay, and upon sign-in key eviction. A Direct turn revoking its own
// ancestor key still receives 204 without deadlocking.
func TestTurnTokenEventStreamEndsOnAncestorRevoke(t *testing.T) {
	t.Parallel()
	turnCount := func(e *env, turn string) (int, bool) {
		e.api.keyReqs.mu.Lock()
		defer e.api.keyReqs.mu.Unlock()
		m, ok := e.api.keyReqs.turns[turn]
		return len(m), ok
	}

	mkDirectTurn := func(t *testing.T, e *env, parentKey MadeKey, tok string) (string, string) {
		t.Helper()
		sid := seenSession(t, e)
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
			queue.Spec{Session: ids.SessionID(sid), Harness: "claude", Folder: "/x", Prompt: "direct"},
			queue.Links{KeyID: parentKey.ID, KeyName: parentKey.Name})
		if err != nil {
			t.Fatal(err)
		}
		e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
			tok: {Session: sid, Turn: j.Turn, Root: sid, Policy: policy.Of(policy.Direct)},
		})
		return sid, j.Turn
	}

	t.Run("door race before addTurn", func(t *testing.T) {
		e := newJobsEnv(t)
		root := makeKeyAs(t, e, token, "turn-sse-root")
		child := makeKeyAs(t, e, root.Key, "turn-sse-child")
		_, turn := mkDirectTurn(t, e, child, "tok_door")

		var revokeCode, registeredAtRecheck atomic.Int32
		var rechecked atomic.Bool
		e.api.cfg.Keys = &turnLiveHook{
			KeyStore: e.api.cfg.Keys,
			turn:     turn,
			onFirstLive: func() {
				c, _ := with(t, e, token, "DELETE", "/api/v0/keys/"+root.ID, "")
				revokeCode.Store(int32(c))
			},
			onSecondLive: func() {
				rechecked.Store(true)
				n, _ := turnCount(e, turn)
				registeredAtRecheck.Store(int32(n))
			},
		}

		req := e.req(t, "GET", "/api/v0/events", nil)
		req.Header.Set("Authorization", "Bearer tok_door")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("turn SSE revoked at door: HTTP %d, want 401", resp.StatusCode)
		}
		if got := int(revokeCode.Load()); got != http.StatusNoContent {
			t.Fatalf("revoke root: %d", got)
		}
		if !rechecked.Load() || registeredAtRecheck.Load() != 1 {
			t.Fatalf("recheck ran=%v with %d registered turn(s), want ran=true and 1", rechecked.Load(), registeredAtRecheck.Load())
		}
		testwait.Until(t, "revoked turn removed from keyReqs.turns", func() bool {
			_, exists := turnCount(e, turn)
			return !exists
		})
	})

	t.Run("live delivery stops on ancestor revoke", func(t *testing.T) {
		e := newJobsEnv(t)
		e.api.cfg.Ping = time.Hour
		root := makeKeyAs(t, e, token, "live-root")
		child := makeKeyAs(t, e, root.Key, "live-child")
		sid, turn := mkDirectTurn(t, e, child, "tok_live_sse")

		req := e.req(t, "GET", "/api/v0/events", nil)
		req.Header.Set("Authorization", "Bearer tok_live_sse")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("open turn SSE: HTTP %d, want 200", resp.StatusCode)
		}

		if _, _, err := e.store.Append(event.Event{ID: "evt_before_1", Kind: "x.stream.before", Time: time.Now().UTC(), Session: sid, Text: "before"}); err != nil {
			t.Fatal(err)
		}
		gotBefore := make(chan bool, 1)
		rest := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			var afterBuf strings.Builder
			seen := false
			for sc.Scan() {
				line := sc.Text()
				if !seen {
					if strings.Contains(line, "x.stream.before") {
						seen = true
						gotBefore <- true
					}
					continue
				}
				afterBuf.WriteString(line)
				afterBuf.WriteByte('\n')
			}
			if !seen {
				gotBefore <- false
			}
			rest <- afterBuf.String()
		}()
		if !testwait.Recv(t, "live event before revoke", gotBefore) {
			t.Fatal("stream closed before delivering initial live event")
		}

		if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+root.ID, ""); code != http.StatusNoContent {
			t.Fatalf("revoke root: %d %s", code, raw)
		}
		if _, _, err := e.store.Append(event.Event{ID: "evt_after_1", Kind: "x.stream.after", Time: time.Now().UTC(), Session: sid, Text: "after"}); err != nil {
			t.Fatal(err)
		}
		tail := testwait.Recv(t, "turn SSE closes on ancestor revoke", rest)
		if strings.Contains(tail, "x.stream.after") {
			t.Fatalf("revoked turn SSE delivered post-revoke event: %s", tail)
		}
		testwait.Until(t, "revoked turn removed from keyReqs.turns", func() bool {
			_, exists := turnCount(e, turn)
			return !exists
		})
	})

	t.Run("replay stops mid-page on ancestor revoke", func(t *testing.T) {
		e := newJobsEnv(t)
		root := makeKeyAs(t, e, token, "replay-root")
		child := makeKeyAs(t, e, root.Key, "replay-child")
		sid, turn := mkDirectTurn(t, e, child, "tok_replay_sse")
		start := e.store.Last()
		for i := 1; i <= 4; i++ {
			if _, _, err := e.store.Append(event.Event{
				ID:      fmt.Sprintf("evt_replay_%d", i),
				Kind:    event.Kind(fmt.Sprintf("x.replay.e%d", i)),
				Time:    time.Now().UTC(),
				Session: sid,
				Text:    fmt.Sprintf("msg-%d", i),
			}); err != nil {
				t.Fatal(err)
			}
		}

		req := httptest.NewRequest("GET", fmt.Sprintf("%s/api/v0/events?store=%s&after=%d", e.srv.URL, e.store.ID(), start), nil)
		req.Header.Set("Authorization", "Bearer tok_replay_sse")
		rw := &replayInterruptWriter{
			ResponseRecorder: httptest.NewRecorder(),
			onFirstEvent: func() {
				if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+root.ID, ""); code != http.StatusNoContent {
					t.Errorf("revoke root during replay: %d %s", code, raw)
				}
			},
		}
		e.api.ServeHTTP(rw, req)
		body := rw.Body.String()
		if !strings.Contains(body, "x.replay.e1") {
			t.Fatalf("expected first replayed event before revoke, got: %s", body)
		}
		if strings.Contains(body, "x.replay.e2") || strings.Contains(body, "x.replay.e3") || strings.Contains(body, "x.replay.e4") {
			t.Fatalf("replay continued after ancestor revoke: %s", body)
		}
		if _, exists := turnCount(e, turn); exists {
			t.Fatalf("turn %s still in keyReqs.turns after replay stopped", turn)
		}
	})

	t.Run("sign-in eviction closes descendant turn SSE", func(t *testing.T) {
		base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		var step atomic.Int64
		clock := func() time.Time { return base.Add(time.Duration(step.Add(1)) * time.Second) }
		e := newJobsEnvAt(t, clock)
		e.api.cfg.Now = clock
		e.api.cfg.Ping = time.Hour

		var oldest MadeKey
		for i := 0; i < queue.MaxSignInKeys; i++ {
			code := e.api.NewSignInCode()
			resp, body := trade(t, e.srv, code, e.srv.URL, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("sign-in %d: %d %s", i, resp.StatusCode, body)
			}
			var got SignedIn
			if err := json.Unmarshal([]byte(body), &got); err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				k, err := e.q.KeyByHash(HashOf(got.Token))
				if err != nil {
					t.Fatal(err)
				}
				oldest = MadeKey{ID: k.ID, Key: got.Token, Name: k.Name}
			}
		}
		sid, turn := mkDirectTurn(t, e, oldest, "tok_evict_sse")

		req := e.req(t, "GET", "/api/v0/events", nil)
		req.Header.Set("Authorization", "Bearer tok_evict_sse")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("open SSE under oldest sign-in: %d", resp.StatusCode)
		}
		if _, _, err := e.store.Append(event.Event{ID: "evt_ev_before", Kind: "x.evict.before", Time: clock(), Session: sid}); err != nil {
			t.Fatal(err)
		}
		ready := make(chan bool, 1)
		closed := make(chan struct{}, 1)
		go func() {
			sc := bufio.NewScanner(resp.Body)
			seen := false
			for sc.Scan() {
				if !seen && strings.Contains(sc.Text(), "x.evict.before") {
					seen = true
					ready <- true
				}
			}
			if !seen {
				ready <- false
			}
			closed <- struct{}{}
		}()
		if !testwait.Recv(t, "initial event before eviction", ready) {
			t.Fatal("stream closed before initial event")
		}

		// One more sign-in evicts oldest and must close the descendant turn's SSE stream.
		extra := e.api.NewSignInCode()
		if resp2, body := trade(t, e.srv, extra, e.srv.URL, nil); resp2.StatusCode != http.StatusOK {
			t.Fatalf("evicting sign-in: %d %s", resp2.StatusCode, body)
		}
		testwait.Recv(t, "turn SSE closed on sign-in eviction", closed)
		testwait.Until(t, "evicted turn removed from keyReqs.turns", func() bool {
			_, exists := turnCount(e, turn)
			return !exists
		})
	})

	t.Run("direct turn revoking own ancestor via HTTP and MCP completes without deadlock", func(t *testing.T) {
		e := newJobsEnv(t)
		e.api.cfg.Ping = time.Hour
		root1 := makeKeyAs(t, e, token, "self-anc-1")
		_, turn1 := mkDirectTurn(t, e, root1, "tok_self_http")

		// Open a sibling SSE stream with turn1, then revoke root1 using turn1 itself.
		req := e.req(t, "GET", "/api/v0/events", nil)
		req.Header.Set("Authorization", "Bearer tok_self_http")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("open sibling SSE: %d", resp.StatusCode)
		}
		closed := make(chan struct{}, 1)
		go func() {
			_, _ = io.Copy(io.Discard, resp.Body)
			closed <- struct{}{}
		}()
		testwait.Until(t, "sibling SSE registered", func() bool {
			n, _ := turnCount(e, turn1)
			return n == 1
		})

		if code, raw := with(t, e, "tok_self_http", "DELETE", "/api/v0/keys/"+root1.ID, ""); code != http.StatusNoContent {
			t.Fatalf("direct turn self-ancestor DELETE: %d %s, want 204", code, raw)
		}
		testwait.Recv(t, "sibling SSE closed after self-ancestor revoke", closed)

		// Also via MCP call_api -> DELETE /api/v0/keys/{root2.ID}: must
		// complete with 204 AND preserve Control's tool.served completion record
		// even though the call revoked its own ancestor key.
		root2 := makeKeyAs(t, e, token, "self-anc-2")
		_, turn2 := mkDirectTurn(t, e, root2, "tok_self_mcp")
		v := callAPI(t, e, "tok_self_mcp", "DELETE", "/api/v0/keys/"+root2.ID, "")
		if dig(v, "result", "isError") == true || resultText(v) != "HTTP 204 No Content" {
			t.Fatalf("direct turn MCP self-ancestor revoke: %v, want HTTP 204 No Content", v)
		}
		var foundServed bool
		for _, ev := range kindEvents(t, e, event.ToolServed) {
			if ev.Turn == turn2 && ev.ToolName == "call_api" && ev.ToolError != nil && !*ev.ToolError && ev.Status == http.StatusNoContent {
				foundServed = true
			}
		}
		if !foundServed {
			t.Fatalf("tool.served missing for completed call_api self-ancestor revoke (turn %s)", turn2)
		}

		// Plain client disconnect on a live key must not clear its keyUse stamp.
		liveKey := makeKeyAs(t, e, token, "live-disconnect")
		if code, raw := with(t, e, liveKey.Key, "GET", "/api/v0/keys", ""); code != http.StatusOK {
			t.Fatalf("live key warm-up: %d %s", code, raw)
		}
		cctx, ccancel := context.WithCancel(context.Background())
		ccancel()
		dreq := httptest.NewRequest("GET", e.srv.URL+"/api/v0/keys", nil).WithContext(cctx)
		dreq.Header.Set("Authorization", "Bearer "+liveKey.Key)
		e.api.ServeHTTP(httptest.NewRecorder(), dreq)
		e.api.keyUse.mu.Lock()
		_, stillStamped := e.api.keyUse.last[liveKey.ID]
		e.api.keyUse.mu.Unlock()
		if !stillStamped {
			t.Fatalf("client disconnect on live key %s cleared its keyUse stamp", liveKey.ID)
		}
	})

	t.Run("fork checkpoint wait returns 401 on ancestor revoke", func(t *testing.T) {
		base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return base }
		e := newJobsEnvAt(t, clock)
		e.api.cfg.Now = clock
		e.api.cfg.TurnWait = time.Hour
		const machine = "con_0123456789abcdef"
		const ref = "fld_0123456789abcdef"

		r, err := e.q.RegisterRunner(queue.DefaultTeam, "fork-runner", nil, queue.HashToken("tok-fork"),
			&queue.Capabilities{
				Wall:      &queue.WallReport{Engine: "srt", Levels: []string{queue.WallCopy, queue.WallSandbox}},
				Machine:   machine,
				Inventory: &queue.Inventory{Turns: queue.Class{Total: 4}, FolderJobs: queue.Class{Total: 4}, CPUs: 4},
				Folders:   []queue.FolderInfo{{Ref: ref, Name: "repo"}},
			})
		if err != nil {
			t.Fatal(err)
		}
		sb := true
		wsID := queue.NewID("ws_")
		sID := "s_fork_wait"
		if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: base,
			Workspace: wsID, FolderRef: ref, Machine: machine, Sandbox: &sb, Mode: store.ModeCopy}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + sID, Kind: event.SessionCreated, Time: base, Session: sID, Workspace: wsID}); err != nil {
			t.Fatal(err)
		}

		root := makeKeyAs(t, e, token, "fork-root")
		child := makeKeyAs(t, e, root.Key, "fork-child")
		j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
			queue.Spec{Session: ids.SessionID(sID), Workspace: ids.WorkspaceID(wsID), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", Prompt: "run"},
			queue.Links{KeyID: child.ID, KeyName: child.Name})
		if err != nil {
			t.Fatal(err)
		}
		_, at, ok, _, err := e.q.Take(r.ID, time.Minute, queue.LaneInteractive)
		if err != nil || !ok {
			t.Fatalf("take fork turn: ok=%v err=%v", ok, err)
		}
		if _, _, err := e.q.Start(r.ID, at.ID, at.Number, time.Minute); err != nil {
			t.Fatal(err)
		}
		e.api.cfg.RunnerTokens = fakeTurns(e.store, map[string]run.Grant{
			"tok_fork_wait": {Session: sID, Turn: j.Turn, Root: sID, Policy: policy.Of(policy.Copy)},
		})

		type resp struct {
			code int
			body string
		}
		done := make(chan resp, 1)
		go func() {
			req := httptest.NewRequest("POST", e.srv.URL+"/api/v0/workspaces", strings.NewReader(`{"from":{}}`))
			req.Header.Set("Authorization", "Bearer tok_fork_wait")
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			e.api.ServeHTTP(rec, req)
			done <- resp{rec.Code, rec.Body.String()}
		}()

		testwait.Until(t, "checkpoint ask queued", func() bool {
			asks, err := e.q.AttemptCheckpoints(r.ID, at.ID, at.Number)
			return err == nil && len(asks) > 0
		})
		seqBefore := e.store.Last()
		if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+root.ID, ""); code != http.StatusNoContent {
			t.Fatalf("revoke fork-root: %d %s", code, raw)
		}
		got := testwait.Recv(t, "fork request returns 401", done)
		if got.code != http.StatusUnauthorized {
			t.Fatalf("POST /api/v0/workspaces canceled by ancestor revoke: %d %s, want 401", got.code, got.body)
		}
		recs, _, err := e.store.Page(seqBefore, store.Filter{}, 100, store.PageBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range recs {
			if r.Kind == event.WorkspaceCreated {
				t.Fatalf("workspace created after ancestor revoke: %+v", r)
			}
		}
	})
}

// GET routes that enqueue runner jobs or append durable events must also check
// the caller's maker chain: changes preview (job + changes.previewed append),
// folder home-files (KindHome), and turn processes (KindProcesses).
func TestGETWorkRoutesRefuseRevokedKey(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return base }
	e := newJobsEnvAt(t, clock)
	e.api.cfg.Now = clock
	e.api.cfg.TurnWait = time.Hour // never race a short wall-clock timeout under -race
	const machine = "con_0123456789abcdef"
	const ref = "fld_0123456789abcdef"

	r, err := e.q.RegisterRunner(queue.DefaultTeam, "work-runner", nil, queue.HashToken("tok-work"),
		&queue.Capabilities{
			Wall:      &queue.WallReport{Engine: "srt", Levels: []string{queue.WallCopy, queue.WallSandbox}},
			Machine:   machine,
			Inventory: &queue.Inventory{Turns: queue.Class{Total: 4}, FolderJobs: queue.Class{Total: 4}, CPUs: 4},
			Folders:   []queue.FolderInfo{{Ref: ref, Name: "repo"}},
		})
	if err != nil {
		t.Fatal(err)
	}

	// Seed a workspace with one finished copy turn so preview, home-files, and
	// turn processes all reach their job-enqueuing paths.
	sb := true
	wsID := queue.NewID("ws_")
	sID := "s_getwork"
	if _, err := e.store.AppendOnce(event.Event{ID: "wc_" + wsID, Kind: event.WorkspaceCreated, Time: base,
		Workspace: wsID, FolderRef: ref, Machine: machine, Sandbox: &sb, Mode: store.ModeCopy}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AppendOnce(event.Event{ID: "sc_" + sID, Kind: event.SessionCreated, Time: base, Session: sID, Workspace: wsID}); err != nil {
		t.Fatal(err)
	}
	j, _, err := e.q.Create(queue.DefaultTeam, queue.KindTurn, "",
		queue.Spec{Session: ids.SessionID(sID), Workspace: ids.WorkspaceID(wsID), FolderRef: ref, Machine: machine, Isolate: true, Harness: "claude", Prompt: "work"},
		queue.Links{})
	if err != nil {
		t.Fatal(err)
	}
	_, at, ok, _, err := e.q.Take(r.ID, time.Minute, queue.LaneInteractive)
	if err != nil || !ok {
		t.Fatalf("take turn: ok=%v err=%v", ok, err)
	}
	if _, _, err := e.q.Start(r.ID, at.ID, at.Number, time.Minute); err != nil {
		t.Fatal(err)
	}
	cs := strings.Repeat("b", 64)
	if _, err := e.q.End(r.ID, at.ID, at.Number, queue.Finish{
		Status:    queue.Finished,
		Session:   sID,
		Result:    []byte(`{"changeset":"` + cs + `","checkpoint":"cp1"}`),
		Workspace: &queue.Workspace{Kind: queue.WorkspaceCopy, FolderRef: ref},
	}); err != nil {
		t.Fatal(err)
	}
	var pf applied.Fold
	pf.Started(j.Turn)
	pf.Changed(j.Turn, cs, "cp1")
	e.q.ReadAppliedWith(func(ws ids.WorkspaceID) (applied.State, error) {
		if ws == ids.WorkspaceID(wsID) {
			return pf.State(), nil
		}
		return applied.State{Mark: -1}, nil
	})

	answerFolderJob := func(t *testing.T, kind string, beforeEnd func(), res queue.Result) <-chan error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			var got queue.Job
			var at queue.Attempt
			testwait.Until(t, "folder job "+string(kind)+" queued", func() bool {
				j, a, ok, _, err := e.q.Take(r.ID, time.Minute, queue.LaneFolders)
				if err != nil || !ok {
					return false
				}
				got, at = j, a
				return true
			})
			if got.Kind != kind {
				done <- fmt.Errorf("took kind %s, want %s", got.Kind, kind)
				return
			}
			if _, _, err := e.q.Start(r.ID, at.ID, at.Number, time.Minute); err != nil {
				done <- err
				return
			}
			if beforeEnd != nil {
				beforeEnd()
			}
			raw, _ := json.Marshal(res)
			_, err := e.q.End(r.ID, at.ID, at.Number, queue.Finish{Status: queue.Finished, Result: raw})
			done <- err
		}()
		return done
	}

	t.Run("changes preview refused at handler entry and mid-preview before append", func(t *testing.T) {
		gone := makeKeyAs(t, e, token, "prev-gone")
		var seqBefore int64
		rec := serveHooked(t, e, gone.Key, "GET", "/api/v0/workspaces/"+wsID+"/changes", "", nil, func() {
			if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
				t.Fatalf("revoke: %d %s", code, raw)
			}
			seqBefore = e.store.Last()
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET changes (revoked at entry): %d %s, want 401", rec.Code, rec.Body.String())
		}
		if js, err := e.q.List(queue.DefaultTeam, queue.Filter{Kind: queue.KindPreview}, 10); err != nil || len(js) != 0 {
			t.Fatalf("preview jobs after entry revoke: %d %v, want 0", len(js), err)
		}
		if e.store.Last() != seqBefore {
			t.Fatalf("event appended after preview entry revoke: seq %d -> %d", seqBefore, e.store.Last())
		}
		if _, _, found, err := e.store.LatestPreview(wsID); err != nil || found {
			t.Fatalf("preview event appended after entry revoke: found=%v err=%v", found, err)
		}
		// Direct queue revoke leaves r.Context() uncanceled so previews.enter
		// succeeds and Queue.PreviewBy itself must refuse inside its tx.
		directGone := makeKeyAs(t, e, token, "prev-direct-gone")
		rec = serveHooked(t, e, directGone.Key, "GET", "/api/v0/workspaces/"+wsID+"/changes", "", nil, func() {
			if _, err := e.q.RevokeKey(queue.DefaultTeam, directGone.ID, base); err != nil {
				t.Fatalf("RevokeKey: %v", err)
			}
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET changes (direct queue revoke at entry): %d %s, want 401", rec.Code, rec.Body.String())
		}
		if js, err := e.q.List(queue.DefaultTeam, queue.Filter{Kind: queue.KindPreview}, 10); err != nil || len(js) != 0 {
			t.Fatalf("preview jobs after direct queue revoke: %d %v, want 0", len(js), err)
		}

		// Now revoke directly in the queue WHILE the preview job is running
		// (after PreviewBy succeeded, before Store.Append(ChangesPreviewed)).
		mid := makeKeyAs(t, e, token, "prev-mid")
		p := queue.PreviewResult{Files: []queue.PreviewFile{{Path: "a.txt", Change: "modified"}}, Count: 1}
		runnerDone := answerFolderJob(t, queue.KindPreview, func() {
			if _, err := e.q.RevokeKey(queue.DefaultTeam, mid.ID, base); err != nil {
				t.Errorf("RevokeKey mid-preview: %v", err)
			}
		}, queue.Result{Preview: &p})
		code, raw := with(t, e, mid.Key, "GET", "/api/v0/workspaces/"+wsID+"/changes", "")
		if err := testwait.Recv(t, "preview runner finishes", runnerDone); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusUnauthorized {
			t.Fatalf("GET changes (revoked mid-preview): %d %s, want 401", code, raw)
		}
		if _, _, found, err := e.store.LatestPreview(wsID); err != nil || found {
			t.Fatalf("changes.previewed appended despite mid-preview revoke: found=%v err=%v", found, err)
		}

		// Live control succeeds and stores changes.previewed.
		live := makeKeyAs(t, e, token, "prev-live")
		runnerDone = answerFolderJob(t, queue.KindPreview, nil, queue.Result{Preview: &p})
		code, raw = with(t, e, live.Key, "GET", "/api/v0/workspaces/"+wsID+"/changes", "")
		if err := testwait.Recv(t, "live preview runner finishes", runnerDone); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK {
			t.Fatalf("GET changes (live): %d %s, want 200", code, raw)
		}
		if _, _, found, err := e.store.LatestPreview(wsID); err != nil || !found {
			t.Fatalf("live changes.previewed not stored: found=%v err=%v", found, err)
		}
	})

	t.Run("home-files refused at handler entry", func(t *testing.T) {
		gone := makeKeyAs(t, e, token, "home-gone")
		rec := serveHooked(t, e, gone.Key, "GET", "/api/v0/folders/"+ref+"/home-files", "", nil, func() {
			if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
				t.Fatalf("revoke: %d %s", code, raw)
			}
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET home-files (revoked): %d %s, want 401", rec.Code, rec.Body.String())
		}
		if js, err := e.q.List(queue.DefaultTeam, queue.Filter{Kind: queue.KindHome}, 10); err != nil || len(js) != 0 {
			t.Fatalf("home jobs after revoke: %d %v, want 0", len(js), err)
		}
		live := makeKeyAs(t, e, token, "home-live")
		runnerDone := answerFolderJob(t, queue.KindHome, nil, queue.Result{Home: []queue.HomeFile{{Path: "~/.gitconfig", Kind: "file", Size: 7}}})
		code, raw := with(t, e, live.Key, "GET", "/api/v0/folders/"+ref+"/home-files", "")
		if err := testwait.Recv(t, "home runner finishes", runnerDone); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK {
			t.Fatalf("GET home-files (live): %d %s, want 200", code, raw)
		}
	})

	t.Run("turn processes refused at handler entry", func(t *testing.T) {
		gone := makeKeyAs(t, e, token, "procs-gone")
		rec := serveHooked(t, e, gone.Key, "GET", "/api/v0/turns/"+j.Turn+"/processes", "", nil, func() {
			if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+gone.ID, ""); code != http.StatusNoContent {
				t.Fatalf("revoke: %d %s", code, raw)
			}
		})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET processes (revoked): %d %s, want 401", rec.Code, rec.Body.String())
		}
		if js, err := e.q.List(queue.DefaultTeam, queue.Filter{Kind: queue.KindProcesses}, 10); err != nil || len(js) != 0 {
			t.Fatalf("processes jobs after revoke: %d %v, want 0", len(js), err)
		}
		live := makeKeyAs(t, e, token, "procs-live")
		runnerDone := answerFolderJob(t, queue.KindProcesses, nil, queue.Result{Processes: &queue.ProcessList{Processes: []queue.TurnProcess{}}})
		code, raw := with(t, e, live.Key, "GET", "/api/v0/turns/"+j.Turn+"/processes", "")
		if err := testwait.Recv(t, "processes runner finishes", runnerDone); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK {
			t.Fatalf("GET processes (live): %d %s, want 200", code, raw)
		}
	})
}
