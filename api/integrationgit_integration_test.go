//go:build integration

package api

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/testwait"
)

// gitEnv is an integration env with a git integration gh added, its rules
// shaped by shape.
func gitEnv(t *testing.T, shape func(*settings.Policy)) (*env, *fakeService) {
	t.Helper()
	e, f := integrationEnvWith(t, time.Hour, shape)
	if code, raw := with(t, e, token, "POST", "/api/v0/integrations", intBody(f, f.srv.URL)); code != http.StatusCreated {
		t.Fatalf("add: %d %s", code, raw)
	}
	return e, f
}

// gitCallEvents are the events of kind of the calls named tool.
func gitCallEvents(t *testing.T, e *env, kind event.Kind, tool string) []event.Event {
	t.Helper()
	var out []event.Event
	for _, ev := range intEvents(t, e, kind) {
		if ev.ToolName == tool {
			out = append(out, ev)
		}
	}
	return out
}

// decide answers the approval ev as a person does.
func decide(e *env, ev event.Event, text string) {
	e.api.changed(event.Event{Kind: event.ApprovalDecided, Session: "s1", Turn: "t_1", Approval: ev.Approval, Text: text}, "")
}

// askingGit runs git as intGitTry does, with an askpass that notes it was
// run: git asking for a user name or a password.
func askingGit(t *testing.T, dir string, args ...string) (out string, ok, asked bool) {
	t.Helper()
	bin := t.TempDir()
	note := filepath.Join(bin, "asked")
	ask := filepath.Join(bin, "ask")
	if err := os.WriteFile(ask, []byte("#!/bin/sh\necho x >'"+note+"'\necho x\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_ASKPASS="+ask)
	b, err := cmd.CombinedOutput()
	_, statErr := os.Stat(note)
	return string(b), err == nil, statErr == nil
}

// What the service answers instead of git's own reaches real git as fixed
// words it shows, and git never asks for a password: 401 too, which it
// would ask for were it passed on. A failed push shows its status alone,
// since git prints no body of one.
func TestGitShowsWhyAndNeverAsks(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	gitBackend(t, f)
	clone, _ := boxClone(t, e, mcpWriteTok)
	backend := f.git
	away := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a redirect was followed") }))
	defer away.Close()
	remote := e.srv.URL + "/api/v0/integrations/gh/git/o/r.git"
	auth := "http.extraHeader=Authorization: Bearer " + mcpWriteTok
	for _, c := range []struct {
		name   string
		status int
		ctype  string
		words  string
		push   string // what git shows of a push whose POST is so answered
	}{
		{"401", 401, "text/plain", "remote: the integration's service refused the token (401)", "HTTP 502"},
		{"403", 403, "text/plain", "remote: the integration's service refused the request (403)", "HTTP 403"},
		{"404", 404, "text/plain", "remote: the integration's service has no such repository", "HTTP 404"},
		{"301", 301, "text/html", "remote: the integration's service sent the request elsewhere", "HTTP 502"},
		{"a sign-in page", 200, "text/html", "remote: the integration's service answered with something that is not git's", "HTTP 502"},
	} {
		answer := func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", c.ctype)
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			if c.status == 301 {
				w.Header().Set("Location", away.URL+"/o/r.git/info/refs?service=git-upload-pack")
			}
			w.WriteHeader(c.status)
			io.WriteString(w, "SERVICEWORDS "+r.Header.Get("Authorization"))
		}
		f.setGit(answer)
		for _, args := range [][]string{{"-c", auth, "ls-remote", remote}, {"push", "origin", "agent/x"}} {
			out, ok, asked := askingGit(t, clone, args...)
			if ok || asked || !strings.Contains(out, c.words) || strings.Contains(out, "SERVICEWORDS") || strings.Contains(out, intMarked) {
				t.Errorf("%s: git %s: ok %v, asked %v: %s", c.name, args[len(args)-2], ok, asked, out)
			}
		}
		// The refs list passes, the push itself does not.
		f.setGit(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				answer(w, r)
				return
			}
			backend.ServeHTTP(w, r)
		})
		out, ok, asked := askingGit(t, clone, "push", "origin", "agent/x")
		if ok || asked || !strings.Contains(out, c.push) || strings.Contains(out, "SERVICEWORDS") {
			t.Errorf("%s: the push: ok %v, asked %v: %s", c.name, ok, asked, out)
		}
		evs := gitCallEvents(t, e, event.IntegrationCompleted, "gh_git_push")
		if last := evs[len(evs)-1]; last.Status != c.status || last.Error == "" || last.IntegrationBytes != 0 || last.IntegrationSent == 0 || last.Repository != "o/r" {
			t.Errorf("%s: recorded %+v", c.name, last)
		}
	}
}

// The rules decide git by two names before anything leaves. A forbidden
// push is refused at its refs list, where git shows why, and at the push
// itself; a forbidden read stops both. Neither reaches the service.
func TestGitRulesForbid(t *testing.T) {
	for _, c := range []struct {
		forbid      string
		fetch, push bool // which works
	}{
		{"", true, true},
		{"tool:gh_git_push", true, false},
		{"tool:gh_git_read", false, false},
	} {
		t.Run("forbid "+c.forbid, func(t *testing.T) {
			e, f := gitEnv(t, func(p *settings.Policy) {
				if c.forbid != "" {
					p.Forbid = []string{c.forbid}
				}
			})
			gitBackend(t, f)
			// The person's own key is not held to the rules: it clones.
			clone, _ := boxClone(t, e, token)
			intGit(t, clone, "config", "http.extraHeader", "Authorization: Bearer "+mcpWriteTok)
			before := f.count()
			out, ok := intGitTry(t, clone, "fetch", "origin")
			if ok != c.fetch || (!ok && !strings.Contains(out, "remote: Refused by the AgentBus gateway")) {
				t.Errorf("fetch: %v %s", ok, out)
			}
			if !c.fetch && f.count() != before {
				t.Error("a forbidden fetch reached the service")
			}
			before = f.count()
			out, ok = intGitTry(t, clone, "push", "origin", "agent/x")
			if ok != c.push || (!ok && !strings.Contains(out, "remote: Refused by the AgentBus gateway")) {
				t.Errorf("push: %v %s", ok, out)
			}
			if !c.push && f.count() != before {
				t.Error("a forbidden push reached the service")
			}
			if c.push {
				return
			}
			for _, path := range []string{"git-receive-pack", "git-upload-pack"} {
				r := e.req(t, "POST", "/api/v0/integrations/gh/git/o/r.git/"+path, strings.NewReader("0000"))
				r.Header.Set("Authorization", "Bearer "+mcpWriteTok)
				r.Header.Set("Content-Type", "application/x-"+path+"-request")
				resp, _ := do(t, r)
				want := (path == "git-receive-pack" && c.forbid == "tool:gh_git_push") || (path == "git-upload-pack" && c.forbid == "tool:gh_git_read")
				if want && resp.StatusCode != http.StatusForbidden {
					t.Errorf("a forbidden %s: %d", path, resp.StatusCode)
				}
			}
		})
	}
}

// count is how many requests reached f.
func (f *fakeService) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

// A key a turn made is held to the rules a turn is: one that may not use the
// integration's git gets nothing of it, and nothing leaves.
func TestGitKeyThatMayNotUseIt(t *testing.T) {
	e, f := gitEnv(t, func(p *settings.Policy) { p.Forbid = []string{"tool:gh_git_read", "tool:gh_git_push"} })
	gitBackend(t, f)
	made := makeKeyAs(t, e, intDirectTok, "made by a turn").Key
	before := f.count()
	out, ok := intGitTry(t, t.TempDir(), "-c", "http.extraHeader=Authorization: Bearer "+made, "clone", e.srv.URL+"/api/v0/integrations/gh/git/o/r.git")
	if ok || !strings.Contains(out, "remote: Refused by the AgentBus gateway") || f.count() != before {
		t.Fatalf("%v %s, %d requests", ok, out, f.count()-before)
	}
}

// An ask holds a push for a person before its body is read, and shows the
// repository; the refs list before it asks nothing. Refused, nothing of the
// push leaves; allowed, it lands. A read that asks is held the same way.
func TestGitAskHoldsAPush(t *testing.T) {
	e, f := gitEnv(t, func(p *settings.Policy) { p.Ask = []string{"tool:gh_git_push"} })
	bare := gitBackend(t, f)
	clone, id := boxClone(t, e, mcpWriteTok)
	done := make(chan string, 1)
	push := func() {
		out, ok := intGitTry(t, clone, "push", "origin", "agent/x")
		if ok {
			out = "pushed " + out
		}
		done <- out
	}
	for i, c := range []struct{ answer, want string }{{"refused by a person", "HTTP 403"}, {"allowed once by a person", "pushed "}} {
		go push()
		var evs []event.Event
		testwait.Until(t, "the push is held", func() bool {
			evs = intEvents(t, e, event.ApprovalRequested)
			return len(evs) == i+1
		})
		if evs[i].ToolName != "gh_git_push" || !strings.Contains(evs[i].Text, `"repository":"o/r"`) {
			t.Fatalf("the approval: %+v", evs[i])
		}
		if len(f.sent()) != 0 {
			t.Fatal("a held push reached the service")
		}
		decide(e, evs[i], c.answer)
		if out := testwait.Recv(t, "the push ends", done); !strings.Contains(out, c.want) {
			t.Fatalf("%s: %s", c.answer, out)
		}
	}
	if at := intGit(t, bare, "rev-parse", "refs/heads/agent/x"); at != id || len(f.sent()) != 1 {
		t.Fatalf("the service's agent/x %s, pushed %s in %d pushes", at, id, len(f.sent()))
	}
}

// git sends a push over http.postBuffer as two requests, a flush alone and
// then the push, so an ask holds each. What the docs say of it.
func TestGitAsksTwiceForALargePush(t *testing.T) {
	e, f := gitEnv(t, func(p *settings.Policy) { p.Ask = []string{"tool:gh_git_push"} })
	gitBackend(t, f)
	clone, _ := boxClone(t, e, mcpWriteTok)
	for i, buffer := range []string{"65536", "10485760"} {
		if err := os.WriteFile(filepath.Join(clone, "big"+buffer), incompressible(300<<10, byte(i)), 0o644); err != nil {
			t.Fatal(err)
		}
		intGit(t, clone, "add", ".")
		intGit(t, clone, "commit", "-q", "-m", "big")
		before := len(intEvents(t, e, event.ApprovalRequested))
		done := make(chan string, 1)
		go func() {
			out, ok := intGitTry(t, clone, "-c", "http.postBuffer="+buffer, "push", "origin", "agent/x")
			if ok {
				out = "pushed " + out
			}
			done <- out
		}()
		want := []int{2, 1}[i]
		for n := 1; n <= want; n++ {
			testwait.Until(t, "the push is held", func() bool { return len(intEvents(t, e, event.ApprovalRequested)) == before+n })
			decide(e, intEvents(t, e, event.ApprovalRequested)[before+n-1], "allowed once by a person")
		}
		if out := testwait.Recv(t, "the push ends", done); !strings.HasPrefix(out, "pushed") {
			t.Fatalf("http.postBuffer %s: %s", buffer, out)
		}
		if got := len(intEvents(t, e, event.ApprovalRequested)) - before; got != want {
			t.Errorf("http.postBuffer %s: asked %d times, want %d", buffer, got, want)
		}
	}
}

// incompressible is n bytes that do not pack small, the same each time.
func incompressible(n int, seed byte) []byte {
	out := make([]byte, n)
	x := uint64(seed) + 88172645463325252
	for i := range out {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
		out[i] = byte(x)
	}
	return out
}

// A request started under one integration never sends the secret of another:
// a push held for a person while the integration is removed, its secret set
// again and the integration added at another host, once allowed, sends
// nothing. A push started after takes the new secret to the new host.
func TestGitHeldPushNeverTakesANewSecret(t *testing.T) {
	e, f := gitEnv(t, func(p *settings.Policy) { p.Ask = []string{"tool:gh_git_push"} })
	bare := gitBackend(t, f)
	clone, id := boxClone(t, e, mcpWriteTok)
	done := make(chan string, 1)
	push := func() {
		out, ok := intGitTry(t, clone, "push", "origin", "agent/x")
		if ok {
			out = "pushed " + out
		}
		done <- out
	}
	held := func(n int) event.Event {
		t.Helper()
		var evs []event.Event
		testwait.Until(t, "the push is held", func() bool {
			evs = intEvents(t, e, event.ApprovalRequested)
			return len(evs) == n
		})
		return evs[n-1]
	}
	go push()
	first := held(1)
	if code, raw := with(t, e, token, "DELETE", "/api/v0/integrations/gh", ""); code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", code, raw)
	}
	v, err := credentials.NewValue([]byte(intRotated))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.api.cfg.Secrets.Set(mustSecretName(t, "integration/gh"), v, credentials.Write{Expect: credentials.Expect{None: true}}); err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(f.srv.URL, "127.0.0.1", "localhost", 1)
	if code, raw := with(t, e, token, "POST", "/api/v0/integrations", intBody(f, other)); code != http.StatusCreated {
		t.Fatalf("add again: %d %s", code, raw)
	}
	decide(e, first, "allowed once by a person")
	if got := testwait.Recv(t, "the held push ends", done); !strings.Contains(got, "HTTP 502") || len(f.sent()) != 0 {
		t.Fatalf("the held push: %s; %d reached the service", got, len(f.sent()))
	}
	evs := gitCallEvents(t, e, event.IntegrationCompleted, "gh_git_push")
	if len(evs) != 1 || evs[0].Status != 0 || !strings.Contains(evs[0].Error, credentials.NotBound) {
		t.Fatalf("recorded %+v", evs)
	}
	go push()
	decide(e, held(2), "allowed once by a person")
	if got := testwait.Recv(t, "the second push ends", done); !strings.HasPrefix(got, "pushed") || len(f.sent()) != 1 ||
		!strings.HasPrefix(f.sent()[0], "localhost:") || !strings.HasSuffix(f.sent()[0], intBasic(intRotated)) {
		t.Fatalf("the new push: %s; %d reached the service", got, len(f.sent()))
	}
	if at := intGit(t, bare, "rev-parse", "refs/heads/agent/x"); at != id {
		t.Fatalf("the service's agent/x %s, pushed %s", at, id)
	}
}

// A request under way when its integration is removed goes on to its end;
// the next finds none.
func TestGitUnderWayOutlivesTheIntegration(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	begun, release := make(chan struct{}), make(chan struct{})
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		io.WriteString(w, "one ")
		http.NewResponseController(w).Flush()
		close(begun)
		<-release
		io.WriteString(w, "two")
	})
	got := make(chan string, 1)
	get := func() *http.Request {
		r := e.req(t, "GET", "/api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack", nil)
		r.Header.Set("Authorization", "Bearer "+mcpWriteTok)
		return r
	}
	first := get()
	go func() {
		resp, err := http.DefaultClient.Do(first)
		if err != nil {
			got <- "no answer"
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			b = append(b, " cut"...)
		}
		got <- string(b)
	}()
	testwait.Recv(t, "the answer begins", begun)
	if code, raw := with(t, e, token, "DELETE", "/api/v0/integrations/gh", ""); code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", code, raw)
	}
	if resp, _ := do(t, get()); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a request after the removal: %d", resp.StatusCode)
	}
	close(release)
	if s := testwait.Recv(t, "the request ends", got); s != "one two" {
		t.Fatalf("the request under way got %q", s)
	}
}

// deadlined is a listener whose connections have their read deadlines on the
// test's clock: pass moves it on, and a connection whose deadline is then
// over ends, as the system ends its reads.
type deadlined struct {
	net.Listener
	mu    sync.Mutex
	conns []*deadlinedConn
}

type deadlinedConn struct {
	net.Conn
	l     *deadlined
	until time.Time // under l.mu
}

func (l *deadlined) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	d := &deadlinedConn{Conn: c, l: l}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conns = append(l.conns, d)
	return d, nil
}

func (c *deadlinedConn) SetReadDeadline(t time.Time) error {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	c.until = t
	if !t.IsZero() && t.Before(time.Now()) {
		c.Conn.Close()
	}
	return nil
}

// pass moves the clock on by d, and says how many connections it ended.
func (l *deadlined) pass(d time.Duration) (ended int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		if !c.until.IsZero() && c.until.Before(time.Now().Add(d)) {
			c.Conn.Close()
			ended++
		}
	}
	return ended
}

// A push that keeps moving is never cut by a read deadline, however slow:
// not while it is held for a person, not half way through its body, not
// while the service takes its time to answer. The deadline a request's body
// starts with (it cut a push at 30 minutes before) goes once it is
// admitted, and one of another route still ends at its own.
func TestGitSlowPushOutlivesTheReadDeadline(t *testing.T) {
	e, f := gitEnv(t, func(p *settings.Policy) { p.Ask = []string{"tool:gh_git_push"} })
	e.api.cfg.AnyHost = true
	l := &deadlined{}
	srv := httptest.NewUnstartedServer(e.api)
	l.Listener, srv.Listener = srv.Listener, l
	srv.Start()
	t.Cleanup(srv.Close)

	half, answering, answer := make(chan struct{}), make(chan struct{}), make(chan struct{})
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 4)
		_, _ = io.ReadFull(r.Body, b)
		close(half)
		rest, err := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
		if err == nil {
			w.Write(append(b, rest...))
		}
		http.NewResponseController(w).Flush()
		close(answering)
		<-answer
		io.WriteString(w, " taken")
	})
	pr, pw := io.Pipe()
	r, _ := http.NewRequest("POST", srv.URL+"/api/v0/integrations/gh/git/o/r.git/git-receive-pack", pr)
	r.Header.Set("Authorization", "Bearer "+mcpWriteTok)
	r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	got := make(chan string, 1)
	go func() {
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			pr.CloseWithError(err)
			got <- "no answer: " + err.Error()
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			b = append(b, " cut"...)
		}
		got <- string(b)
	}()
	var held []event.Event
	testwait.Until(t, "the push is held", func() bool {
		held = intEvents(t, e, event.ApprovalRequested)
		return len(held) == 1
	})
	decide(e, held[0], "allowed once by a person")
	io.WriteString(pw, "half")
	testwait.Recv(t, "half the push arrives", half)
	if n := l.pass(24 * time.Hour); n != 0 {
		t.Fatalf("a day on, half way through the body, %d connections ended", n)
	}
	io.WriteString(pw, " and half")
	pw.Close()
	testwait.Recv(t, "the answer begins", answering)
	if n := l.pass(24 * time.Hour); n != 0 {
		t.Fatalf("a day on, half way through the answer, %d connections ended", n)
	}
	close(answer)
	if s := testwait.Recv(t, "the push ends", got); s != "half and half taken" {
		t.Fatalf("the push got %q", s)
	}

	// The clock works: another route's slow body ends at its deadline.
	pr2, pw2 := io.Pipe()
	defer pw2.Close()
	r2, _ := http.NewRequest("POST", srv.URL+"/api/v0/keys", pr2)
	r2.Header.Set("Authorization", "Bearer "+token)
	go func() {
		if resp, err := http.DefaultClient.Do(r2); err == nil {
			resp.Body.Close()
		}
	}()
	io.WriteString(pw2, "{")
	testwait.Until(t, "the other route's body to end at its deadline", func() bool { return l.pass(24*time.Hour) > 0 })
}

// A request cut half way, by the turn or by the service, is recorded as cut,
// and neither side reads what it got as whole.
func TestGitCutHalfWayIsRecorded(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	last := func(tool string, n int) event.Event {
		t.Helper()
		var evs []event.Event
		testwait.Until(t, "the end is recorded", func() bool {
			evs = gitCallEvents(t, e, event.IntegrationCompleted, tool)
			return len(evs) == n
		})
		return evs[n-1]
	}
	// The service cuts its answer: the turn's connection ends uncleanly.
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		io.WriteString(w, "HALF")
		http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	})
	r := e.req(t, "GET", "/api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack", nil)
	r.Header.Set("Authorization", "Bearer "+mcpWriteTok)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "HALF" || err == nil {
		t.Fatalf("the turn read %q as whole", b)
	}
	if ev := last("gh_git_read", 1); ev.Status != 200 || ev.IntegrationBytes != 4 || !strings.Contains(ev.Error, "before it was whole") {
		t.Fatalf("recorded %+v", ev)
	}

	// The turn cuts its push: the service sees a body that broke.
	broke, half := make(chan bool, 1), make(chan struct{})
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadFull(r.Body, make([]byte, 4))
		close(half)
		_, err := io.ReadAll(r.Body)
		broke <- err != nil
	})
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "POST /api/v0/integrations/gh/git/o/r.git/git-receive-pack HTTP/1.1\r\nHost: "+strings.TrimPrefix(e.srv.URL, "http://")+
		"\r\nAuthorization: Bearer "+mcpWriteTok+"\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 8\r\n\r\nHALF")
	testwait.Recv(t, "half the push arrives", half)
	conn.Close()
	if !testwait.Recv(t, "the service's read ends", broke) {
		t.Fatal("the service read half a push as a whole one")
	}
	if ev := last("gh_git_push", 1); ev.Status != 0 || ev.IntegrationSent != 4 || ev.Error == "" {
		t.Fatalf("recorded %+v", ev)
	}
}

// A request ends when its key is revoked, though its caller holds the
// connection open and reads nothing, so a write of the answer waits.
func TestGitEndsWithItsKey(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	begun := make(chan struct{})
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
		close(begun)
		for b := make([]byte, 32<<10); ; { // until control stops taking it
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})
	key := makeKeyAs(t, e, token, "git")
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "GET /api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: "+
		strings.TrimPrefix(e.srv.URL, "http://")+"\r\nAuthorization: Bearer "+key.Key+"\r\n\r\n")
	testwait.Recv(t, "the answer begins", begun)
	if code, raw := with(t, e, token, "DELETE", "/api/v0/keys/"+key.ID, ""); code/100 != 2 {
		t.Fatalf("revoke: %d %s", code, raw)
	}
	testwait.Until(t, "the request to end with its key", func() bool {
		evs := gitCallEvents(t, e, event.IntegrationCompleted, "gh_git_read")
		return len(evs) == 1 && evs[0].Error != ""
	})
}

// git's path is for git: call_api, which holds an answer whole, gets none.
func TestGitNotThroughCallAPI(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	gitBackend(t, f)
	before := f.count()
	_, v := rpc(t, e, mcpWriteTok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"call_api","arguments":{"method":"GET","path":"/api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack"}}}`)
	if dig(v, "result", "isError") != true || f.count() != before {
		t.Fatalf("%v, %d requests", v, f.count()-before)
	}
}

// Only git's own requests pass, whatever way a path is written: the rest are
// 404, and nothing leaves.
func TestGitOtherPathsAre404(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	gitBackend(t, f)
	before := f.count()
	for _, p := range []string{"o/r.git/HEAD", "o/r.git/info/refs", "o/r.git/info/refs?service=git-upload-pack&a=b",
		"o%2Fr.git/info/refs?service=git-upload-pack", "o/r.git%2Finfo/refs?service=git-upload-pack",
		"o/%2e%2e/x.git/info/refs?service=git-upload-pack", "o/%72.git/info/refs?service=git-upload-pack"} {
		r := e.req(t, "GET", "/api/v0/integrations/gh/git/"+p, nil)
		r.Header.Set("Authorization", "Bearer "+mcpWriteTok)
		if resp, raw := do(t, r); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d %s", p, resp.StatusCode, raw)
		}
	}
	if f.count() != before {
		t.Fatalf("%d requests left", f.count()-before)
	}
}

// Requests whose service stays silent take one caller's places and no more:
// the next is refused with words git shows, and nothing leaves for it.
// Another caller's still go, and a place is free again once a request ends.
func TestGitPlacesAreBounded(t *testing.T) {
	e, f := gitEnv(t, func(*settings.Policy) {})
	var silent atomic.Int64
	quiet := make(chan struct{})
	f.setGit(func(w http.ResponseWriter, r *http.Request) {
		silent.Add(1)
		select {
		case <-quiet:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNotFound)
	})
	host := strings.TrimPrefix(e.srv.URL, "http://")
	open := func(key string) net.Conn {
		conn, err := net.Dial("tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		io.WriteString(conn, "GET /api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: "+host+"\r\nAuthorization: Bearer "+key+"\r\n\r\n")
		return conn
	}
	key, other := makeKeyAs(t, e, token, "one"), makeKeyAs(t, e, token, "two")
	var conns []net.Conn
	for range MaxGitCallsEach {
		conns = append(conns, open(key.Key))
	}
	testwait.Until(t, "every place to be taken", func() bool { return silent.Load() == MaxGitCallsEach })
	asked := len(gitCallEvents(t, e, event.IntegrationRequested, "gh_git_read"))
	code, raw := with(t, e, key.Key, "GET", "/api/v0/integrations/gh/git/o/r.git/info/refs?service=git-upload-pack", "")
	if code != http.StatusTooManyRequests || !strings.Contains(raw, tooManyOwnGit) {
		t.Fatalf("one past the limit: %d %s", code, raw)
	}
	if n := len(gitCallEvents(t, e, event.IntegrationRequested, "gh_git_read")); n != asked || silent.Load() != MaxGitCallsEach {
		t.Fatalf("the refused request left: %d recorded, %d at the service", n, silent.Load())
	}
	open(other.Key)
	testwait.Until(t, "another caller's request to go", func() bool { return silent.Load() == MaxGitCallsEach+1 })
	conns[0].Close()
	testwait.Until(t, "the closed request to end", func() bool {
		return len(gitCallEvents(t, e, event.IntegrationCompleted, "gh_git_read")) == 1
	})
	testwait.Until(t, "its place to be free", func() bool {
		e.api.gitPlaces.mu.Lock()
		defer e.api.gitPlaces.mu.Unlock()
		return e.api.gitPlaces.n == MaxGitCallsEach
	})
	open(key.Key)
	testwait.Until(t, "the free place to be taken", func() bool { return silent.Load() == MaxGitCallsEach+2 })
	close(quiet)
	testwait.Until(t, "every place to be given back", func() bool {
		e.api.gitPlaces.mu.Lock()
		defer e.api.gitPlaces.mu.Unlock()
		return e.api.gitPlaces.n == 0 && len(e.api.gitPlaces.by) == 0
	})
}

// All callers together have MaxGitCalls places; a turn's are its own, not
// its key's.
func TestGitPlacesOfAllCallers(t *testing.T) {
	var g gitPlaces
	turn := func(i int) *caller {
		c := &caller{}
		c.KeyID, c.Turn = "key_1", "t_"+strconv.Itoa(i)
		return c
	}
	var frees []func()
	for i := range MaxGitCalls {
		free, full := g.enter(turn(i / MaxGitCallsEach))
		if full != "" {
			t.Fatalf("place %d: %s", i, full)
		}
		frees = append(frees, free)
	}
	if _, full := g.enter(turn(MaxGitCalls)); full != tooManyGit {
		t.Fatalf("one past all places: %q", full)
	}
	frees[0]()
	if _, full := g.enter(turn(MaxGitCalls)); full != "" {
		t.Fatalf("after one ended: %s", full)
	}
}

// The turn has paused its push when the service answers, or goes away. The
// turn gets that answer whole, or words that say why there is none, though it
// never sends the rest; and the request is over then, its place free.
func TestGitAnswersATurnThatPausedItsPush(t *testing.T) {
	const result = "application/x-git-receive-pack-result"
	for _, c := range []struct {
		name  string
		serve func(w http.ResponseWriter)
		code  int
		body  string
		err   string // as recorded
	}{
		{"an early refusal", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, 403, "refused the request (403)", "refused the request (403)"},
		{"an early answer", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", result)
			io.WriteString(w, strings.Repeat("0000", 50_000))
		}, 200, strings.Repeat("0000", 50_000), ""},
		{"no answer", func(http.ResponseWriter) { panic(http.ErrAbortHandler) }, 502, "could not be reached", "could not be reached"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, f := gitEnv(t, func(*settings.Policy) {})
			f.setGit(func(w http.ResponseWriter, r *http.Request) {
				_ = http.NewResponseController(w).EnableFullDuplex()
				if _, err := io.ReadFull(r.Body, make([]byte, 4)); err != nil {
					t.Error(err)
				}
				c.serve(w)
			})
			conn, err := net.Dial("tcp", strings.TrimPrefix(e.srv.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			io.WriteString(conn, "POST /api/v0/integrations/gh/git/o/r.git/git-receive-pack HTTP/1.1\r\nHost: "+strings.TrimPrefix(e.srv.URL, "http://")+
				"\r\nAuthorization: Bearer "+mcpWriteTok+"\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: 1000000\r\n\r\nPACK")
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != c.code || !strings.Contains(string(b), c.body) {
				t.Fatalf("%d, %d bytes, %v: %.200s", resp.StatusCode, len(b), err, b)
			}
			evs := gitCallEvents(t, e, event.IntegrationCompleted, "gh_git_push")
			if len(evs) != 1 || evs[0].IntegrationSent != 4 || (c.err == "") != (evs[0].Error == "") || !strings.Contains(evs[0].Error, c.err) {
				t.Fatalf("recorded %+v", evs)
			}
			testwait.Until(t, "its place to be free", func() bool {
				e.api.gitPlaces.mu.Lock()
				defer e.api.gitPlaces.mu.Unlock()
				return e.api.gitPlaces.n == 0
			})
		})
	}
}
