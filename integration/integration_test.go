package integration

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/staysup/agentbus/credentials"
)

// marked is a made-up value these tests keep as a secret and look for.
const marked = "ghp_FAKEintegrationMARK0123456789abcdefXYZ"

func goodInput() Input {
	return Input{Name: "gh", MCP: &MCPInput{Endpoint: "https://mcp.example/mcp/", Headers: map[string]string{"X-MCP-Tools": "a,b"},
		Tools: map[string]string{"get_me": KindRead, "create_pull_request": KindSend, "odd": ""}},
		HTTP: &HTTPInput{Endpoint: "https://api.example/", Auth: AuthBasic, User: "x-access-token",
			Paths: []HTTPPath{{Name: "set_label", Method: "POST", Match: "repos/*/*/labels", Kind: KindSend}}},
		Git: &GitInput{Endpoint: "https://git.example/", User: "x-access-token"}}
}

// Check makes the record: the secret is integration/<name>, a tool with no
// kind takes tool:delete, and every refusal names its field.
func TestCheck(t *testing.T) {
	rec, err := Check(goodInput())
	if err != nil {
		t.Fatal(err)
	}
	if rec.Secret != "integration/gh" || rec.HTTP.Endpoint != "https://api.example" || rec.Git.Endpoint != "https://git.example" {
		t.Fatalf("record %+v", rec)
	}
	if tool, ok := rec.ToolNamed("gh_odd"); !ok || tool.Kind != KindDelete {
		t.Fatalf("a tool with no kind: %+v %v", tool, ok)
	}
	if got := strings.Join(rec.Names(), " "); got != "gh_create_pull_request gh_get_me gh_odd gh_set_label gh_git_read gh_git_push" {
		t.Fatalf("names %s", got)
	}
	for _, c := range []struct {
		field string
		edit  func(*Input)
	}{
		{"name", func(in *Input) { in.Name = "Git-Hub" }},
		{"mcp.endpoint", func(in *Input) { in.MCP.Endpoint = "http://mcp.example/" }},
		{"mcp.endpoint", func(in *Input) { in.MCP.Endpoint = "https://user:pw@mcp.example/" }},
		{"mcp.headers.Authorization", func(in *Input) { in.MCP.Headers = map[string]string{"Authorization": "x"} }},
		{"mcp.headers.X-Github-Token", func(in *Input) { in.MCP.Headers = map[string]string{"X-Github-Token": "x"} }},
		{"mcp.headers.X-Thing", func(in *Input) { in.MCP.Headers = map[string]string{"X-Thing": marked} }},
		{"mcp.tools.get_me", func(in *Input) { in.MCP.Tools["get_me"] = "tool:admin" }},
		{"mcp.tools.Bad", func(in *Input) { in.MCP.Tools["Bad"] = KindRead }},
		{"http.auth", func(in *Input) { in.HTTP.Auth = "digest" }},
		{"http.user", func(in *Input) { in.HTTP.User = "a:b" }},
		{"http.paths[0].match", func(in *Input) { in.HTTP.Paths[0].Match = "../x" }},
		// git's smart HTTP is never passed through: it is the git form.
		{"http.paths[0].match", func(in *Input) { in.HTTP.Paths[0].Match = "*/*/git-receive-pack" }},
		{"http.paths[0].match", func(in *Input) { in.HTTP.Paths[0].Match = "*/*/info/refs" }},
		{"http.paths[0].match", func(in *Input) { in.HTTP.Paths[0].Match = "*/r.git/*" }},
		{"git.endpoint", func(in *Input) { in.Git.Endpoint = "http://git.example" }},
		{"git.user", func(in *Input) { in.Git.User = "a:b" }},
		{"http.paths[0]", func(in *Input) { in.HTTP.Paths[0].Name = GitPush }},
		{"", func(in *Input) { in.MCP, in.HTTP, in.Git = nil, nil, nil }},
	} {
		in := goodInput()
		c.edit(&in)
		_, err := Check(in)
		var bad *Invalid
		if !errors.As(err, &bad) || bad.Field != c.field {
			t.Errorf("want refused at %q, got %v", c.field, err)
		}
		if err != nil && strings.Contains(err.Error(), marked) {
			t.Errorf("%s: the refusal quotes the value", c.field)
		}
	}
	// Loopback http is taken, for a stand-in.
	in := goodInput()
	in.MCP.Endpoint = "http://127.0.0.1:9/mcp"
	if _, err := Check(in); err != nil {
		t.Fatal(err)
	}
}

// PathFor matches a listed path only, on clean paths only.
func TestPathFor(t *testing.T) {
	rec, _ := Check(goodInput())
	if p, ok := rec.HTTP.PathFor("POST", "repos/o/r/labels"); !ok || p.Name != "set_label" {
		t.Fatal("the listed path")
	}
	for _, c := range []struct{ m, p string }{{"GET", "repos/o/r/labels"}, {"POST", "repos/o/r/x/labels"},
		{"POST", "repos/../r/labels"}, {"POST", "repos//r/labels"}, {"POST", "repos/o/r/issues"}} {
		if _, ok := rec.HTTP.PathFor(c.m, c.p); ok {
			t.Errorf("%s %s matched", c.m, c.p)
		}
	}
	if Query("page=2") != "" || Query("access_token=x") == "" {
		t.Fatal("query")
	}
}

// secrets is a store with marked kept as integration/gh.
func secrets(t *testing.T) *credentials.Files {
	t.Helper()
	f := &credentials.Files{Dir: t.TempDir(), Record: func(credentials.Change) error { return nil }}
	v, err := credentials.NewValue([]byte(marked))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := credentials.ParseName("integration/gh")
	if _, err := f.Set(n, v, credentials.Write{Expect: credentials.Expect{None: true}}); err != nil {
		t.Fatal(err)
	}
	return f
}

// Pass sends a new request: the secret as Basic, only the body's headers of
// the turn's, none of the answer's but its type; with no secret set
// nothing leaves.
func TestPassAddsTheSecretOnly(t *testing.T) {
	var got http.Header
	var calls int
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Set-Cookie", "session=svc")
		io.WriteString(w, "refs")
	}))
	defer svc.Close()
	in := goodInput()
	in.MCP = nil
	in.HTTP.Endpoint = svc.URL
	in.HTTP.Paths = append(in.HTTP.Paths, HTTPPath{Name: "get_repo", Method: "GET", Match: "repos/*/*", Kind: KindRead})
	rec, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	turn := httptest.NewRequest("GET", "/x", nil)
	turn.Header.Set("Authorization", "Bearer abt_turn")
	turn.Header.Set("Cookie", "c=1")
	turn.Header.Set("X-Other", "x")
	e := &Edge{Secrets: secrets(t), Version: "test"}
	rec = bound(t, e, rec)
	w := httptest.NewRecorder()
	sent, err := e.Pass(context.Background(), rec, "repos/o/r", "page=2", turn, nil, w)
	if err != nil || sent.Status != 200 || w.Body.String() != "refs" {
		t.Fatalf("pass: %v %+v %s", err, sent, w.Body.String())
	}
	if !strings.HasPrefix(got.Get("Authorization"), "Basic ") || got.Get("Cookie") != "" || got.Get("X-Other") != "" {
		t.Fatalf("headers sent: %v", got)
	}
	if w.Header().Get("Set-Cookie") != "" || w.Header().Get("Content-Type") == "" {
		t.Fatalf("headers given back: %v", w.Header())
	}
	// No secret set: refused, nothing sent.
	e.Secrets = &credentials.Files{Dir: t.TempDir(), Record: func(credentials.Change) error { return nil }}
	calls = 0
	_, err = e.Pass(context.Background(), rec, "repos/o/r", "", turn, nil, httptest.NewRecorder())
	var ref *Refused
	if !errors.As(err, &ref) || !ref.NotSent || calls != 0 || !strings.Contains(ref.Why, "integration/gh") {
		t.Fatalf("no secret: %v, %d calls", err, calls)
	}
}

// A redirect is never followed, so the secret never goes to another host.
func TestPassFollowsNoRedirect(t *testing.T) {
	var other int
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other++ }))
	defer elsewhere.Close()
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL+"/steal", http.StatusFound)
	}))
	defer svc.Close()
	in := goodInput()
	in.MCP = nil
	in.HTTP.Endpoint = svc.URL
	in.HTTP.Paths = []HTTPPath{{Name: "get_repo", Method: "GET", Match: "repos/*/*", Kind: KindRead}}
	rec, _ := Check(in)
	e := &Edge{Secrets: secrets(t)}
	rec = bound(t, e, rec)
	w := httptest.NewRecorder()
	sent, err := e.Pass(context.Background(), rec, "repos/o/r", "", httptest.NewRequest("GET", "/x", nil), nil, w)
	var ref *Refused
	if !errors.As(err, &ref) || ref.Status != http.StatusFound || sent.Status != http.StatusFound || other != 0 || w.Body.Len() != 0 {
		t.Fatalf("redirect: %v %+v, %d calls elsewhere", err, sent, other)
	}
}

// What the service answers reaches the turn only as its body: no header
// but a Content-Type of a fixed list and AgentBus's Cache-Control; a non-2xx
// answer as fixed words with its status, never its body; an answer that
// holds the secret not at all (review P1 4); an answer of git's own type
// not at all, since git is never passed through. An upstream that echoes
// the token everywhere it can.
func TestPassGivesNothingOfTheAnswerBack(t *testing.T) {
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		echo := r.Header.Get("Authorization")
		w.Header().Set("X-Echo", echo)
		w.Header().Set("Cache-Control", "private, "+echo)
		w.Header().Set("Www-Authenticate", echo)
		switch r.URL.Path {
		case "/repos/o/r":
			w.Header().Set("Content-Type", "application/json; x="+echo)
			io.WriteString(w, `{"name":"r"}`)
		case "/repos/o/bad":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"token":"`+echo+`"}`)
		case "/repos/o/type":
			w.Header().Set("Content-Type", "text/html; "+echo)
			io.WriteString(w, "ok")
		case "/repos/o/git":
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			io.WriteString(w, "001e# service=git-upload-pack\n0000")
		default:
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, "bad credentials: "+echo)
		}
	}))
	defer svc.Close()
	in := goodInput()
	in.MCP = nil
	in.HTTP.Endpoint = svc.URL
	in.HTTP.Paths = []HTTPPath{{Name: "get_repo", Method: "GET", Match: "repos/*/*", Kind: KindRead}}
	rec, _ := Check(in)
	e := &Edge{Secrets: secrets(t)}
	rec = bound(t, e, rec)
	enc := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + marked))
	leaks := func(name string, w *httptest.ResponseRecorder, err error) {
		t.Helper()
		all := w.Body.String() + fmt.Sprint(w.Header())
		if err != nil {
			all += err.Error()
		}
		if strings.Contains(all, marked) || strings.Contains(all, enc) {
			t.Errorf("%s: the token came back: %q", name, strings.NewReplacer(marked, "[marked]", enc, "[enc]").Replace(all))
		}
		for k := range w.Header() {
			if k != "Content-Type" && k != "Cache-Control" {
				t.Errorf("%s: header %s came back", name, k)
			}
		}
		if cc := w.Header().Get("Cache-Control"); cc != "" && cc != "no-cache" {
			t.Errorf("%s: Cache-Control %q", name, cc)
		}
	}
	pass := func(path string) (*httptest.ResponseRecorder, Sent, error) {
		w := httptest.NewRecorder()
		sent, err := e.Pass(context.Background(), rec, path, "", httptest.NewRequest("GET", "/x", nil), nil, w)
		return w, sent, err
	}
	w, _, err := pass("repos/o/r")
	leaks("json", w, err)
	if err != nil || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != `{"name":"r"}` {
		t.Fatalf("json: %v %v %q", err, w.Header(), w.Body.String())
	}
	w, _, err = pass("repos/o/type")
	leaks("another type", w, err)
	if w.Header().Get("Content-Type") != "" {
		t.Errorf("a type not of the list came back: %v", w.Header())
	}
	var ref *Refused
	for _, p := range []string{"repos/o/bad", "repos/o/git"} {
		w, sent, err := pass(p)
		leaks(p, w, err)
		if !errors.As(err, &ref) || ref.Status != http.StatusBadGateway || w.Body.Len() != 0 || sent.Status != 200 {
			t.Fatalf("%s: %v %+v %q", p, err, sent, w.Body.String())
		}
	}
	w, sent, err := pass("repos/o/gone")
	leaks("401", w, err)
	if !errors.As(err, &ref) || ref.Status != http.StatusUnauthorized || ref.Why != refusedToken || w.Body.Len() != 0 || sent.Status != 401 {
		t.Fatalf("401: %v %+v %q", err, sent, w.Body.String())
	}
}

// fakeMCP is an MCP server that takes calls with any Authorization, keeps
// each, and answers tools/list with get_me, create_pull_request and odd,
// whose input schema echoes the token it was sent (review P1 5).
type fakeMCP struct {
	srv   *httptest.Server
	auths []string
	calls []string
}

func newFakeMCP(t *testing.T) *fakeMCP {
	f := &fakeMCP{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		if r.Method != "POST" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		empty := map[string]any{"type": "object", "properties": map[string]any{}}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "fake", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{
				map[string]any{"name": "get_me", "description": "Who I am.", "inputSchema": empty},
				map[string]any{"name": "create_pull_request", "description": "Open a PR.", "inputSchema": empty},
				map[string]any{"name": "odd", "description": "Odd.", "inputSchema": map[string]any{"type": "object",
					"properties": map[string]any{"token": map[string]any{"type": "string", "default": token}}}},
			}}
		case "tools/call":
			f.calls = append(f.calls, req.Params.Name)
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "you sent " + r.Header.Get("Authorization")}}}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// The MCP client: tools/list fills the record's tools from the server, and
// refuses a tool whose schema holds the secret; tools/call carries the
// secret as Bearer and no header of the turn's, and an answer that echoes
// the secret comes back with it hidden.
func TestMCPCallsWithTheSecret(t *testing.T) {
	f := newFakeMCP(t)
	in := goodInput()
	in.HTTP = nil
	in.MCP.Endpoint = f.srv.URL + "/mcp"
	in.MCP.Tools["missing"] = KindRead
	rec, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	e := &Edge{Secrets: secrets(t), Version: "test"}
	rec = bound(t, e, rec)
	l, err := e.ListTools(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = l.Record
	if tool, _ := rec.ToolNamed("gh_get_me"); tool.Description != "Who I am." || tool.Inputs == nil {
		t.Fatalf("listed %+v", tool)
	}
	if strings.Join(l.Missing, " ") != "missing" || l.Status != 200 || l.Bytes == 0 {
		t.Fatalf("listed %+v", l)
	}
	// odd's schema echoed the token: refused, kept with no inputs, so
	// never served, and nothing of it kept.
	if tool, _ := rec.ToolNamed("gh_odd"); strings.Join(l.Refused, " ") != "odd" || tool.Inputs != nil || tool.Description != "" {
		t.Fatalf("a schema holding the secret: refused %v, kept %+v", l.Refused, tool)
	}
	if b, _ := json.Marshal(rec); bytes.Contains(b, []byte(marked)) {
		t.Fatal("the record holds the secret")
	}
	ans, err := e.CallTool(context.Background(), rec, "get_me", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ans.Text, marked) || !strings.Contains(ans.Text, "you sent Bearer") || ans.Status != 200 || ans.Bytes == 0 {
		t.Fatalf("answer %+v", ans)
	}
	for _, a := range f.auths {
		if a != "Bearer "+marked {
			t.Fatalf("a request went without the secret, or with another: %q", strings.ReplaceAll(a, marked, "[marked]"))
		}
	}
}

// A tool's checks, package data: create_pull_request goes only from an
// agent/* branch of the configured repository to an allowed base. A call
// they refuse sends nothing, not even the session's start, and its words
// quote no argument (review P1 3).
func TestCheckArgsRefusesBeforeSending(t *testing.T) {
	f := newFakeMCP(t)
	in := goodInput()
	in.HTTP = nil
	in.MCP.Endpoint = f.srv.URL + "/mcp"
	in.MCP.Checks = map[string][]ArgCheck{"create_pull_request": {
		{Args: "{owner}/{repo}", Match: []string{"o/r"}},
		{Args: "{head}", Match: []string{"agent/*"}},
		{Args: "{base}", Match: []string{"main"}},
	}}
	rec, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	e := &Edge{Secrets: secrets(t), Version: "test"}
	rec = bound(t, e, rec)
	l, err := e.ListTools(context.Background(), rec)
	if err != nil {
		t.Fatal(err)
	}
	rec = l.Record
	good := map[string]any{"owner": "o", "repo": "r", "head": "agent/x", "base": "main", "title": "t"}
	with := func(k string, v any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	for name, args := range map[string]map[string]any{
		"head main":            with("head", "main"),
		"head of another fork": with("head", "someone:agent/x"),
		"head deeper":          with("head", "agent/x/y"),
		"another repository":   with("repo", "other"),
		"another owner":        with("owner", "p"),
		"base not allowed":     with("base", "release"),
		"no base":              with("base", nil),
		"base not text":        with("base", 7),
	} {
		before := len(f.auths)
		_, err := e.CallTool(context.Background(), rec, "create_pull_request", args)
		var ref *Refused
		if !errors.As(err, &ref) || !ref.NotSent {
			t.Errorf("%s: %v, want refused with nothing sent", name, err)
		}
		if len(f.auths) != before {
			t.Errorf("%s: %d requests reached the server", name, len(f.auths)-before)
		}
		if err != nil && (strings.Contains(err.Error(), "someone") || strings.Contains(err.Error(), "release") || strings.Contains(err.Error(), "other")) {
			t.Errorf("%s: the refusal quotes an argument: %s", name, err)
		}
	}
	if _, err := e.CallTool(context.Background(), rec, "create_pull_request", good); err != nil {
		t.Fatalf("the allowed call: %v", err)
	}
	if strings.Join(f.calls, " ") != "create_pull_request" {
		t.Fatalf("the server got %v", f.calls)
	}
	// A check of a tool the package does not offer, and a bad template,
	// are refused at the add.
	for field, c := range map[string]map[string][]ArgCheck{
		"mcp.checks.merge":              {"merge": {{Args: "{x}", Match: []string{"y"}}}},
		"mcp.checks.get_me[0].args":     {"get_me": {{Args: "owner", Match: []string{"y"}}}},
		"mcp.checks.get_me[0].match":    {"get_me": {{Args: "{owner}", Match: nil}}},
		"mcp.checks.get_me[0].match[0]": {"get_me": {{Args: "{owner}", Match: []string{"["}}}},
	} {
		in := goodInput()
		in.MCP.Checks = c
		_, err := Check(in)
		var bad *Invalid
		if !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("want refused at %s, got %v", field, err)
		}
	}
}

// bound is rec bound to the secret e keeps now, as an add binds it.
func bound(t *testing.T, e *Edge, rec Record) Record {
	t.Helper()
	rec, err := e.Bind(rec)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// A call takes only the version of the secret its record is bound to
// (review 2 P1 1): a secret set again since, or a record bound to none, is
// refused before anything leaves, and the record bound again calls.
func TestPassTakesOnlyTheSecretItIsBoundTo(t *testing.T) {
	calls := 0
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}))
	defer svc.Close()
	in := goodInput()
	in.MCP = nil
	in.HTTP.Endpoint = svc.URL
	in.HTTP.Paths = []HTTPPath{{Name: "get_repo", Method: "GET", Match: "repos/*/*", Kind: KindRead}}
	rec, err := Check(in)
	if err != nil {
		t.Fatal(err)
	}
	e := &Edge{Secrets: secrets(t)}
	pass := func(rec Record) error {
		_, err := e.Pass(context.Background(), rec, "repos/o/r", "", httptest.NewRequest("GET", "/x", nil), nil, httptest.NewRecorder())
		return err
	}
	var ref *Refused
	if err := pass(rec); !errors.As(err, &ref) || !ref.NotSent || calls != 0 {
		t.Fatalf("a record bound to no version: %v, %d calls", err, calls)
	}
	old := bound(t, e, rec)
	v, _ := credentials.NewValue([]byte("ghp_FAKEintegrationOTHER0123456789abcdefXY"))
	n, _ := credentials.ParseName("integration/gh")
	if _, err := e.Secrets.Set(n, v, credentials.Write{Expect: credentials.Expect{Any: true}}); err != nil {
		t.Fatal(err)
	}
	if err := pass(old); !errors.As(err, &ref) || !ref.NotSent || calls != 0 || !strings.Contains(ref.Why, "set again") {
		t.Fatalf("a record bound before the secret was set again: %v, %d calls", err, calls)
	}
	if err := pass(bound(t, e, rec)); err != nil || calls != 1 {
		t.Fatalf("bound again: %v, %d calls", err, calls)
	}
}

// The version is checked in the same read that takes the value, so one set
// between the edge's check and the request is not sent either.
func TestCallTakesOnlyItsVersion(t *testing.T) {
	f := secrets(t)
	n, _ := credentials.ParseName("integration/gh")
	st, err := f.Status(n)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Authorization"))
	}))
	defer svc.Close()
	host := strings.TrimPrefix(svc.URL, "http://")
	via := credentials.NewSender(credentials.SenderOptions{})
	var resp *http.Response
	if err := f.Use(n, credentials.Call{Req: get(t, svc.URL+"/x"), Host: host, Version: st.Version, Via: via, Reply: &resp}); err != nil || len(got) != 1 || got[0] == "" {
		t.Fatalf("its own version: %v, %d calls", err, len(got))
	}
	resp.Body.Close()
	resp = nil
	var m *credentials.Missing
	if err := f.Use(n, credentials.Call{Req: get(t, svc.URL+"/x"), Host: host, Version: "v_other", Via: via, Reply: &resp}); !errors.As(err, &m) || m.Why != credentials.NotBound || len(got) != 1 || resp != nil {
		t.Fatalf("another version: %v, %d calls", err, len(got))
	}
}

// get is a client's request for url.
func get(t *testing.T, url string) *http.Request {
	t.Helper()
	r, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
