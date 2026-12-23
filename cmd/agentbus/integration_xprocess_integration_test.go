//go:build integration

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/staysup/agentbus/testwait"
)

// ghMarked is the made-up token the fake GitHub takes, set as the secret
// integration/github. Never a real token.
const ghMarked = "ghp_FAKEedgeMARKED0123456789abcdefXYZW"

// fakeGitHub stands in for github.com: an MCP server at /mcp/ that takes
// only Authorization: Bearer <ghMarked>, and git's own smart HTTP at /git/
// (git http-backend) that takes only Basic x-access-token:<ghMarked>. It
// keeps every header value it was sent, to look for a turn's token.
type fakeGitHub struct {
	srv  *httptest.Server
	root string // GIT_PROJECT_ROOT

	mu      sync.Mutex
	silent  func(w http.ResponseWriter, r *http.Request) // answers git in the backend's place, when set
	mcp     int                                          // MCP requests
	headers []string                                     // every header value sent to it
	calls   []string                                     // tools/call names
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	backend, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("no git here")
	}
	g := &fakeGitHub{root: t.TempDir()}
	git := &cgi.Handler{Path: filepath.Join(strings.TrimSpace(string(backend)), "git-http-backend"),
		Env: []string{"GIT_PROJECT_ROOT=" + g.root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "HOME=" + g.root}}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+ghMarked))
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		for _, vs := range r.Header {
			g.headers = append(g.headers, vs...)
		}
		g.mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/git/"):
			if r.Header.Get("Authorization") != basic {
				w.Header().Set("WWW-Authenticate", `Basic realm="fake"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(r.URL.Path, "/git")
			// net/http/cgi takes no chunked body; git http-backend does.
			r2.TransferEncoding = nil
			g.mu.Lock()
			silent := g.silent
			g.mu.Unlock()
			if silent != nil {
				silent(w, r2)
				return
			}
			git.ServeHTTP(w, r2)
		case r.URL.Path == "/mcp/":
			g.serveMCP(w, r)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGitHub) serveMCP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	g.mcp++
	g.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+ghMarked {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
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
	schema := map[string]any{"type": "object", "properties": map[string]any{"owner": map[string]any{"type": "string"}}}
	var result any
	switch req.Method {
	case "initialize":
		result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{"name": "fake-github", "version": "1"}}
	case "tools/list":
		var tools []any
		// merge_pull_request is listed by the server, and the package does
		// not offer it.
		for _, n := range []string{"get_me", "create_pull_request", "create_branch", "push_files", "merge_pull_request"} {
			tools = append(tools, map[string]any{"name": n, "description": "Fake " + n + ".", "inputSchema": schema})
		}
		result = map[string]any{"tools": tools}
	case "tools/call":
		g.mu.Lock()
		g.calls = append(g.calls, req.Params.Name)
		g.mu.Unlock()
		// It echoes the header it got: the answer must reach no record with it.
		result = map[string]any{"content": []any{map[string]any{"type": "text",
			"text": `{"number":7,"html_url":"https://github.example/o/r/pull/7","you_sent":"` + r.Header.Get("Authorization") + `"}`}}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

// mcpCall is one JSON-RPC call to control's tool server with tok.
func mcpCall(t *testing.T, base, tok, method string, params any) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, _ := http.NewRequest("POST", base+"/api/v0/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var v map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
	return v
}

func listedTools(t *testing.T, base, tok string) []string {
	v := mcpCall(t, base, tok, "tools/list", map[string]any{})
	res, _ := v["result"].(map[string]any)
	list, _ := res["tools"].([]any)
	var out []string
	for _, x := range list {
		m, _ := x.(map[string]any)
		out = append(out, m["name"].(string))
	}
	return out
}

func callText(v map[string]any) (string, bool) {
	res, _ := v["result"].(map[string]any)
	isErr, _ := res["isError"].(bool)
	parts, _ := res["content"].([]any)
	var out []string
	for _, p := range parts {
		m, _ := p.(map[string]any)
		s, _ := m["text"].(string)
		out = append(out, s)
	}
	return strings.Join(out, "\n"), isErr
}

// edgeGit runs git in dir with a clean config, and answers its output and
// whether it worked.
func edgeGit(t *testing.T, dir string, args ...string) (string, bool) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t",
		"GIT_COMMITTER_EMAIL=t@example.com", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func mustEdgeGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, ok := edgeGit(t, dir, args...)
	if !ok {
		t.Fatalf("git %v: %s", args, out)
	}
	return strings.TrimSpace(out)
}

// The test of 0.7.2 item 1, across processes: control and a separate
// runner. The person sets the secret integration/github and adds the github
// package's integration pointed at a fake GitHub. A turn whose rules allow
// the github_* tools lists them and opens a pull request: the call reaches
// the fake with the secret and without the turn's token, and the record
// holds integration.requested before integration.completed, kind tool:send,
// secret integration/github. A turn whose rules do not allow them does not
// list them. git's own push through the edge lands a commit with a deleted,
// a binary and an executable file (TestXProcGitOperations does the rest of
// git). With the secret removed a call
// is refused and nothing leaves. The token is in no answer, event, log or
// file of control's (but its secret file) or the runner's.
// edgeFixture is control and a separate runner process, a fake GitHub with
// the repository o/r (main with keep.txt and gone.txt), the secret
// integration/github set and the github package's integration added.
type edgeFixture struct {
	x               *xproc
	gh              *fakeGitHub
	bare            string
	report, release string
	remote          string
	unlisted        []string
	fs              []xFolder
}

func newEdgeFixture(t *testing.T, agentEnv ...string) *edgeFixture {
	t.Helper()
	f := &edgeFixture{gh: newFakeGitHub(t)}
	seed := t.TempDir()
	mustEdgeGit(t, seed, "init", "-q", "-b", "main")
	os.WriteFile(filepath.Join(seed, "keep.txt"), []byte("keep\n"), 0o644)
	os.WriteFile(filepath.Join(seed, "gone.txt"), []byte("gone\n"), 0o644)
	mustEdgeGit(t, seed, "add", ".")
	mustEdgeGit(t, seed, "commit", "-q", "-m", "seed")
	f.bare = filepath.Join(f.gh.root, "o", "r.git")
	mustEdgeGit(t, f.gh.root, "clone", "-q", "--bare", seed, f.bare)
	mustEdgeGit(t, f.bare, "config", "http.receivepack", "true")

	reg, err := filepath.Abs("../../packages/testdata/registry")
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	f.x = startServerEnv(t, []string{"AGENTBUS_TEST_PACKAGES=" + reg}, "claude")
	f.report = filepath.Join(t.TempDir(), "report")
	f.release = filepath.Join(t.TempDir(), "go")
	f.x.setAgentEnv("ABTEST_FAKE_OUT="+f.report, "ABTEST_FAKE_WAIT="+f.release, "ABTEST_FAKE_STDOUT=done")
	f.x.setAgentEnv(agentEnv...)
	f.x.addRunner("far", folder)

	// The secret, then the integration from the package.
	req, _ := http.NewRequest("PUT", f.x.base+"/api/v0/secrets/integration/github", strings.NewReader(`{"value":"`+ghMarked+`"}`))
	req.Header.Set("Authorization", "Bearer "+f.x.tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-None-Match", "*")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("set the secret: %v %v", err, resp)
	}
	resp.Body.Close()
	code, raw := f.x.post("/api/v0/integrations", map[string]any{"from": map[string]any{"package": "github"},
		"with": map[string]any{"mcp_endpoint": f.gh.srv.URL + "/mcp/", "git_endpoint": f.gh.srv.URL + "/git", "repo": "o/r"}})
	if code != 201 {
		t.Fatalf("add the integration: %d %s", code, raw)
	}
	var added struct {
		Remote   string   `json:"remote"`
		Unlisted []string `json:"unlisted"`
	}
	json.Unmarshal(raw, &added)
	f.remote, f.unlisted = added.Remote, added.Unlisted
	f.fs = f.x.folders()
	return f
}

// setRules sets the policy's allow list to allow, with no tool:* and no
// tool:github_* rule of before, and its forbid list to forbid.
func (f *edgeFixture) setRules(t *testing.T, allow, forbid []string) {
	t.Helper()
	code, raw := f.x.get("/api/v0/settings/permissions")
	if code != 200 {
		t.Fatalf("permissions: %d %s", code, raw)
	}
	var p map[string]any
	json.Unmarshal(raw, &p)
	delete(p, "not_applying")
	list := []any{}
	if a, ok := p["allow"].([]any); ok {
		for _, r := range a {
			// tool:*, the default, allows every tool, these too: the
			// rules here name each tool or none.
			if s, _ := r.(string); !strings.HasPrefix(s, "tool:github_") && s != "tool:*" {
				list = append(list, r)
			}
		}
	}
	for _, r := range allow {
		list = append(list, r)
	}
	p["allow"] = list
	p["forbid"] = forbid
	if forbid == nil {
		p["forbid"] = []string{}
	}
	if code, raw := f.x.do("PUT", "/api/v0/settings/permissions", p); code != 200 {
		t.Fatalf("set permissions: %d %s", code, raw)
	}
}

// turn starts a turn in a workspace of mode and waits for its agent's
// report, which names its tools' address and token. It ends when release
// is written.
func (f *edgeFixture) turn(t *testing.T, mode string) (turnStart, fakeReport) {
	t.Helper()
	os.Remove(f.report)
	os.Remove(f.release)
	code, st := f.x.startTurnX(map[string]any{"agent": "claude", "folder_ref": f.fs[0].Ref, "machine": f.fs[0].Machine, "prompt": "work", "mode": mode})
	if code/100 != 2 || st.Turn == "" {
		t.Fatalf("start: %d %+v", code, st)
	}
	var rep fakeReport
	testwait.Until(t, "the agent's report", func() bool {
		b, err := os.ReadFile(f.report)
		return err == nil && json.Unmarshal(b, &rep) == nil && rep.ToolsToken != ""
	})
	return st, rep
}

// endTurn lets the fake agent end and waits for its turn to.
func (f *edgeFixture) endTurn(t *testing.T, st turnStart) {
	t.Helper()
	os.WriteFile(f.release, nil, 0o600)
	testwait.Until(t, "the turn to end", func() bool {
		_, b := f.x.get("/api/v0/turns/" + st.Turn)
		return strings.Contains(string(b), `"state":"completed"`) || strings.Contains(string(b), `"state":"failed"`)
	})
}

func hasName(list []string, n string) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

func TestXProcGitHubThroughTheEdge(t *testing.T) {
	t.Parallel()
	f := newEdgeFixture(t)
	x, gh, bare := f.x, f.gh, f.bare
	if f.remote != "/api/v0/integrations/github/git/" || len(f.unlisted) == 0 {
		t.Fatalf("the add's answer: remote %s unlisted %v", f.remote, f.unlisted)
	}
	added := struct{ Remote string }{f.remote}
	release := f.release

	// The rules: builders may open pull requests and push agent/* without
	// asking (his answer 4), by name: the stopgap until policy on keys.
	allow := []string{"tool:github_get_me", "tool:github_create_pull_request", "tool:github_git_read", "tool:github_git_push"}
	setRules := func(allow []string) { f.setRules(t, allow, nil) }
	setRules(allow)
	turn := func() (turnStart, fakeReport) { return f.turn(t, "sandbox") }
	has := hasName
	st, rep := turn()
	tok := rep.ToolsToken
	listed := listedTools(t, rep.ToolsBase, tok)
	if !has(listed, "github_create_pull_request") || !has(listed, "github_get_me") || has(listed, "github_merge_pull_request") || has(listed, "github_push_files") || has(listed, "github_create_branch") || has(listed, "github_update_pull_request") {
		t.Fatalf("the allowed turn lists %v", listed)
	}
	// A pull request from main, or into another repository, is refused at
	// the edge by the package's checks, and nothing reaches the fake.
	for _, args := range []map[string]any{
		{"owner": "o", "repo": "r", "head": "main", "base": "main", "title": "t"},
		{"owner": "o", "repo": "other", "head": "agent/s1", "base": "main", "title": "t"},
		{"owner": "o", "repo": "r", "head": "agent/s1", "base": "release", "title": "t"},
	} {
		v := mcpCall(t, rep.ToolsBase, tok, "tools/call", map[string]any{"name": "github_create_pull_request", "arguments": args})
		if text, isErr := callText(v); !isErr || !strings.Contains(text, "refused at the edge") {
			t.Fatalf("a pull request %v: %v %s", args, isErr, text)
		}
	}
	gh.mu.Lock()
	if len(gh.calls) != 0 {
		t.Fatalf("a refused pull request reached the fake: %v", gh.calls)
	}
	gh.mu.Unlock()
	// It opens a pull request.
	v := mcpCall(t, rep.ToolsBase, tok, "tools/call", map[string]any{"name": "github_create_pull_request",
		"arguments": map[string]any{"owner": "o", "repo": "r", "head": "agent/s1", "base": "main", "title": "t"}})
	text, isErr := callText(v)
	if isErr || !strings.Contains(text, `"number":7`) || strings.Contains(text, ghMarked) {
		t.Fatalf("create_pull_request: %v %q", isErr, strings.ReplaceAll(text, ghMarked, "[marked]"))
	}
	gh.mu.Lock()
	if len(gh.calls) != 1 || gh.calls[0] != "create_pull_request" {
		t.Errorf("the fake got the calls %v", gh.calls)
	}
	for _, h := range gh.headers {
		if strings.Contains(h, tok) || strings.Contains(h, x.tok) {
			t.Errorf("the fake GitHub got a token of AgentBus in a header")
		}
	}
	gh.mu.Unlock()

	// git through the edge: clone, change, push to agent/*.
	remote := x.base + added.Remote + "o/r.git"
	auth := "http.extraHeader=Authorization: Bearer " + tok
	work := filepath.Join(t.TempDir(), "w")
	mustEdgeGit(t, filepath.Dir(work), "-c", auth, "clone", "-q", remote, work)
	os.Remove(filepath.Join(work, "gone.txt"))
	os.WriteFile(filepath.Join(work, "bin.dat"), []byte{0, 1, 2, 0xff, 0, 'x'}, 0o644)
	os.WriteFile(filepath.Join(work, "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755)
	mustEdgeGit(t, work, "add", "-A")
	mustEdgeGit(t, work, "commit", "-q", "-m", "a whole change")
	if out, ok := edgeGit(t, work, "-c", auth, "push", remote, "HEAD:refs/heads/agent/s1"); !ok {
		t.Fatalf("push to agent/s1: %s", out)
	}
	tree := mustEdgeGit(t, bare, "ls-tree", "-r", "agent/s1")
	if strings.Contains(tree, "gone.txt") || !strings.Contains(tree, "100755 blob") || !strings.Contains(tree, "run.sh") || !strings.Contains(tree, "bin.dat") {
		t.Fatalf("agent/s1 holds:\n%s", tree)
	}
	if b := mustEdgeGit(t, bare, "cat-file", "-p", "agent/s1:bin.dat"); !strings.Contains(b, "x") {
		t.Fatalf("bin.dat: %q", b)
	}
	// The record: requested before completed, by name, kind and secret.
	var events []map[string]any
	testwait.Until(t, "the integration events in the session's record", func() bool {
		_, b := x.get("/api/v0/sessions/" + st.Session + "/events")
		var page struct {
			Events []map[string]any `json:"events"`
		}
		json.Unmarshal(b, &page)
		events = page.Events
		n := 0
		for _, e := range events {
			if e["kind"] == "integration.completed" {
				n++
			}
		}
		return n >= 9 // 4 pull requests, a clone's 3 requests and a push's 2
	})
	var req1, done1 int = -1, -1
	for i, e := range events {
		if e["tool_name"] != "github_create_pull_request" {
			continue
		}
		switch e["kind"] {
		case "integration.requested":
			req1 = i
		case "integration.completed":
			if e["error"] != nil {
				// One the package's checks refused: nothing was sent.
				if e["status"] != nil || !strings.Contains(fmt.Sprint(e["error"]), "nothing was sent") {
					t.Errorf("a refused pull request's integration.completed: %v", e)
				}
				continue
			}
			done1 = i
			by, _ := e["by"].(map[string]any)
			if e["integration_kind"] != "tool:send" || e["secret"] != "integration/github" || e["integration"] != "github" || e["status"] != float64(200) ||
				by["kind"] != "agent" || by["turn"] != st.Turn {
				t.Errorf("integration.completed: %v", e)
			}
		}
	}
	if req1 < 0 || done1 < req1 {
		t.Fatalf("requested at %d, completed at %d", req1, done1)
	}
	var pushed bool
	for _, e := range events {
		by, _ := e["by"].(map[string]any)
		if e["kind"] == "integration.completed" && e["tool_name"] == "github_git_push" && e["repository"] == "o/r" && e["status"] == float64(200) &&
			e["integration_kind"] == "tool:send" && by["turn"] == st.Turn {
			sent, _ := e["integration_sent_bytes"].(float64)
			got, _ := e["integration_bytes"].(float64)
			pushed = sent > 100 && got > 0
		}
	}
	if !pushed {
		t.Error("no integration.completed holds the push: its turn, repository, status and the bytes each way")
	}

	// With the secret removed, a call is refused and nothing leaves.
	if code, raw := x.do("DELETE", "/api/v0/secrets/integration/github", nil); code != 204 {
		// x.do sends If-Match only on a PUT.
		req, _ := http.NewRequest("DELETE", x.base+"/api/v0/secrets/integration/github", nil)
		req.Header.Set("Authorization", "Bearer "+x.tok)
		req.Header.Set("If-Match", "*")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 204 {
			t.Fatalf("remove the secret: %d %s / %v %v", code, raw, err, resp)
		}
		resp.Body.Close()
	}
	gh.mu.Lock()
	before := gh.mcp
	gh.mu.Unlock()
	v = mcpCall(t, rep.ToolsBase, tok, "tools/call", map[string]any{"name": "github_get_me", "arguments": map[string]any{}})
	text, isErr = callText(v)
	if !isErr || !strings.Contains(text, "no secret integration/github is set") {
		t.Fatalf("with no secret: %v %s", isErr, text)
	}
	gh.mu.Lock()
	if gh.mcp != before {
		t.Errorf("with no secret, %d requests reached the fake", gh.mcp-before)
	}
	gh.mu.Unlock()
	os.WriteFile(release, nil, 0o600)
	testwait.Until(t, "the first turn to end", func() bool {
		_, b := x.get("/api/v0/turns/" + st.Turn)
		return strings.Contains(string(b), `"state":"completed"`) || strings.Contains(string(b), `"state":"failed"`)
	})

	// A turn whose rules do not allow the github tools does not list them.
	setRules(nil)
	os.Remove(release)
	st2, rep2 := turn()
	if listed := listedTools(t, rep2.ToolsBase, rep2.ToolsToken); has(listed, "github_create_pull_request") || has(listed, "github_get_me") {
		_, perm := x.get("/api/v0/settings/permissions")
		t.Fatalf("a turn the rules do not allow lists %v (rules %s; first token %v)", listed, perm, rep2.ToolsToken == tok)
	}
	os.WriteFile(release, nil, 0o600)
	_, b := x.get("/api/v0/sessions/" + st2.Session + "/events")
	var page struct {
		Store string `json:"store"`
	}
	json.Unmarshal(b, &page)
	all := x.streamFor("/api/v0/events?store=" + page.Store + "&after=0")

	// The sweep: the token, and its Basic form, in no answer, event, log or
	// file: control's data folder but its secrets folder, and the runner's.
	enc := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + ghMarked))
	for _, part := range []string{ghMarked, ghMarked[4:24], enc} {
		if strings.Contains(all, part) || strings.Contains(text, part) {
			t.Errorf("the record holds the token")
		}
		for _, home := range []string{x.serverHome, x.runnerHomes["far"]} {
			filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() || d.Type()&os.ModeSocket != 0 {
					return nil
				}
				if home == x.serverHome && strings.HasPrefix(path, filepath.Join(home, secretsDir)+string(filepath.Separator)) {
					return nil
				}
				if b, err := os.ReadFile(path); err == nil && bytes.Contains(b, []byte(part)) {
					t.Errorf("%s holds the token", strings.TrimPrefix(path, home))
				}
				return nil
			})
		}
	}
	if !strings.Contains(all, "integration.added") {
		t.Error("no integration.added in the record")
	}
}

// A forbid applies in every mode (review P1 1; his decision, 2026-12-21:
// policy alone decides, and forbid wins). With the default allow of tool:*
// and the github tools forbidden by name, a Copy turn and a Direct turn on
// a separate runner list none of them, a call of one is refused, and git
// through the edge is refused too: nothing reaches the fake GitHub.
func TestXProcForbidReachesCopyAndDirect(t *testing.T) {
	t.Parallel()
	f := newEdgeFixture(t)
	forbid := []string{"tool:github_get_me", "tool:github_create_pull_request", "tool:github_git_read", "tool:github_git_push"}
	f.setRules(t, []string{"tool:*"}, forbid)
	for _, mode := range []string{"copy", "direct"} {
		st, rep := f.turn(t, mode)
		listed := listedTools(t, rep.ToolsBase, rep.ToolsToken)
		if hasName(listed, "github_get_me") || hasName(listed, "github_create_pull_request") || !hasName(listed, "call_api") {
			t.Fatalf("%s: a turn lists %v", mode, listed)
		}
		v := mcpCall(t, rep.ToolsBase, rep.ToolsToken, "tools/call", map[string]any{"name": "github_get_me", "arguments": map[string]any{}})
		if text, isErr := callText(v); !isErr || !strings.Contains(text, "tool:github_get_me") {
			t.Fatalf("%s: a forbidden call: %v %s", mode, isErr, text)
		}
		// git's fetch, by the same rule's name.
		work := filepath.Join(t.TempDir(), "w")
		out, ok := edgeGit(t, filepath.Dir(work), "-c", "http.extraHeader=Authorization: Bearer "+rep.ToolsToken, "clone", "-q", f.x.base+f.remote+"o/r.git", work)
		if ok || !strings.Contains(out, "403") {
			t.Fatalf("%s: a forbidden clone: %v %s", mode, ok, out)
		}
		f.endTurn(t, st)
	}
	f.gh.mu.Lock()
	defer f.gh.mu.Unlock()
	if len(f.gh.calls) != 0 {
		t.Errorf("a forbidden call reached the fake GitHub: %v", f.gh.calls)
	}
	for _, h := range f.gh.headers {
		if strings.Contains(h, "x-access-token") || strings.HasPrefix(h, "Basic ") {
			t.Error("git reached the fake GitHub")
		}
	}
}

// A turn reaches control at the address its runner handed it (harness.URLEnv,
// AGENTBUS_URL), beside its key, and joins an integration's remote, a path,
// to it (his answer to review P2 8, 2026-12-21). Across processes: a Sandbox
// turn on a separate runner reads AGENTBUS_URL from its own environment,
// clones and pushes through the edge, and the push lands on agent/env at the
// fake GitHub. AGENTBUS_URL is control's address as the runner reaches it,
// never the one the runner's own environment held, and the variable reaches
// no event, no log line and no file of control's or the runner's. On main a
// turn's environment held no AGENTBUS_URL, so the push had no address.
func TestXProcTurnPushesByItsURL(t *testing.T) {
	t.Parallel()
	const remote = "/api/v0/integrations/github/git/"
	pushOut := filepath.Join(t.TempDir(), "push")
	f := newEdgeFixture(t, "ABTEST_FAKE_PUSH="+remote+"o/r.git", "ABTEST_FAKE_PUSH_OUT="+pushOut,
		"AGENTBUS_URL=http://127.0.0.1:2")
	if f.remote != remote {
		t.Fatalf("the add's remote: %q, want the path %q", f.remote, remote)
	}
	f.setRules(t, []string{"tool:github_git_read", "tool:github_git_push"}, nil)
	st, rep := f.turn(t, "sandbox")
	var url string
	for _, kv := range rep.Env {
		if k, v, _ := strings.Cut(kv, "="); k == "AGENTBUS_URL" {
			url = v
		}
	}
	if url != f.x.base {
		t.Fatalf("the turn's AGENTBUS_URL is %q, want control's address %q", url, f.x.base)
	}
	b, err := os.ReadFile(pushOut)
	if err != nil {
		t.Fatal("the turn wrote no push outcome")
	}
	if code, out, _ := strings.Cut(string(b), "\n"); code != "0" {
		t.Fatalf("the turn's push: exit %s: %s", code, out)
	}
	if got := mustEdgeGit(t, f.bare, "cat-file", "-p", "agent/env:pushed.txt"); !strings.Contains(got, "pushed by the turn") {
		t.Fatalf("agent/env:pushed.txt at the fake GitHub: %q", got)
	}
	f.gh.mu.Lock()
	for _, h := range f.gh.headers {
		if strings.Contains(h, rep.ToolsToken) {
			t.Error("the fake GitHub got the turn's token")
		}
	}
	f.gh.mu.Unlock()
	f.endTurn(t, st)

	// The record, the logs and the files hold no AGENTBUS_URL: the variable
	// is the turn's environment's only.
	_, raw := f.x.get("/api/v0/sessions/" + st.Session + "/events")
	var page struct {
		Store string `json:"store"`
	}
	json.Unmarshal(raw, &page)
	all := f.x.streamFor("/api/v0/events?store=" + page.Store + "&after=0")
	if !strings.Contains(all, "github_git_push") {
		t.Fatal("the record holds no push: the sweep would read nothing")
	}
	if strings.Contains(all, "AGENTBUS_URL") {
		t.Error("the record holds AGENTBUS_URL")
	}
	if strings.Contains(f.x.logText(), "AGENTBUS_URL") {
		t.Error("a log line holds AGENTBUS_URL")
	}
	for _, home := range []string{f.x.serverHome, f.x.runnerHomes["far"]} {
		filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Type()&os.ModeSocket != 0 {
				return nil
			}
			if b, err := os.ReadFile(path); err == nil && bytes.Contains(b, []byte("AGENTBUS_URL")) {
				t.Errorf("%s holds AGENTBUS_URL", strings.TrimPrefix(path, home))
			}
			return nil
		})
	}
}
