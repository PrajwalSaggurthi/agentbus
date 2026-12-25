package api

// What a package needs (needs.go): one status for an integration, a saved agent
// and the package lists, and one check before a call.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/queue"
)

// runnerWith registers a runner in q that reports each harness of clis: true is
// installed.
func runnerWith(t *testing.T, q *queue.Queue, name, machine string, clis map[string]bool) {
	t.Helper()
	c := &queue.Capabilities{Machine: machine}
	for n, installed := range clis {
		row := harness.Report{Name: n, Installed: installed}
		if installed {
			row.Login = harness.LoginUnknown
		}
		c.CLIs = append(c.CLIs, row)
	}
	if _, err := q.RegisterRunner(queue.DefaultTeam, name, nil, queue.HashToken("tok-"+name), c); err != nil {
		t.Fatal(err)
	}
}

// packagesAs are the packages of path's list, as tok reads it.
func packagesAs(t *testing.T, e *env, tok string) (list PackageList, raw string) {
	t.Helper()
	code, raw := with(t, e, tok, "GET", "/api/v0/packages", "")
	if code != http.StatusOK || json.Unmarshal([]byte(raw), &list) != nil {
		t.Fatalf("packages: %d %s", code, raw)
	}
	return list, raw
}

func needsIn(t *testing.T, l PackageList, name string) *PackageNeeds {
	t.Helper()
	for _, p := range l.Packages {
		if p.Package == name {
			return p.Needs
		}
	}
	t.Fatalf("no package %s", name)
	return nil
}

const getMe = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"gh_get_me","arguments":{}}}`

// The secret need: why says how to get the secret, in the package's words,
// while there is none, and a call is refused with it and sends nothing. The
// lists say whether it is met. A Copy turn is told neither.
func TestASecretNeedIsOneStatus(t *testing.T) {
	e, f := saveEnv(t, nil, "")
	met := func(tok string) *bool {
		t.Helper()
		l, _ := packagesAs(t, e, tok)
		n := needsIn(t, l, "gh")
		if n == nil || n.Secret == nil || n.Secret.How != ghHow {
			t.Fatalf("the list's need: %+v", n)
		}
		return n.Secret.Met
	}
	if m := met(token); m == nil || *m {
		t.Errorf("no secret set: met %v, want false", m)
	}
	if s := listInts(t, e, token).Integrations[0]; s.Ready || !strings.Contains(s.Why, "no secret integration/gh is set") || !strings.HasSuffix(s.Why, ". "+ghHow) {
		t.Errorf("no secret set: %+v", s.IntegrationState)
	}
	// Each caller of a call: the person's key reads the how, a Copy turn not.
	code, raw := with(t, e, token, "POST", "/api/v0/mcp", getMe)
	if code != http.StatusOK || !strings.Contains(raw, ghHow) || !strings.Contains(raw, "nothing was sent") {
		t.Errorf("the person's call: %d %s", code, raw)
	}
	if _, v := rpc(t, e, mcpWriteTok, getMe); dig(v, "result", "isError") != true || !strings.Contains(resultText(v), notReady) || strings.Contains(resultText(v), ghHow) {
		t.Errorf("a Copy turn's call: %v", v)
	}
	if f.requests != 0 {
		t.Errorf("%d requests reached the service", f.requests)
	}
	if m := met(mcpWriteTok); m != nil {
		t.Errorf("a Copy turn is told met %v", *m)
	}
	_, before := packagesAs(t, e, mcpWriteTok)
	saveSecret(t, e, token, intMarked)
	if m := met(token); m == nil || !*m {
		t.Errorf("the secret set: met %v, want true", m)
	}
	if _, after := packagesAs(t, e, mcpWriteTok); after != before {
		t.Errorf("a Copy turn tells the secret was set:\n%s\n%s", before, after)
	}
	if s := listInts(t, e, token).Integrations[0]; !s.Ready || s.Why != "" {
		t.Errorf("the secret set: %+v", s.IntegrationState)
	}
}

// A package not added yet is listed with its needs, for a Copy turn without
// whether a secret of its name is kept.
func TestAPackageNotAddedShowsItsNeeds(t *testing.T) {
	e, f := integrationEnv(t)
	bundle(t, e, map[string]string{"gh": ghPackage(f.srv.URL, "")})
	setIntSecret(t, e) // kept before the add: it is not used
	if n := listInts(t, e, token).Packages[0].Needs; n == nil || n.Secret.How != ghHow || n.Secret.Met == nil || *n.Secret.Met {
		t.Errorf("the person reads %+v", n)
	}
	if n := listInts(t, e, mcpWriteTok).Packages[0].Needs; n == nil || n.Secret.How != ghHow || n.Secret.Met != nil {
		t.Errorf("a Copy turn reads %+v", n)
	}
	if code, raw := with(t, e, token, "POST", "/api/v0/integrations", addGHBody); code != http.StatusCreated || !strings.Contains(raw, "has not taken the secret") || !strings.Contains(raw, ghHow) {
		t.Errorf("added with a secret kept before: %d %s", code, raw)
	}
}

// A runner need is met only while a connected runner reports it installed.
// Until then the integration is not ready and its calls are refused with the
// how, unsent, its secret set or not.
func TestARunnerNeedHoldsAnIntegrationsCalls(t *testing.T) {
	const how = "Install it on the runner."
	e, f := integrationEnv(t)
	q := withIntegrations(t, e)
	e.api.cfg.Queue = q
	doc := strings.Replace(ghPackage(f.srv.URL, ""), "needs: {", "needs: {runner: [{name: codex, how: "+how+"}], ", 1)
	bundle(t, e, map[string]string{"gh": doc})
	if code, raw := with(t, e, token, "POST", "/api/v0/integrations", addGHBody); code != http.StatusCreated {
		t.Fatalf("an unmet need stopped the add: %d %s", code, raw)
	}
	saveSecret(t, e, token, intMarked)
	want := "no connected runner reports codex. " + how
	listed := func(when string, want bool) {
		t.Helper()
		if _, v := rpc(t, e, mcpWriteTok, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`); strings.Contains(fmt.Sprint(v), "gh_get_me") != want {
			t.Errorf("%s: listed %v, want %v", when, !want, want)
		}
	}
	refused := func(when string) {
		t.Helper()
		if s := listInts(t, e, token).Integrations[0]; s.Ready || s.Why != want {
			t.Errorf("%s: %+v", when, s.IntegrationState)
		}
		if code, raw := with(t, e, token, "POST", "/api/v0/mcp", getMe); code != http.StatusOK || !strings.Contains(raw, want) || f.toolCalls != 0 {
			t.Errorf("%s, a call: %d %s, %d reached the service", when, code, raw, f.toolCalls)
		}
		if _, v := rpc(t, e, mcpWriteTok, getMe); !strings.Contains(resultText(v), notReady) || strings.Contains(resultText(v), how) {
			t.Errorf("%s, a Copy turn's call: %v", when, v)
		}
		l, _ := packagesAs(t, e, mcpWriteTok)
		if n := needsIn(t, l, "gh"); len(n.Runner) != 1 || n.Runner[0].Met || n.Runner[0].How != how {
			t.Errorf("%s, the list: %+v", when, n.Runner)
		}
		if s := listInts(t, e, mcpWriteTok).Integrations[0]; s.Ready || s.Why != notReady {
			t.Errorf("%s, a Copy turn reads %+v", when, s.IntegrationState)
		}
	}
	refused("no runner")
	listed("no runner", false)
	runnerWith(t, q, "bare", "con_00000000000000aa", map[string]bool{"claude": true, "codex": false})
	refused("a runner without it")
	runnerWith(t, q, "box", "con_00000000000000bb", map[string]bool{"codex": true})
	if s := listInts(t, e, token).Integrations[0]; !s.Ready || s.Why != "" {
		t.Errorf("a runner has it: %+v", s.IntegrationState)
	}
	listed("a runner has it", true)
	l, _ := packagesAs(t, e, token)
	if n := needsIn(t, l, "gh"); !n.Runner[0].Met || !*n.Secret.Met {
		t.Errorf("a runner has it, the list: %+v", n)
	}
	now := e.api.cfg.Now
	e.api.cfg.Now = func() time.Time { return now().Add(2 * queue.RunnerFresh) }
	refused("its runner not seen since")
	e.api.cfg.Now = now
	if _, v := rpc(t, e, mcpWriteTok, getMe); dig(v, "result", "isError") == true || f.toolCalls != 1 {
		t.Errorf("a call once met: %v, %d reached the service", v, f.toolCalls)
	}
}

// A saved agent is not ready while a need of its package is unmet, with the
// package's how, and is made all the same. It keeps the package it came from
// through an edit, and a name no runner can report stays unmet.
func TestAnAgentShowsItsPackagesNeeds(t *testing.T) {
	t.Parallel()
	e := newJobsEnv(t)
	withAgents(t, e)
	servePackage(t, e, "1", `{"runner":[{"name":"codex","how":"Install codex."},{"name":"browseros","how":"Install BrowserOS."}]}`)
	ag := saveAgent(t, e, "POST", "/api/v0/agents", `{"from":{"package":"test_role"}}`)
	const noCodex, noBrowser = "no connected runner reports codex. Install codex.", "no connected runner reports browseros. Install BrowserOS."
	if ag.Ready || ag.Why != noCodex {
		t.Errorf("made: ready %v, %q", ag.Ready, ag.Why)
	}
	runnerWith(t, e.q, "box", "con_00000000000000bb", map[string]bool{"codex": true})
	ag = saveAgent(t, e, "PUT", "/api/v0/agents/"+string(ag.ID), `{"name":"Role","harness":"codex","access":"subscription"}`)
	if ag.Ready || ag.Why != noBrowser || ag.From == nil || ag.From.Package != "test_role" {
		t.Errorf("edited, with codex on a runner: %+v", ag)
	}
	read := func() SavedAgent {
		t.Helper()
		_, one := with(t, e, token, "GET", "/api/v0/agents/"+string(ag.ID), "")
		_, all := with(t, e, token, "GET", "/api/v0/agents", "")
		var a SavedAgent
		var l AgentList
		if json.Unmarshal([]byte(one), &a) != nil || json.Unmarshal([]byte(all), &l) != nil || len(l.Agents) != 1 || l.Agents[0].Ready != a.Ready || l.Agents[0].Why != a.Why {
			t.Fatalf("the read and the list differ: %s %s", one, all)
		}
		return a
	}
	if a := read(); a.Ready || a.Why != noBrowser {
		t.Errorf("read: %+v", a)
	}
	l, _ := packagesAs(t, e, token)
	if n := needsIn(t, l, "test_role"); len(n.Runner) != 2 || !n.Runner[0].Met || n.Runner[1].Met {
		t.Errorf("the list: %+v", n)
	}
	servePackage(t, e, "2", `{"runner":[{"name":"codex","how":"Install codex."}]}`)
	if a := read(); !a.Ready || a.Why != "" {
		t.Errorf("all met: %+v", a)
	}
	e.api.cfg.Packages = &packages.Set{}
	if a := read(); !a.Ready {
		t.Errorf("its package not in this release: %+v", a)
	}
	if a := saveAgent(t, e, "POST", "/api/v0/agents", `{"name":"Own","harness":"claude","access":"subscription","mode":"copy"}`); !a.Ready || a.Why != "" {
		t.Errorf("from no package: %+v", a)
	}
}
