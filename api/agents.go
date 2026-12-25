package api

// /api/v0/agents: the saved agents. An agent is a harness, how it reaches its
// model, the model and a name; a turn names one by id.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/staysup/agentbus/agents"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/ids"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/run"
)

// AgentList is the answer to GET /api/v0/agents.
type AgentList struct {
	Agents []SavedAgent `json:"agents"`
}

// SavedAgent is one saved agent, as the API sends it (agents.Agent). Whether
// its key is set is answered by GET /api/v0/subscriptions (api_keys for a
// stored key, env_keys for an openrouter agent's key_env), not carried here.
type SavedAgent struct {
	ID          ids.AgentID       `json:"id" doc:"The agent's id. A session's first turn names it in agent, and the session's turns all run on it."`
	Name        string            `json:"name" doc:"What the person calls it, such as Claude Code · sonnet. Unique, ignoring case."`
	Description string            `json:"description,omitempty" doc:"The agent's role: a first line that says what it is for, then, after a blank line, the role text, at most 16 KiB. A claude or codex turn is told it whole, in the instructions it gets; opencode and agy turns get no instructions. Absent when none was given."`
	Owner       event.Owner       `json:"owner" doc:"Whose authority and subscription the agent uses: today the person who owns this record (kind person, and the id events carry in for)."`
	Harness     string            `json:"harness" doc:"The program that runs the agent's loop."`
	Access      string            `json:"access" doc:"How the harness reaches its model: subscription (the tool's own login on the machine that runs the turn), openrouter (the OpenRouter key, the secret model/openrouter), api (the vendor's API key, the secret model/<name>), or a provider: xai (the xAI API key, the secret model/xai). Each key is set with PUT /api/v0/secrets/model/<name>."`
	Model       string            `json:"model,omitempty" doc:"The model, passed as --model. Absent: the harness's own default."`
	KeyEnv      string            `json:"key_env,omitempty" doc:"For openrouter: the name of the variable the agent's CLI reads its key from. It holds only a placeholder: control's relay adds the key, the secret model/openrouter. Control reads no key from its environment. Never the key."`
	KeyID       string            `json:"key_id" doc:"The id of the agent's own key, made with it: its turns act with it. It has no value, and GET /api/v0/keys lists it. Revoking it, or a key above it, ends the agent's work: it takes no new turn. Removing the agent ends it, and every key and agent made below it."`
	From        *event.PackageRef `json:"from,omitempty" doc:"The package the agent was made from: its name and version, kept as made and read-only. Absent for an agent made without one. The agent's own fields say how its turns run; the package of that name in this release says what it needs (ready)."`
	Mode        string            `json:"mode" doc:"What the agent may do, and every session of it: direct (acts as you: works where it is pointed, the folder as it is too, and may apply), copy (works in its own copy; you apply) or sandbox (its own copy, under the permission rules, which decide what it may run and reach). A copy or sandbox agent always works in a copy, and a sandbox agent in a sandbox workspace: a turn of it in a workspace that gives more room (one that works in the folder as it is, or a copy one for a sandbox agent) is refused with 409. Whoever opens a session never picks it."`
	Home        string            `json:"home" doc:"Whose setup the agent's harness reads: person (the person's own config folder, as before) or agent (a config folder of the agent's own on each machine that runs it, kept across its sessions, with only the tool's login shared: the local login, at its default place on that machine only, so a CODEX_HOME of the person's own is not reached). Set when the agent is created, and fixed after."`
	Ready       bool              `json:"ready" doc:"All its package needs is met now: a runner seen in the last minute reports each thing the package says a runner must have. True for an agent made from no package, or from one that needs nothing or is not in this release. It does not say whether the agent's own harness is installed or signed in: GET /api/v0/harnesses does."`
	Why         string            `json:"why,omitempty" doc:"When not ready: the need that is not met, with how to meet it, in the package's own words."`
	Created     time.Time         `json:"created"`
	Updated     time.Time         `json:"updated"`
	Warnings    []string          `json:"warnings,omitempty" doc:"On the reply to a create: what in its key's policy matches nothing now. On the reply to a rename: the policy lines that name the agent by its old name, and so match nothing now."`
}

// AgentRequest is the body of PUT /api/v0/agents/{id}. Leaving mode out, or
// sending "" or null, keeps the agent's mode.
type AgentRequest agents.Fields

// NewAgent is the body of POST /api/v0/agents: the same fields, with mode
// required, or from and with to start from a package, with the body's own
// fields over the package's.
type NewAgent struct {
	agents.Fields
	From   *PackageFrom               `json:"from,omitempty" doc:"Start from this agent package (GET /api/v0/packages?kind=agent): control fills the agent's fields from the package's spec and with, then lays this body's own fields over them, and saves it as any create. name, harness, access and mode may then be left out where the package gives them. The reply keeps from."`
	Policy *policy.Spec               `json:"policy,omitempty" doc:"What the agent's own key narrows of the key that makes the agent: allow and forbid, as POST /api/v0/keys takes them, and held to the same rule: a key above that does not cover an allow line refuses it. Its turns act with that key. Absent: the lines the package lists under needs.policy, when made from one that lists any; else nothing, so the agent may do what its maker may, less what its mode takes away. Sent with from, it takes the place of the package's lines, whole: {} keeps every line of the maker. PATCH /api/v0/keys/{key_id} changes it."`
	With   map[string]json.RawMessage `json:"with,omitempty" doc:"With from: the package's inputs by name, each a string. An input the package does not have, one not a string or not in its enum, and a required one missing are refused with 400 naming with.<name>."`
}

// newAgentBody is NewAgent as it is read: its policy as a tree (policyOf), never
// decoded, so an empty on or a null allow is refused.
type newAgentBody struct {
	agents.Fields
	From   *PackageFrom               `json:"from"`
	With   map[string]json.RawMessage `json:"with"`
	Policy json.RawMessage            `json:"policy"`
}

const (
	noAgents    = "this service keeps no saved agents"
	noAgent     = "no such agent"
	badNewAgent = "the body must be one JSON object with name, harness, access and mode, and optionally model, key_env, description, home and policy; or with from, optionally with, and any of those fields"
	badAgent    = "the body must be one JSON object with name, harness and access, and optionally model, key_env, description and mode"
	tooManyAgs  = "too many agents; remove some first"
)

// saved is ag as c reads it. found is onRunners, one for a whole list.
func (a *API) saved(c *caller, ag agents.Agent, found func() (map[string]bool, error)) SavedAgent {
	var p packages.Package
	if ag.From != nil {
		p, _ = a.cfg.Packages.Get(packages.KindAgent, ag.From.Package)
	}
	_, why := a.needsNow(c, p, nil, found)
	return SavedAgent{Ready: why == "", Why: why, ID: ag.ID, Name: ag.Name, Description: ag.Description, Owner: ag.Owner, Harness: ag.Harness, Access: ag.Access, Model: ag.Model,
		KeyEnv: ag.KeyEnv, KeyID: ag.KeyID, From: ag.From, Mode: ag.Mode, Home: ag.Home, Created: ag.Created, Updated: ag.Updated}
}

func (a *API) listSaved(w http.ResponseWriter, r *http.Request) {
	if !noBody(w, r) {
		return
	}
	if a.cfg.Agents == nil {
		writeJSON(w, http.StatusOK, AgentList{[]SavedAgent{}})
		return
	}
	list := a.cfg.Agents.List()
	out, found := make([]SavedAgent, 0, len(list)), a.onRunners()
	c := callerOf(r)
	for _, ag := range list {
		// One the caller's policy may not read is left out.
		if in, err := c.keeps("listAgents", agentNamed(ag), run.Nowhere); err == nil && in {
			out = append(out, a.saved(c, ag, found))
		}
	}
	writeJSON(w, http.StatusOK, AgentList{out})
}

func (a *API) getSaved(w http.ResponseWriter, r *http.Request, id string) {
	if !noBody(w, r) {
		return
	}
	if a.cfg.Agents == nil {
		writeError(w, http.StatusNotFound, noAgents)
		return
	}
	ag, err := a.cfg.Agents.Get(ids.AgentID(id))
	if err != nil {
		writeError(w, http.StatusNotFound, noAgent)
		return
	}
	writeJSON(w, http.StatusOK, a.saved(callerOf(r), ag, a.onRunners()))
}

func (a *API) createSaved(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Agents == nil {
		writeError(w, http.StatusNotFound, noAgents)
		return
	}
	data, err := io.ReadAll(r.Body)
	var f newAgentBody
	var sent map[string]json.RawMessage
	if err != nil || !decodeObjectBytes(data, &f) || json.Unmarshal(data, &sent) != nil {
		writeError(w, http.StatusBadRequest, badNewAgent)
		return
	}
	var lines policy.Spec // with none sent, its key keeps every line of its maker
	if f.Policy != nil {
		var msg string
		if lines, msg = policyOf(f.Policy); msg != "" {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
	}
	if f.From != nil {
		// Only the fields' own names: Go's decoder also takes "Name" for
		// name, which the override below would not see.
		for k := range sent {
			if !newAgentKeys[k] {
				writeError(w, http.StatusBadRequest, k+": is not a field of a new agent; the names are lowercase, such as name and key_env")
				return
			}
		}
	}
	if f.From == nil {
		if f.With != nil {
			writeError(w, http.StatusBadRequest, "with: is read only with from")
			return
		}
		a.createAgent(w, r, f.Fields, nil, lines)
		return
	}
	p, ok := a.cfg.Packages.Get(packages.KindAgent, f.From.Package)
	if !ok {
		writeError(w, http.StatusBadRequest, "from.package: no agent package named "+strconv.Quote(f.From.Package)+"; GET /api/v0/packages?kind=agent lists them")
		return
	}
	filled, bad := packages.FillAgent(p, f.With)
	if bad != nil {
		writeError(w, http.StatusBadRequest, bad.Error())
		return
	}
	fields := over(filled.Fields, f.Fields, sent)
	// A policy the body sent wins over the package's, whole, as any field does.
	if f.Policy == nil {
		lines = p.Lines()
	}
	// The refusal names the field where its value came from: the body, an
	// input (with.<name>), or the package's own spec.
	check := fields
	if fields.Mode == "" {
		writeError(w, http.StatusBadRequest, agents.BadMode)
		return
	}
	if field, why := agents.CheckField(&check); why != "" {
		switch in, fromInput := filled.Inputs[field]; {
		case sent[field] != nil:
			writeError(w, http.StatusBadRequest, why)
		case fromInput:
			writeError(w, http.StatusBadRequest, "with."+in+": "+why)
		default:
			writeError(w, http.StatusBadRequest, "package "+p.Package+", spec."+field+": "+why)
		}
		return
	}
	a.createAgent(w, r, fields, p.Ref(), lines)
}

// createAgent saves f as a new agent, made from the package from when it is
// not nil, and writes the reply. The door decided createAgent on every
// agent; the caller's policy decides it here on the agent's name.
func (a *API) createAgent(w http.ResponseWriter, r *http.Request, f agents.Fields, from *event.PackageRef, lines policy.Spec) {
	if !callerOf(r).decide(a, w, "createAgent", policy.Named(policy.Agent, strings.TrimSpace(f.Name))) {
		return
	}
	ag, err := a.agentsAs(r).CreateFrom(f, from, lines)
	var gap *policy.Gap
	if errors.As(err, &gap) {
		a.refuse(w, callerOf(r), policy.Ask{Action: "createAgent", On: policy.Named(policy.Agent, strings.TrimSpace(f.Name))}, policy.Decision{Rule: gap.Error()})
		return
	}
	if a.agentFailed(w, r, err) {
		return
	}
	out := a.saved(callerOf(r), ag, a.onRunners())
	out.Warnings = lines.Warnings(a.existsFor(callerOf(r)))
	writeJSON(w, http.StatusCreated, out)
}

// newAgentKeys are the JSON names of NewAgent's fields.
var newAgentKeys = map[string]bool{"name": true, "description": true, "harness": true, "access": true, "model": true,
	"key_env": true, "mode": true, "home": true, "from": true, "with": true, "policy": true}

// over is base with every field the body sent laid over it, by its JSON
// name in sent: a body's field wins over the package's, an empty string
// too (model "" is the harness's default; mode "" is refused as on any
// create). A null is a field not sent.
func over(base, body agents.Fields, sent map[string]json.RawMessage) agents.Fields {
	out := base
	given := func(k string) bool { v, ok := sent[k]; return ok && string(v) != "null" }
	if given("name") {
		out.Name = body.Name
	}
	if given("description") {
		out.Description = body.Description
	}
	if given("harness") {
		out.Harness = body.Harness
	}
	if given("access") {
		out.Access = body.Access
	}
	if given("model") {
		out.Model = body.Model
	}
	if given("key_env") {
		out.KeyEnv = body.KeyEnv
	}
	if given("mode") {
		out.Mode = body.Mode
	}
	if given("home") {
		out.Home = body.Home
	}
	return out
}

func (a *API) updateSaved(w http.ResponseWriter, r *http.Request, id string) {
	if a.cfg.Agents == nil {
		writeError(w, http.StatusNotFound, noAgents)
		return
	}
	data, err := io.ReadAll(r.Body)
	var f AgentRequest
	if err != nil || !decodeObjectBytes(data, &f) {
		writeError(w, http.StatusBadRequest, badAgent)
		return
	}
	// The door decided updateAgent on the name it has. A new name is decided
	// too: lines name agents by name, so taking one is taking what they say
	// of it.
	old, gerr := a.cfg.Agents.Get(ids.AgentID(id))
	name := strings.TrimSpace(f.Name)
	renamed := gerr == nil && name != "" && name != old.Name
	if renamed {
		if strings.Contains(name, "*") {
			writeError(w, http.StatusBadRequest, agents.NoPattern)
			return
		}
		if !callerOf(r).decide(a, w, "updateAgent", policy.Named(policy.Agent, name)) {
			return
		}
	}
	ag, err := a.agentsAs(r).Update(ids.AgentID(id), agents.Fields(f))
	if a.agentFailed(w, r, err) {
		return
	}
	out := a.saved(callerOf(r), ag, a.onRunners())
	if renamed {
		out.Warnings = a.linesNaming(callerOf(r), old.Name)
	}
	writeJSON(w, http.StatusOK, out)
}

// linesNaming says, for the reply to a rename, which lines name an agent by
// the name it had: they match nothing now. Only of keys c may read.
func (a *API) linesNaming(c *caller, name string) []string {
	if a.cfg.Keys == nil {
		return nil
	}
	keys, err := a.cfg.Keys.Keys(queue.DefaultTeam)
	if err != nil {
		return nil
	}
	var out []string
	for _, k := range keys {
		if k.Policy == nil || !c.readsKey(k) {
			continue
		}
		for _, line := range k.Policy.Naming(policy.Agent, name) {
			out = append(out, k.ID+" "+line+" names the agent by its old name; it matches nothing now")
		}
	}
	return out
}

func (a *API) removeSaved(w http.ResponseWriter, r *http.Request, id string) {
	if !noBody(w, r) {
		return
	}
	if a.cfg.Agents == nil {
		writeError(w, http.StatusNotFound, noAgents)
		return
	}
	// Its key ends with it. The key.revoked in the record then has each machine
	// remove the agent's own home (jobs/lifecycle.go).
	err := a.agentsAs(r).Remove(ids.AgentID(id))
	if a.agentFailed(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// agentsAs is the saved agents, written by r's caller: a new agent's key is
// made by its key, or, for a turn, by its agent's.
func (a *API) agentsAs(r *http.Request) agents.Editor {
	return a.cfg.Agents.As(callerRef(r), actorOf(r))
}

// agentFailed answers err, if there is one, and says whether it did.
func (a *API) agentFailed(w http.ResponseWriter, r *http.Request, err error) bool {
	var bad *agents.Invalid
	switch {
	case err == nil:
		return false
	case a.writeKeyEnded(w, r, err):
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, bad.Why)
	case errors.Is(err, agents.ErrNotFound):
		writeError(w, http.StatusNotFound, noAgent)
	case errors.Is(err, agents.ErrFull):
		writeError(w, http.StatusConflict, tooManyAgs)
	default:
		a.internal(w)
	}
	return true
}
