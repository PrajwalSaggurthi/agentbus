package api

// /api/v0/integrations: the integrations block (package integration). An
// integration is another service a turn reaches through the tools edge on
// control, with a secret control adds and the turn never holds. It is added from
// a package, which fixes where its calls go: an ordinary line of the caller's
// key, createIntegration on Integration::<name>. Its secret is its setting, set
// with PUT /api/v0/secrets/integration/<name> (secrets.go), which adds nothing.
//
// Its MCP tools are served as <integration>_<tool> beside AgentBus's own
// (run kind integration). Its HTTP form, a request/response API, is passed
// through at /api/v0/integrations/{id}/http/{path}. Its git form is passed
// through at /api/v0/integrations/{id}/git/{path}, streamed and unread
// (integrationgit.go). No integration gets an adapter of its own.
//
// Who may call them: policy only; the integration holds no list of agents.
// STOPGAP until policy on keys lands: the turn's rules by tool name decide,
// the same allow/ask/forbid every AgentBus tool is decided by
// (gateway.DecideTool). A tool is listed to a turn whose rules allow it by
// name; a call is decided by the gate as any tool call is: allow runs, ask is
// held for a person, forbid is refused. The same names decide the HTTP
// form's paths (<integration>_<path name>) and the git form's reads and
// pushes (<integration>_git_read, <integration>_git_push).
//
// Each call that leaves is recorded integration.requested before it leaves
// and integration.completed once answered: who called, names, kind, the
// repository where there is one, secret name and version, status, time and
// size, never a header, an input or an answer.

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/gateway"
	"github.com/staysup/agentbus/integration"
	"github.com/staysup/agentbus/jobs"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/queue"
	"github.com/staysup/agentbus/run"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/toolreg"
)

// IntegrationList is GET /api/v0/integrations.
type IntegrationList struct {
	Integrations []IntegrationView    `json:"integrations" doc:"Every integration control keeps, by name, each with whether it is ready."`
	Packages     []IntegrationPackage `json:"packages" doc:"The integration packages not added yet: one for each integration a person can add. A package leaves this list once its integration is in integrations."`
}

// IntegrationState is whether an integration is ready.
type IntegrationState struct {
	Ready     bool   `json:"ready" doc:"Its calls can go: all its package needs is met, such as its secret, and the last answer that says so, in the record, shows the service took it. That is the read of its tools when its secret was set, or any call since. With an MCP server and no such answer yet, it is not ready, and why says it has not been checked. One with no MCP server has nothing to check it with, so it is ready until a call shows otherwise."`
	Why       string `json:"why,omitempty" doc:"When not ready: why, in words for the person, such as that its secret is not set, with how to get one, that a runner lacks what its package needs, that the service refused the token (401), could not be reached or has not been checked yet. A Copy or Sandbox turn, which may not know which secrets are set, reads the same words whatever the reason; one the rules let call it still learns how each of its calls ended, and one whose rules ask a person is told at once, with nobody asked, that a call cannot go."`
	SecretSet *bool  `json:"secret_set,omitempty" doc:"Its secret is saved. Absent when it takes none, and for a Copy or Sandbox turn, which may not know which secrets are set."`
}

// IntegrationPackage is one integration a person can add.
type IntegrationPackage struct {
	Package string        `json:"package" doc:"The package's name, and the name its integration will have, such as github."`
	Version int           `json:"version" doc:"Its version."`
	Title   string        `json:"title" doc:"What a person calls it, such as GitHub."`
	Summary string        `json:"summary" doc:"The first line of its description."`
	Secret  string        `json:"secret,omitempty" doc:"The secret to set once it is added, such as integration/github, with PUT /api/v0/secrets/<secret>. Absent: it takes none."`
	Needs   *PackageNeeds `json:"needs,omitempty" doc:"What it needs, each with how to meet it and whether it is met now. None has to be met to add it."`
}

// ToolsRead is what a read of an integration's tools left out.
type ToolsRead struct {
	Unlisted []string `json:"unlisted,omitempty" doc:"The tools the package names that the server did not list when they were read just now. They are not served."`
	Refused  []string `json:"refused,omitempty" doc:"The tools the server listed, when they were read just now, with a description or input schema that holds a credential AgentBus knows, such as the integration's own secret. They are not kept and not served: a schema with a part hidden would no longer say what the tool takes, and a server that hands out the secret in its tools is not trusted with them."`
}

// SecretIntegration is the integration whose secret was set.
type SecretIntegration struct {
	Name  string   `json:"name" doc:"The integration's name, such as github."`
	Title string   `json:"title,omitempty" doc:"What a person calls it, such as GitHub."`
	Hosts []string `json:"hosts,omitempty" doc:"Each host this secret goes to, such as api.githubcopilot.com: at once, to read the service's tools, and on each call. They are its package's."`
	ToolsRead
	IntegrationState
}

// IntegrationView is one integration as the API shows it.
type IntegrationView struct {
	integration.Record
	IntegrationState
	Remote string `json:"remote,omitempty" doc:"With a git form: the path its repositories are served at, such as /api/v0/integrations/github/git/. A turn joins it to control's address in its environment, $AGENTBUS_URL, which its runner handed it: never plain http to a host off the runner's machine. A git remote is $AGENTBUS_URL<remote><owner>/<repo>.git, sent with the turn's own token ($AGENTBUS_TOKEN) as a bearer token. Control passes git's bytes on to the service, with the integration's secret added."`
	ToolsRead
}

// IntegrationRequest is the body of POST /api/v0/integrations.
type IntegrationRequest struct {
	From IntegrationFrom `json:"from" doc:"The integration package to add it from."`
}

// IntegrationFrom names the package an integration is made from.
type IntegrationFrom struct {
	Package string `json:"package" doc:"The name of an integration package, as GET /api/v0/packages?kind=integration lists it."`
}

const (
	noIntegrations    = "this service keeps no integrations: it is not control"
	noIntegration     = "no such integration"
	integrationAuthor = "Adding one is createIntegration and removing one removeIntegration, both at permissions, on Integration::<name>: an ordinary line of the caller's key decides, for a turn as for an API key. A Copy or Sandbox turn holds no permissions."
	integrationDoc    = "An integration is another service an agent reaches through AgentBus's tools edge on control: its MCP server's tools, served as <integration>_<tool> beside AgentBus's own, and optionally paths of an HTTP API, and its git repositories for git itself, passed through as they are. " +
		"It takes two steps: add it from its package (POST /api/v0/integrations), then set its secret (PUT /api/v0/secrets/integration/<name>). Its package fixes where its calls go: no request names an address, and a service at another address is another package. What it may reach is the service's to say, by the token's own rights: AgentBus copies none of that. Control adds the secret to each call: AgentBus gives it to no turn, and writes it to no event, log or file but its secret store. The service holds it too, and one that handed it back in a changed form would not be caught. Git's answers are passed on unread: a service that wrote the token into its own git answer would hand it to the turn. So add only a service you trust with it. " +
		"Who may call each tool is the rules', by its name (allow, ask and forbid in the settings, such as tool:github_create_pull_request), never the integration's: it holds no list of agents. A turn lists only the tools its rules allow; a call is decided as any tool's: allow runs, ask is held for a person, forbid is refused. " +
		"Each call is recorded as integration.requested before it leaves and integration.completed once answered: who called, names, kind, the repository where there is one, the secret's name and version, status, time and size. "
)

var (
	integrationMissing = fail(http.StatusNotFound, noIntegrations+", or no integration has that name.")
	integrationRoutes  = []route{
		{method: "GET", path: "/api/v0/integrations", op: "listIntegrations", level: policy.Read, in: inNone,
			at:      atNothing,
			tag:     "Settings",
			summary: "List integrations",
			doc:     "The integrations control keeps, each with its tools and their kinds, its http form's paths, the name of its secret (never its value), the package it was made from, and whether it is ready or why not. packages are the ones not added yet, each with what it needs and how to get it. " + integrationDoc + "No body is read.",
			replies: []reply{ok(200, IntegrationList{}, "The integrations."), badRequest, fail(404, noIntegrations)},
			serve:   plain((*API).listIntegrations)},
		{method: "GET", path: "/api/v0/integrations/{id}", op: "getIntegration", level: policy.Read, in: inNone,
			at: atNothing, idDoc: "An integration's name, such as github. Another shape gets 404.",
			tag:     "Settings",
			summary: "Read an integration",
			doc:     "One integration, with remote, when it has a git form: the path its git repositories are served at, which a turn joins to $AGENTBUS_URL. No body is read.",
			replies: []reply{ok(200, IntegrationView{}, "The integration."), badRequest, integrationMissing},
			serve:   (*API).getIntegration},
		{method: "POST", path: "/api/v0/integrations", op: "createIntegration", level: policy.Permissions, in: inNone, res: policy.Integration,
			tag:     "Settings",
			summary: "Add an integration",
			doc: "Add the integration of a package. It asks for no secret: the integration is not ready, and nothing is sent to its service, until PUT /api/v0/secrets/integration/<name> sets it. " + integrationDoc +
				"A secret of its name that was kept before the add is not used: set it again. " +
				"With an MCP server that needs no secret, control reads its tools/list once, for 30 seconds at most, and keeps each listed tool's description and inputs. A service that cannot be reached leaves the integration added and not ready, and why says so. " +
				"The integration is bound to one version of its secret (secret_version), and each call takes that version only, so a call started before the integration was removed and added again, or before its secret was set again, is refused and sends nothing. " +
				"Its tools' names are its own from the add to its removal, whether or not they are served yet. A name already kept, or a tool name another tool has, gets 409. The add is recorded as integration.added before the reply. " + integrationAuthor,
			body: IntegrationRequest{},
			replies: []reply{ok(201, IntegrationView{}, "Added; ready says whether it can be used yet."), badRequest, fail(404, noIntegrations),
				fail(http.StatusConflict, "An integration of that name is kept, a tool has one of its names, or there are too many; error says which."), storeFailed},
			serve: plain((*API).createIntegration)},
		{method: "DELETE", path: "/api/v0/integrations/{id}", op: "removeIntegration", level: policy.Permissions, in: inNone, res: policy.Integration,
			idDoc:   "An integration's name, such as github. Another shape gets 404.",
			tag:     "Settings",
			summary: "Remove an integration",
			doc:     "Remove an integration: its tools and paths are served no more, and its secret, integration/<name>, is removed with it. One that takes no secret leaves a secret of that name as it is. One whose package is not in this release is removed the same way. Recorded as integration.removed, and the secret's removal as secret.removed, before the reply. No body is read. " + integrationAuthor,
			replies: []reply{{status: 204, doc: "Removed.", empty: true}, badRequest, integrationMissing, storeFailed},
			serve:   (*API).removeIntegration},
	}
	// integrationHTTPDoc says what the pass-through does, for its two
	// routes.
	integrationHTTPDoc = "A path of the integration's http form, a request/response API, passed through to its service as it is, with the integration's secret added by control. Never git's smart HTTP: that is the git form (/api/v0/integrations/{id}/git/{path}). " +
		"Send the turn's own token as a bearer token. Only the paths the integration lists are passed, each decided by the rules as a tool named <integration>_<path name>: allow passes it, ask holds it for a person, forbid refuses it. " +
		"Only the request's Content-Type, Accept and Content-Encoding go on. Of the answer only a Content-Type of application/json or text/plain comes back, with Cache-Control: no-cache; the answer is read whole and passes the redactor, and one that holds what looks like a credential, or is git's own, gets 502; a non-2xx answer gets its status with fixed words, which say when the service refused the token (401) or the request (403), never the service's body. " +
		"Recorded as integration.requested and integration.completed. The body is at most 256 MiB."
	integrationHTTPReplies = []reply{{status: 200, doc: "The service's answer, passed through.", raw: true}, badRequest,
		fail(http.StatusForbidden, "The rules refuse the path, a person refused it, or the token may not call it."),
		fail(http.StatusNotFound, "No such integration, or it passes no such path."),
		fail(http.StatusBadGateway, "The integration is not ready, such as with no secret set, and nothing was sent; or the service could not be reached. error says which.")}
	integrationHTTPRoutes = []route{
		{method: "GET", path: "/api/v0/integrations/{id}/http/{path}", op: "integrationGet", level: policy.Read, in: inNone, perCall: true,
			at: atBody, toolsSwitch: true, idDoc: "An integration's name, such as github. Another shape gets 404.",
			tag: "Service", summary: "Pass GET through an integration", doc: integrationHTTPDoc,
			replies: integrationHTTPReplies, serve: (*API).integrationHTTP},
		{method: "POST", path: "/api/v0/integrations/{id}/http/{path}", op: "integrationPost", level: policy.Read, in: inNone, perCall: true,
			at: atBody, toolsSwitch: true, idDoc: "An integration's name, such as github. Another shape gets 404.",
			tag: "Service", summary: "Pass POST through an integration", doc: integrationHTTPDoc,
			body: map[string]any{}, bodyOpt: true,
			replies: integrationHTTPReplies, serve: (*API).integrationHTTP},
		{method: "GET", path: "/api/v0/integrations/{id}/git/{path}", op: "integrationGitGet", level: policy.Read, in: inNone, perCall: true,
			at: atBody, toolsSwitch: true, idDoc: "An integration's name, such as github. Another shape gets 404.",
			tag: "Service", summary: "Read an integration's git repository", doc: integrationGitDoc,
			replies: integrationGitReplies, serve: (*API).integrationGit},
		{method: "POST", path: "/api/v0/integrations/{id}/git/{path}", op: "integrationGitPost", level: policy.Read, in: inNone, perCall: true,
			at: atBody, toolsSwitch: true, idDoc: "An integration's name, such as github. Another shape gets 404.",
			tag: "Service", summary: "Fetch or push a repository", doc: integrationGitDoc,
			body: map[string]any{}, bodyOpt: true,
			replies: integrationGitReplies, serve: (*API).integrationGit},
	}
)

// integrationPrefix is where the pass-through routes start.
const integrationPrefix = "/api/v0/integrations"

// isIntegrationHTTP says p is a pass-through path.
func isIntegrationHTTP(p string) bool {
	rest, ok := strings.CutPrefix(p, integrationPrefix+"/")
	if !ok {
		return false
	}
	_, after, ok := strings.Cut(rest, "/")
	return ok && strings.HasPrefix(after, "http/")
}

// isIntegrationGit says p is a git form's path.
func isIntegrationGit(p string) bool {
	rest, ok := strings.CutPrefix(p, integrationPrefix+"/")
	if !ok {
		return false
	}
	_, after, ok := strings.Cut(rest, "/")
	return ok && strings.HasPrefix(after, "git/")
}

// viewOf is rec, kept, as c sees it.
func (a *API) viewOf(c *caller, rec integration.Record) (IntegrationView, error) {
	st, err := a.keptState(c, rec)
	v := IntegrationView{Record: rec, IntegrationState: st}
	if !seesSecrets(c) {
		v.SecretVersion = "" // it changes with every set of the secret
	}
	if rec.Git != nil {
		// A path, which a turn joins to control's address as its runner
		// handed it (harness.URLEnv, AGENTBUS_URL): which address that is,
		// the runner knows and control does not (his answer, 2026-12-21).
		// The runner never hands a turn plain http to a host off its
		// machine (run.TurnURL).
		v.Remote = integrationPrefix + "/" + rec.Name + "/git/"
	}
	return v, err
}

// notReady is all a caller who may not know which secrets are set reads of
// why an integration is not ready: the same words for every reason, since a
// reason tells whether its secret is set. Whether it is ready every reader is
// told, and a caller the rules let call it learns how each call ended.
const notReady = "it is not ready; the person can see why in AgentBus"

// unchecked is an integration whose service has given no answer, in the
// record, to a call with the secret it now takes.
const unchecked = "it has not been checked yet: the record holds no answer of its service to a call with what it uses now; to check it, set its secret again, or, if it takes none, remove it and add it again"

// keptState says whether rec, kept, is ready, as c may know it.
func (a *API) keptState(c *caller, rec integration.Record) (IntegrationState, error) {
	st, err := a.stateOf(c, rec)
	if !st.Ready && !seesSecrets(c) {
		st.Why = notReady
	}
	return st, err
}

// stateOf says whether rec, kept, is ready: what its package needs is met, and
// the last call that says so was taken by the service. That call is read
// from the record, so it holds across a restart, and the next call the
// service takes, or refuses the token of, changes it. With an MCP server,
// whose tools are read as it is added or its secret is set, no such call is
// not ready; without one there is nothing to check it with.
func (a *API) stateOf(c *caller, rec integration.Record) (IntegrationState, error) {
	st := IntegrationState{}
	if rec.Secret != "" && seesSecrets(c) {
		n, err := credentials.ParseName(rec.Secret)
		if err == nil && a.cfg.Secrets != nil {
			s, err := a.cfg.Secrets.Status(n)
			if err != nil {
				return st, err
			}
			st.SecretSet = shown(s.Set)
		}
	}
	if st.Why = a.integrationNeeds(c, rec); st.Why != "" {
		return st, nil
	}
	why, answered, err := a.lastRefusal(rec)
	if err == nil && !answered && rec.MCP != nil {
		why = unchecked
	}
	st.Ready, st.Why = err == nil && why == "", why
	return st, err
}

// lastRefusal is why the last call of rec with its secret says the service
// is not ready, or "": the read of its tools failed, or it refused the token.
// found is false when the record holds no call that says either way.
func (a *API) lastRefusal(rec integration.Record) (why string, found bool, err error) {
	e, found, err := a.cfg.Store.LastIntegrationCall(rec.Name, rec.SecretVersion)
	if err != nil || !found {
		return "", false, err
	}
	if e.ToolName == integration.ListToolsName || e.Status == http.StatusUnauthorized {
		why = e.Error
	}
	return why, true, nil
}

// addable are the integration packages with no integration kept of their name.
func (a *API) addable(c *caller) []IntegrationPackage {
	out, found := []IntegrationPackage{}, a.onRunners()
	for _, p := range a.cfg.Packages.List(packages.KindIntegration) {
		if _, kept := a.cfg.Integrations.Get(p.Package); kept {
			continue
		}
		rec, _ := a.cfg.Packages.Integration(p.Package)
		needs, _ := a.needsNow(c, p, nil, found)
		out = append(out, IntegrationPackage{Package: p.Package, Version: p.Version, Title: p.Title, Summary: p.FirstLine(), Secret: rec.Secret, Needs: needs})
	}
	return out
}

// seesSecrets says c may know which secrets are set: one whose policy lets it
// list them (GET /api/v0/secrets), so a Copy or Sandbox turn is not told here
// either.
func seesSecrets(c *caller) bool { return c.Decide(policy.Ask{Action: "listSecrets"}).Allow }

func shown(b bool) *bool { return &b }

func (a *API) listIntegrations(w http.ResponseWriter, r *http.Request) {
	if !noBody(w, r) {
		return
	}
	if a.cfg.Integrations == nil {
		writeError(w, http.StatusNotFound, noIntegrations)
		return
	}
	out := IntegrationList{Integrations: []IntegrationView{}}
	for _, rec := range a.cfg.Integrations.List() {
		v, err := a.viewOf(callerOf(r), rec)
		if err != nil {
			a.internal(w)
			return
		}
		out.Integrations = append(out.Integrations, v)
	}
	out.Packages = a.addable(callerOf(r))
	writeJSON(w, http.StatusOK, out)
}

func (a *API) getIntegration(w http.ResponseWriter, r *http.Request, id string) {
	if !noBody(w, r) {
		return
	}
	rec, ok := a.cfg.Integrations.Get(id) // a nil store has none
	if !ok {
		writeError(w, http.StatusNotFound, noIntegration)
		return
	}
	v, err := a.viewOf(callerOf(r), rec)
	if err != nil {
		a.internal(w)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (a *API) createIntegration(w http.ResponseWriter, r *http.Request) {
	if a.cfg.Integrations == nil {
		writeError(w, http.StatusNotFound, noIntegrations)
		return
	}
	var req IntegrationRequest
	if !decodeObject(r, &req) || req.From.Package == "" {
		writeError(w, http.StatusBadRequest, `the body must be {"from":{"package":"<name>"}} and nothing else: an integration is added from its package, which fixes where its calls go, and its secret is set after`)
		return
	}
	rec, ok := a.cfg.Packages.Integration(req.From.Package)
	if !ok {
		writeError(w, http.StatusBadRequest, "from.package: no integration package named "+strconv.Quote(req.From.Package)+"; GET /api/v0/packages?kind=integration lists them")
		return
	}
	if !callerOf(r).decide(a, w, "createIntegration", policy.Named(policy.Integration, rec.Name)) {
		return
	}
	rec.Added = a.cfg.Now().UTC()
	// Bound to no secret, even with one of its name kept: a secret goes to a
	// service only once it is set for the integration that is added.
	hold := toolsHold{a: a}
	defer hold.end()
	if a.integrationFailed(w, a.cfg.Integrations.Add(integrationCaller(r), rec, func() error {
		hold.start()
		return a.namesFree(rec)
	})) {
		return
	}
	a.logKey("integration.added name=%s", rec.Name)
	a.syncIntegrations(a.cfg.Integrations.List())
	hold.end()
	if a.recordIntegrations() != nil {
		a.integrationFailed(w, errAddNotRecorded)
		return
	}
	v, err := a.checkIntegration(r, rec)
	if a.integrationFailed(w, err) {
		return
	}
	writeJSON(w, http.StatusCreated, v)
}

// checkIntegration is what an add and a set of a secret end with: it reads the
// tools of rec, kept, from its service, if it has all it needs to, serves them,
// and answers how the integration stands. A read that fails keeps the tools there
// were. It asks for the secret only, not for what a runner must have: it goes
// from control, and the integration is then ready as soon as a runner has that.
// It holds no lock: the service may take its time. Its error is the
// caller's key revoked, or the record or the store unread.
func (a *API) checkIntegration(r *http.Request, rec integration.Record) (IntegrationView, error) {
	var read ToolsRead
	why := ""
	if rec.MCP != nil && a.edge().Usable(rec) == nil {
		listed, failed, err := a.readTools(r, rec)
		if err == nil && failed == "" {
			read = ToolsRead{Unlisted: listed.Missing, Refused: listed.Refused}
			err = a.keepTools(r, listed.Record)
		}
		if err != nil {
			return IntegrationView{}, err
		}
		why = failed
	}
	now, kept := a.cfg.Integrations.Get(rec.Name)
	if !kept {
		now = rec // removed meanwhile, its secret with it: not ready
	}
	c := callerOf(r)
	v, err := a.viewOf(c, now)
	v.ToolsRead = read
	if why != "" && seesSecrets(c) && now.Same(rec) && now.SecretVersion == rec.SecretVersion {
		v.Ready, v.Why = false, why // the record may not hold it
	}
	return v, err
}

// integrationCaller is r's caller as a change of an integration names it.
func integrationCaller(r *http.Request) integration.Caller {
	return integration.Caller{Ref: callerRef(r), By: actorOf(r)}
}

// toolsHold is toolsMu held over the end of a change of an integration: taken
// inside its transaction (start), which is the order every change of a tool
// takes the two in (withLive), and given up once the change is written and
// served (end), so nobody else takes one of its names between. Nothing that
// holds it may ask the queue for anything, or change the store: whoever has the
// queue's transaction may be waiting for toolsMu.
type toolsHold struct {
	a    *API
	held bool
}

func (h *toolsHold) start() {
	h.a.toolsMu.Lock()
	h.held = true
}

// end gives toolsMu up, if it is held.
func (h *toolsHold) end() {
	if h.held {
		h.held = false
		h.a.toolsMu.Unlock()
	}
}

// Changes of an integration that are made, and whose event could not be
// written yet. It is due with the change (queue/integrations.go), and control's
// tick writes it.
var (
	errAddNotRecorded    = errors.New("the integration was added, but the record could not be written yet")
	errRemoveNotRecorded = errors.New("the integration was removed, but the record could not be written yet")
)

// recordIntegrations writes what the integrations owe the record now, so an add
// and a removal are in it before they answer. It is with what the keys owe: both
// are the queue's. The caller holds no toolsMu.
func (a *API) recordIntegrations() error { return a.recordKeys() }

// nameTaken is a tool that has one of the names an integration would.
type nameTaken string

func (n nameTaken) Error() string {
	return "a tool named " + string(n) + " is served already; an integration's tools need names of their own"
}

// namesFree is nil when rec may be kept: none of its name is, and nothing
// else has one of its names. The caller holds toolsMu.
func (a *API) namesFree(rec integration.Record) error {
	if _, kept := a.cfg.Integrations.Get(rec.Name); kept {
		return integration.ErrExists
	}
	for _, name := range rec.Names() {
		if a.registry.Taken(name) {
			return nameTaken(name)
		}
	}
	return nil
}

// readTools reads the tools rec's server lists, with its secret, within
// outsideLimit: a service that never answers holds no save and no add. It is a
// call with the secret: recorded as one, requested before it leaves and
// completed once answered (review P2, 2026-12-21). why says, in fixed words, how
// a read failed; its error is the caller's key revoked.
func (a *API) readTools(r *http.Request, rec integration.Record) (listed integration.Listed, why string, err error) {
	ic := a.newIntegrationCall(r, callerOf(r), rec, integration.ListToolsName, integration.KindRead)
	if err := ic.requested(); errors.Is(err, queue.ErrTreeRevoked) {
		return listed, "", err
	} else if err != nil {
		return listed, "the read of its tools could not be recorded, so they were not asked for", nil
	}
	ctx, end := a.outside(r.Context())
	defer end()
	if listed, err = a.edge().ListTools(ctx, rec); err != nil {
		why = callFailed
		var ref *integration.Refused
		if errors.As(err, &ref) {
			why = ref.Why
		}
	}
	ic.completed(listed.Status, listed.Bytes, why)
	return listed, why, nil
}

// keepTools keeps and serves the tools of rec, just read from its server with
// its secret, if the integration kept is still that one at that version of
// it; a newer save's or add's tools are its own to keep.
// It takes the locks an add takes.
func (a *API) keepTools(r *http.Request, rec integration.Record) error {
	hold := toolsHold{a: a}
	defer hold.end()
	if err := a.cfg.Integrations.Refresh(integrationCaller(r), rec, hold.start); err != nil {
		return err
	}
	a.syncIntegrations(a.cfg.Integrations.List())
	return nil
}

// callFailed is a call that failed with no words of the edge's own.
const callFailed = "the call through the integration failed"

// unready is why no call through rec, kept, can go now, in words c may know, or
// "". A call the rules let through is refused by it before a person is asked and
// before anything is sent (gateIntegration). A service that refused the token does not count: the next
// call says whether it still does.
func (a *API) unready(c *caller, rec integration.Record) string {
	unmet := a.integrationNeeds(c, rec)
	if unmet == "" {
		return ""
	}
	why := notReady
	if seesSecrets(c) {
		why = "it is not ready: " + unmet
	}
	return "the integration " + rec.Name + " takes no call now, and nothing was sent: " + why
}

// told is why a call through rec that reached the edge was refused, ref, in
// words c may know: it may have stopped being ready since it was let through.
func (a *API) told(c *caller, rec integration.Record, ref *integration.Refused) string {
	if now, kept := a.cfg.Integrations.Get(rec.Name); kept {
		rec = now
	}
	if why := a.unready(c, rec); ref.NotSent && why != "" {
		return why
	}
	return ref.Why
}

// unserved answers a call of name when an integration has that name and
// does not serve it: its tools are not described, and so not listed,
// until its service has been read. The rules decide it as any call.
func (a *API) unserved(r *http.Request, c *caller, name string, args map[string]any) (toolResult, bool, error) {
	for _, rec := range a.cfg.Integrations.List() {
		if rec.MCP == nil || !slices.ContainsFunc(rec.MCP.Tools, func(t integration.ServerTool) bool { return integration.ToolName(rec.Name, t.Name) == name }) {
			continue
		}
		st, err := a.keptState(c, rec)
		if err != nil {
			return toolResult{}, true, err
		}
		why := "the integration " + rec.Name + " does not offer this tool now"
		if !st.Ready {
			why = "the integration " + rec.Name + " takes no call of this tool now, and nothing was sent: " + st.Why
		}
		_, res := a.gateIntegration(r, c, name, args, why) // never let through
		return res, true, nil
	}
	return toolResult{}, false, nil
}

func (a *API) removeIntegration(w http.ResponseWriter, r *http.Request, id string) {
	if !noBody(w, r) {
		return
	}
	if a.cfg.Integrations == nil {
		writeError(w, http.StatusNotFound, noIntegrations)
		return
	}
	c := integrationCaller(r)
	hold := toolsHold{a: a}
	defer hold.end()
	err := a.cfg.Integrations.Remove(c, id, func(secret string) error {
		hold.start()
		// The secret goes with it, and first (package integration, store.go, says
		// why): one that cannot be removed keeps the integration. Only the secret
		// it takes: one that takes none leaves a secret of its name alone.
		if secret == "" || a.cfg.Secrets == nil {
			return nil
		}
		sec, err := credentials.ParseName(secret)
		if err != nil {
			return err
		}
		return a.cfg.Secrets.Remove(sec, credentials.Write{By: c.By, Expect: credentials.Expect{Any: true}})
	})
	if a.integrationFailed(w, err) {
		return
	}
	a.logKey("integration.removed name=%s", id)
	a.syncIntegrations(a.cfg.Integrations.List())
	hold.end()
	if a.recordIntegrations() != nil {
		a.integrationFailed(w, errRemoveNotRecorded)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// integrationFailed answers err, if there is one, and says whether it did.
func (a *API) integrationFailed(w http.ResponseWriter, err error) bool {
	if writeRevoked(w, err) {
		return true
	}
	if err == nil {
		return false
	}
	status, why := integrationWords(err)
	if status == http.StatusInternalServerError && why == internalWords {
		a.internal(w)
		return true
	}
	writeError(w, status, why)
	return true
}

// internalWords are an integration's change that failed inside AgentBus.
const internalWords = "it could not be saved or recorded; try again"

// integrationWords are the status and the fixed words of err, a change of an
// integration that was not made.
func integrationWords(err error) (int, string) {
	var name nameTaken
	switch {
	case errors.As(err, &name):
		return http.StatusConflict, name.Error()
	case errors.Is(err, credentials.ErrNotUndone):
		return http.StatusInternalServerError, credentials.ErrNotUndone.Error()
	case errors.Is(err, integration.ErrExists):
		return http.StatusConflict, "an integration of that name is kept; remove it first"
	case errors.Is(err, integration.ErrNotFound):
		return http.StatusNotFound, noIntegration
	case errors.Is(err, integration.ErrFull):
		return http.StatusConflict, "too many integrations; remove some first"
	case errors.Is(err, errAddNotRecorded), errors.Is(err, errRemoveNotRecorded):
		return http.StatusInternalServerError, err.Error() + "; it is written as soon as it can be"
	}
	return http.StatusInternalServerError, internalWords
}

// syncIntegrations sets the tools of list, the integrations kept, on the
// registry and rebuilds the tools served. The caller holds toolsMu, or is
// New.
func (a *API) syncIntegrations(list []integration.Record) {
	var tools []toolreg.Tool
	owned := map[string]string{}
	for _, rec := range list {
		for _, name := range rec.Names() {
			owned[name] = rec.Name
		}
		for _, t := range rec.Served() {
			desc := strings.TrimSpace(t.Description)
			if desc == "" {
				desc = t.Name
			}
			with := ", with the person's account there; AgentBus adds the credential. Kind: "
			if rec.Secret == "" {
				with = ", which takes no credential. Kind: "
			}
			desc += "\n\n(Through the integration " + rec.Name + with + t.Kind + ".)"
			tools = append(tools, toolreg.Tool{Name: integration.ToolName(rec.Name, t.Name), Description: desc, Inputs: t.Inputs,
				Where: toolreg.WhereControl, Run: toolreg.Run{Kind: toolreg.RunIntegration, Integration: rec.Name, Tool: t.Name, IntegrationKind: t.Kind}})
		}
	}
	a.registry.SetIntegrations(tools, owned)
	a.rebuildTools()
}

// edge is the integrations' edge: control's secret store.
func (a *API) edge() *integration.Edge {
	return &integration.Edge{Secrets: a.cfg.Secrets, Via: a.cfg.IntegrationVia, Version: a.cfg.Build.Version}
}

// integrationAnnotations are MCP's hints for an integration tool, from its
// kind in the package. destructiveHint stays false, as for every tool
// (annotations): the rules decide, and codex refuses a destructive tool it
// cannot ask about.
func integrationAnnotations(kind string) map[string]any {
	read := kind == integration.KindRead
	return map[string]any{"readOnlyHint": read, "destructiveHint": false, "idempotentHint": read, "openWorldHint": true}
}

// keyAskRefused is the refusal of a call the rules ask a person about, made
// with a key: it has no turn to be held in.
const keyAskRefused = "Refused by the AgentBus gateway: Settings ask a person for this tool, and a call made with a key has no turn to hold it in. The call did not run."

// integrationActor is who acts through an integration or changes one: the
// person, or an agent held to its rules.
type integrationActor struct {
	person bool
	rules  gateway.Rules
}

// integrationActorOf is c as integrations see it, the one answer every
// integration route asks. A key never has more than whoever made it
// (review 2 P1 3): a key a turn made, at any depth, is no person's, and is
// held to the rules a Direct turn starting now takes (settings.NoRules of
// the rules kept now: every tool allowed, the forbids kept), as a turn is
// to its own. The person's own key, made by no turn, is the person's.
// STOPGAP until policy on keys (0.7.2 item 4) gives each key its own.
func (a *API) integrationActorOf(c *caller) (integrationActor, error) {
	if c.Turn != "" {
		return integrationActor{rules: c.toolRules()}, nil
	}
	if c.KeyID == "" {
		return integrationActor{person: true}, nil
	}
	byAgent, err := a.keyMadeByAgent(c.KeyID)
	if err != nil || !byAgent {
		return integrationActor{person: !byAgent}, err
	}
	p, err := a.rulesOf(run.Grant{})
	if err != nil {
		return integrationActor{}, err
	}
	p, _ = settings.NoRules(p)
	return integrationActor{rules: gateway.Rules{Allow: p.Allow, Ask: p.Ask, Forbid: p.Forbid}}, nil
}

// keyMadeByAgent says an agent's turn made key id, or a key above it: such a
// key names the turn, or has an agent's own key up its chain (queue.Key.ByTurn,
// Agent, MadeBy). A link the keys no longer list was revoked:
// queue.ErrTreeRevoked, so the answer is never wider than the record shows.
func (a *API) keyMadeByAgent(id string) (bool, error) {
	if a.cfg.Keys == nil {
		return false, nil
	}
	ks, err := a.cfg.Keys.Keys(queue.DefaultTeam)
	if err != nil {
		return false, err
	}
	byID := make(map[string]queue.Key, len(ks))
	for _, k := range ks {
		byID[k.ID] = k
	}
	for seen := map[string]bool{}; !seen[id]; {
		seen[id] = true
		k, ok := byID[id]
		switch {
		case !ok:
			return true, queue.ErrTreeRevoked
		case k.Agent != "" || k.ByTurn != "":
			return true, nil
		case k.MadeBy == "":
			return false, nil
		}
		id = k.MadeBy
	}
	return true, nil
}

// integrationListed says c's list holds the integration tool name: an
// agent, a turn or a key a turn made, whose rules allow it by name.
// STOPGAP until policy on keys: the tool-name rules are who may use an
// integration.
func (a *API) integrationListed(c *caller, name string) bool {
	act, err := a.integrationActorOf(c)
	if err != nil || act.person {
		return false
	}
	if dec, _ := gateway.DecideTool(act.rules, "tool:*"); dec == gateway.Refuse {
		return false
	}
	dec, _ := gateway.DecideTool(act.rules, name)
	return dec == gateway.Allow
}

// gateIntegration decides one call through an integration by its caller's
// rules, by name (the stopgap), for every caller (integrationActorOf): ok
// false has refused it, with what the agent reads. The person's own key is
// not held to the rules, as for any tool call (gateToolCall). cannot is why no
// such call can go now, or "": a caller the rules forbid the call is refused
// without it, and a person is not asked about a call that cannot go.
func (a *API) gateIntegration(r *http.Request, c *caller, name string, args map[string]any, cannot string) (bool, toolResult) {
	notNow := toolFail(cannot)
	notNow.status = http.StatusBadGateway
	act, err := a.integrationActorOf(c)
	if errors.Is(err, queue.ErrTreeRevoked) {
		res := toolFail(toolStatus(http.StatusUnauthorized) + ": a valid bearer token is required")
		res.status = http.StatusUnauthorized
		return false, res
	}
	if err != nil {
		res := toolFail(toolStatus(http.StatusInternalServerError) + ": who is calling could not be read, so the call did not leave")
		res.status = http.StatusInternalServerError
		return false, res
	}
	if act.person {
		if cannot != "" {
			return false, notNow
		}
		return true, toolResult{}
	}
	g := &c.Grant
	dec, rule := gateway.DecideTool(act.rules, name)
	if all, allRule := gateway.DecideTool(act.rules, "tool:*"); all == gateway.Refuse {
		dec, rule = all, allRule
	}
	switch {
	case dec == gateway.Refuse:
		if res, ok := a.recordToolRefused(r, g, name, args, rule); !ok {
			return false, res
		}
		return false, toolFail(refusedToolText(rule))
	case cannot != "":
		return false, notNow
	case dec == gateway.Ask:
		if c.Turn == "" {
			// A held call waits in its turn; a key has none to hold it in.
			// Unreached while a key takes a Direct turn's rules, which ask
			// nothing (settings.NoRules); kept so an ask never passes.
			if res, ok := a.recordToolRefused(r, g, name, args, rule); !ok {
				return false, res
			}
			return false, toolFail(keyAskRefused)
		}
		return a.holdToolCall(r, g, name, args)
	}
	return true, toolResult{}
}

// integrationCall is one call through an integration, for its two events.
type integrationCall struct {
	a     *API
	r     *http.Request
	g     *run.Grant
	rec   integration.Record
	name  string // the tool's or path's name, <integration>_<part>
	kind  string
	id    string
	start time.Time
	by    *event.By
	// repo is the repository, when the call names one: git's path, or a
	// tool call's arguments (integration.Record.RepositoryOf). sent is a git
	// form's: the bytes of the turn's request that went up.
	repo string
	sent int64
}

func (a *API) newIntegrationCall(r *http.Request, c *caller, rec integration.Record, name, kind string) *integrationCall {
	return &integrationCall{a: a, r: r, g: &c.Grant, rec: rec, name: name, kind: kind, id: "ic_" + randomHex(8), start: a.cfg.Now(), by: jobs.EventBy(c.actor())}
}

func (ic *integrationCall) event(kind event.Kind) event.Event {
	// By is the resolved caller: the key's person, or the turn's agent
	// (review P2, 2026-12-21: a key's call recorded no by).
	return event.Event{ID: newEventID(), Kind: kind, Time: ic.a.cfg.Now().UTC(), Session: ic.g.Session, Turn: ic.g.Turn,
		Integration: ic.rec.Name, ToolName: ic.name, ToolID: ic.id, IntegrationKind: ic.kind, Secret: ic.rec.Secret, SecretVersion: ic.rec.SecretVersion, By: ic.by, Repository: ic.repo, IntegrationSent: ic.sent}
}

// requested records integration.requested, if the turn's token is live:
// false once it answered 401's words.
func (ic *integrationCall) requested() error {
	e := ic.event(event.IntegrationRequested)
	err := ic.a.withLive(ic.r, func() error {
		_, _, err := ic.a.cfg.Store.Append(e)
		return err
	})
	if err != nil && !errors.Is(err, queue.ErrTreeRevoked) && ic.a.cfg.Logf != nil {
		ic.a.cfg.Logf("store.error what=%s", e.Kind)
	}
	if err == nil && ic.a.cfg.Logf != nil {
		ic.a.cfg.Logf("integration.requested name=%s tool=%s kind=%s turn=%s", ic.rec.Name, ic.name, ic.kind, ic.g.Turn)
	}
	return err
}

// completed records integration.completed: always, once a requested was.
func (ic *integrationCall) completed(status int, bytes int64, why string) {
	e := ic.event(event.IntegrationCompleted)
	e.Status, e.IntegrationBytes, e.Error = status, bytes, why
	ms := ic.a.cfg.Now().Sub(ic.start).Milliseconds()
	e.LatencyMS = &ms
	if _, _, err := ic.a.cfg.Store.Append(e); err != nil && ic.a.cfg.Logf != nil {
		ic.a.cfg.Logf("store.error what=%s", e.Kind)
	}
	if ic.a.cfg.Logf != nil {
		ic.a.cfg.Logf("integration.completed name=%s tool=%s status=%d sent=%d bytes=%d turn=%s", ic.rec.Name, ic.name, status, ic.sent, bytes, ic.g.Turn)
	}
}

// runIntegration runs one integration tool call: gate by name, record,
// call with the secret, record, answer.
func (a *API) runIntegration(r *http.Request, st servedTool, args map[string]any) toolResult {
	c := callerOf(r)
	if a.cfg.Integrations == nil {
		return toolFail(noIntegrations)
	}
	rec, ok := a.cfg.Integrations.Get(st.def.Run.Integration)
	if !ok {
		return toolFail("the integration " + st.def.Run.Integration + " is no longer kept")
	}
	gone := toolFail("the integration " + rec.Name + " no longer offers this tool")
	tool, ok := rec.ServedTool(st.def.Name)
	if !ok {
		return gone
	}
	if ok, res := a.gateIntegration(r, c, st.def.Name, args, a.unready(c, rec)); !ok {
		return res
	}
	// A person may have been asked meanwhile: the integration must be the one
	// asked about, not another added since by its name, and serve the tool
	// still. The call goes on with the record it started with, whose version of
	// the secret is the only one it takes: what was allowed is that one's call.
	now, _ := a.cfg.Integrations.Get(rec.Name)
	if _, ok := now.ServedTool(st.def.Name); !ok || !now.Same(rec) {
		return gone
	}
	ic := a.newIntegrationCall(r, c, rec, st.def.Name, tool.Kind)
	ic.repo = rec.RepositoryOf(args)
	if err := ic.requested(); err != nil {
		res := toolFail(toolStatus(http.StatusUnauthorized) + ": a valid bearer token is required")
		if !errors.Is(err, queue.ErrTreeRevoked) {
			res = toolFail(toolStatus(http.StatusInternalServerError) + ": the call could not be recorded, so it did not leave")
		}
		return res
	}
	ans, err := a.edge().CallTool(r.Context(), rec, tool.Name, args)
	var ref *integration.Refused
	if err != nil {
		why, told := callFailed, callFailed
		if errors.As(err, &ref) {
			why, told = ref.Why, a.told(c, rec, ref)
		}
		ic.completed(ans.Status, ans.Bytes, why)
		return toolFail("The call through the integration " + rec.Name + " did not complete: " + told)
	}
	why := ""
	if ans.IsError {
		why = "the integration's tool answered with an error"
	}
	ic.completed(ans.Status, ans.Bytes, why)
	text := ans.Text
	if text == "" {
		text = "(the tool answered with no text)"
	}
	return toolResult{Content: []textContent{{"text", text}}, IsError: ans.IsError}
}

// integrationHTTP passes one request of a turn through an integration's
// http form: GET and POST /api/v0/integrations/{id}/http/{path}.
func (a *API) integrationHTTP(w http.ResponseWriter, r *http.Request, id string) {
	if a.cfg.Integrations == nil {
		writeError(w, http.StatusNotFound, noIntegrations)
		return
	}
	rec, ok := a.cfg.Integrations.Get(id)
	if !ok || rec.HTTP == nil && !rec.Gone() {
		writeError(w, http.StatusNotFound, noIntegration)
		return
	}
	if rec.Gone() {
		writeError(w, http.StatusBadGateway, a.unready(callerOf(r), rec))
		return
	}
	rest := r.PathValue("path")
	p, ok := rec.HTTP.PathFor(r.Method, rest)
	if !ok {
		writeError(w, http.StatusNotFound, "the integration "+rec.Name+" passes no such path")
		return
	}
	if why := integration.Query(r.URL.RawQuery); why != "" {
		writeError(w, http.StatusBadRequest, why)
		return
	}
	c := callerOf(r)
	name := integration.ToolName(rec.Name, p.Name)
	body, refused := integration.Body(r)
	ic := a.newIntegrationCall(r, c, rec, name, p.Kind)
	if refused == nil {
		if ok, res := a.gateIntegration(r, c, name, integration.PassArgs(rest), a.unready(c, rec)); !ok {
			status := res.status
			if status == 0 {
				status = http.StatusForbidden
			}
			writeError(w, status, toolText(res))
			return
		}
	}
	if err := ic.requested(); err != nil {
		if writeRevoked(w, err) {
			return
		}
		writeError(w, http.StatusInternalServerError, "the call could not be recorded, so it did not leave")
		return
	}
	if refused != nil {
		ic.completed(0, 0, refused.Why)
		writeError(w, http.StatusForbidden, refused.Why)
		return
	}
	sent, err := a.edge().Pass(r.Context(), rec, rest, r.URL.RawQuery, r, body, w)
	var ref *integration.Refused
	switch {
	case err == nil:
		ic.completed(sent.Status, sent.Bytes, "")
	case errors.As(err, &ref):
		ic.completed(sent.Status, sent.Bytes, ref.Why)
		switch {
		case ref.Status != 0:
			writeError(w, ref.Status, a.told(c, rec, ref))
		case ref.NotSent || sent.Status == 0:
			writeError(w, http.StatusBadGateway, a.told(c, rec, ref))
		}
	default:
		ic.completed(sent.Status, sent.Bytes, callFailed)
	}
}

// toolText is a tool result's text, for an HTTP answer.
func toolText(res toolResult) string {
	var parts []string
	for _, c := range res.Content {
		parts = append(parts, c.Text)
	}
	return strings.Join(parts, "\n")
}
