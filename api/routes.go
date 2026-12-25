package api

// The route table. The router dispatches from it and the OpenAPI description
// is built from it (spec.go), so a route cannot be served undocumented.
//
// The table is reached only after ServeHTTP's Host check, CORS and token
// check, which stay where they are. A public row is answered by public, before
// the token check; the router never serves one.

import (
	"net/http"
	"slices"
	"strings"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/packages"
	"github.com/staysup/agentbus/policy"
	"github.com/staysup/agentbus/run"
	"github.com/staysup/agentbus/store"
	"github.com/staysup/agentbus/toolreg"
)

// route is one operation: a method on a path.
type route struct {
	method string
	// path may hold {id}: a session, turn, agent or machine id, and {call}: a
	// model call, both matched by sessionID; {n}: a piece. Any other shape
	// gets 404. The handler reads {call} and {n} with r.PathValue.
	path  string
	idDoc string // what {id} names, for the description; empty means a session id
	op    string // the operationId
	// level is what the route's action can do (policy.Level): read, write,
	// delete, send or permissions, shown in the description as
	// x-agentbus-level. Every route names one, public ones too; New refuses
	// a table where one does not, or where it is not the level the
	// vocabulary files op under (policy.ActionLevel). The door decides op,
	// the route's action, by policy.Decide (authority.go).
	level policy.Level
	// action is the action Decide is asked, when it is not op: GET
	// /api/v0/keys/{id}/made is getKey, as reading the key is.
	action string
	// always marks the one route no line can refuse: the calling key read by
	// itself.
	always bool
	// res is the type of object the route acts on (policy.ResourceTypes),
	// such as Session, or "" for none of them (a setting, a runner, a tool, a
	// secret, a workspace), which only a line with no on matches. The door
	// asks Decide about the one its path names (a session's {id}, a turn's
	// session, a workspace's sessions, a key's or agent's {id}, the session
	// query), or about every item of the type (policy.Every) for a list, a
	// create, or a route whose body names the item, whose handler then asks
	// about the item itself.
	res string
	// fresh marks a create of a thing that has no name to ask about, now or
	// in the handler: the door asks policy.New(res), which a line on another
	// item of the type does not match.
	fresh bool
	// in is where the route's resource sits among sessions (inSession): a
	// rule on a session holds for everything in it, so a route that gives
	// or changes a session's content by another name asks its session too
	// (caller.decideIn), and that alone. Every route names it; the table's check and
	// TestEveryRouteAsksItsSession refuse one that does not, or that names a
	// way its handler does not take.
	in inSession
	// perCall marks a transport: a route that carries calls of their own,
	// such as the tool server's tools or a machine action's kinds. Its level
	// is the least, read, what the door asks; the handler decides each call
	// by that call's own action, where it checks today (x-agentbus-level-per-call).
	perCall bool
	tag     string // the section of the docs it is listed in: one of tags
	// summary names the action in a few words, such as "List turns". It is
	// the heading on /docs and its entry in the side menu.
	summary string
	// doc is the description. Its first sentence says what the route does.
	doc   string
	query []param
	// headers are the request headers the route reads, such as If-Match on
	// a secret's write (secrets.go). A versioned route's If-Match is added
	// by spec.go instead.
	headers []param
	body    any  // a zero value of the request body's type; nil for none
	bodyOpt bool // the body is optional (an empty request is valid)
	replies []reply
	// public routes need no token. The router skips them: public answers
	// them before the token check.
	public bool
	// at says where the route acts (authority.go): a session, a turn, a
	// workspace, none, or the body's. The door asks the grant's reach whether
	// it holds that place (run.Grant.May). The zero value, atControl, is
	// control's state as a whole, every workspace: a route that cannot say whose
	// workspace it acts on is for a grant that reaches every workspace.
	at int
	// toolsSwitch marks the AgentBus tools (the tool server and the file
	// tools): an agent's grant may not call them when tool:* is refused.
	toolsSwitch bool
	// self routes check their own token: the runner protocol, which takes
	// the enrollment token or a runner's own token (package jobs). ServeHTTP
	// hands them to Config.Jobs before its own token check.
	self bool
	// versioned routes send the setting's version in ETag, and a write takes
	// it back in If-Match (settings.go).
	versioned bool
	// deprecated marks the route deprecated in the spec: it still answers,
	// and leaves the spec in a later release.
	deprecated bool
	// tools are the default tools this route ships, for POST /api/v0/mcp
	// (tools.go). None: the route ships no default tool.
	tools []tool
	// wrappable marks a route a person may build a CUSTOM tool on, though it
	// ships no default tool of its own. The read routes set it: read-only turns
	// and the default read-tool copies retired in 0.6 (B12, reading is done
	// through call_api), but a route safe to serve as a tool stays open to a
	// custom tool. A route that ships a default tool is wrappable regardless.
	wrappable bool
	serve     func(a *API, w http.ResponseWriter, r *http.Request, id string)
}

// param is one query parameter.
type param struct {
	name, doc string
	required  bool
	integer   bool
	min, max  int // for an integer; max 0 means none
}

// reply is one status a route answers with. Every route also answers 403 for
// a wrong Host, and every route with a token 401; spec.go adds those.
type reply struct {
	status  int
	doc     string
	name    string // for a shared error reply: its name in components.responses
	body    any    // a zero value of the JSON type; nil means Error
	stream  bool   // text/event-stream
	raw     bool   // application/json of any shape, sent as stored
	empty   bool   // no body, such as a 204
	example string // for a stream: what it sends, so the docs show a sample
}

func ok(status int, body any, doc string) reply { return reply{status: status, doc: doc, body: body} }
func fail(status int, doc string) reply         { return reply{status: status, doc: doc} }
func streamReply(doc, example string) reply {
	return reply{status: http.StatusOK, doc: doc, stream: true, example: example}
}

// eventsExample is what GET /api/v0/events sends: one message per event.
const eventsExample = "id: st_9f2c/1042\nevent: tool.requested\ndata: {\"seq\":1042,\"id\":\"evt_7a1b\",\"kind\":\"tool.requested\",\"session\":\"abc\",\"tool_name\":\"Read\"}\n\n" +
	"id: st_9f2c/1043\nevent: tool.completed\ndata: {\"seq\":1043,\"id\":\"evt_7a1c\",\"kind\":\"tool.completed\",\"session\":\"abc\"}\n\n" +
	": ping\n\n"

// plain adapts a handler that takes no session id.
func plain(f func(*API, http.ResponseWriter, *http.Request)) func(*API, http.ResponseWriter, *http.Request, string) {
	return func(a *API, w http.ResponseWriter, r *http.Request, _ string) { f(a, w, r) }
}

var (
	qStore = param{name: "store", doc: "The store id of your cursor. Sent with after, or neither is sent."}
	qAfter = param{name: "after", doc: "The seq of your cursor: events after it are sent.", integer: true}

	storeFailed = fail(http.StatusInternalServerError, "The store could not be read or written.")
	tooMany     = fail(http.StatusTooManyRequests, "Too many at once; close one, or wait, and retry.")
	stopping    = fail(http.StatusServiceUnavailable, "The service is stopping.")
	badRequest  = fail(http.StatusBadRequest, "The request is refused; error says why.")
	// A folder job a turn asks for (writeJobKeyEnded).
	jobKeyEnded = fail(http.StatusForbidden, "The key of the agent whose turn asks, or one above it, has ended: error names it. Nothing was done.")
	noSession   = fail(http.StatusNotFound, "No such session.")
	mismatch    = ok(http.StatusConflict, StoreMismatch{}, "The cursor belongs to another store. Start over from the snapshot.")

	// idempotentConflictReply is the 409 every store-backed create POST can
	// give when an idempotency_key is reused with other fields.
	idempotentConflictReply = fail(http.StatusConflict, "idempotency_key already made this with other fields; send a new key.")
)

// createReplies are the responses every store-backed create POST can give: its
// success, plus the ones the shared idempotency guard returns (400, 409, 500).
// A route that resolves a typed folder adds its own (404, 429, 503) as extra.
// Deriving them from one place keeps a returnable status from going
// undocumented (his rule, 2026-11-21: one shared pipeline, not per-handler).
func createReplies(success reply, extra ...reply) []reply {
	return slices.Concat([]reply{success, badRequest, idempotentConflictReply, storeFailed}, extra)
}

// startTurn's 400 and 500, saying what each means for a turn.
var (
	turnRefused = fail(http.StatusBadRequest, "The request is refused; error says why, and nothing is stored. "+
		"A retry of a turn that ended before it started gets the refusal it ended with instead (idempotency_key), "+
		"such as an agent whose program is not on the service's PATH: error names the agent and how to install it. "+
		"GET /api/v0/harnesses shows which harnesses the service finds.")
	turnFailed = fail(http.StatusInternalServerError, "The store could not be written, or the agent's program would not start.")
)

// streamDoc is the one description of the event stream's framing.
const streamDoc = "Server-sent events. Every stored event after the cursor, in order, then new ones as they land. " +
	"Without store and after it starts with new events only. Each message is `id: <store>/<seq>`, " +
	"`event: <kind>`, `data: <one Event as JSON on one line>`, then a blank line. " +
	"A `: ping` comment comes every 15 seconds. To resume, reconnect with the last store and seq you saw. " +
	"New events add from (the message's caller), to (the saved agent answering), and for (its owner, with a kind). " +
	"Old events keep these fields absent. Events without a turn carry for, and from only when their origin identifies a caller."

// tags are the sections of the docs, in the order they are read: a new
// user starts a turn first. Every route names one. A runner tag is in the
// runner protocol's description, never the client API's.
var tags = []struct {
	name, doc string
	runner    bool
}{
	{name: "Turns", doc: "A turn is one message to an agent, its reply and its changes. Every action is on a turn: start it, stop it, read its diff, apply its changes to the person's folder, ask another agent to review it, and read its model calls."},
	{name: "Commands", doc: "A command is a long shell command, such as a 10 to 15 minute gate, that an agent's turn hands to AgentBus (the run_command tool) so the turn can end while it runs. It runs as a job in the turn's workspace, under the turn's command rules, and its end comes back to the turn's session as a new turn with its exit code and the end of its output. Read it and stop it here."},
	{name: "Sessions", doc: "A session is a conversation: its turns, in order. Read its history, search it, name it or close it. Create one in a workspace, then run its turns."},
	{name: "Workspaces", doc: "A workspace is where turns run: it owns the folder, the machine and the mode (direct: the folder as it is; copy: a copy behind a wall; sandbox: a copy behind a wall, under the permission rules). Create one, then create a session in it, then run the session's turns. The folder and the mode are the workspace's; a session carries neither. A sandbox copy whose work is all applied or discarded is put away by itself after a quiet time; the next turn makes a fresh one."},
	{name: "Agents", doc: "Saved agents: a harness, how it reaches its model, the model and a name. A turn names one."},
	{name: "Machines", doc: "The machines turns run on. Each machine's runner reports what it has in one report, read at GET /api/v0/runners/{id} and in each row of GET /api/v0/runners: its harnesses, its wall, its copies, its storage, its inventory, its folders and its traits. GET /api/v0/harnesses and GET /api/v0/folders are views of the same report. A machine is asked to act through one route, POST /api/v0/machine-actions, with the kind of action as data."},
	{name: "Packages", doc: "A package is a named, versioned definition: a shortcut for the fields of one kind's create request. It runs nothing, holds no credential and grants nothing: the lines an agent package needs only narrow what its maker holds. Adding one is that kind's own create call with from, such as POST /api/v0/agents with from and with, under that call's own rules. The built-in packages come from the public registry repository, StaysUp/agentbus-registry, bundled into each release."},
	{name: "Tools", doc: "The tools control serves to agents: the built-in ones and the person's own, in one stored format. List, add and remove them. Only an API key or a Direct agent's turn adds or removes one: a tool's name is what the rules match."},
	{name: "Reactions", doc: "An on is a standing instruction: when an event happens, do something. The on you register watches an event kind on the record with a filter: every turn.completed in one session, delivered to another session as its next turn. Register one, list it and remove it here. A session a turn opens (POST /api/v0/sessions with a turn token) gets one at its opening, delivering to the opening turn's session: that is how ask_agent, review_turn and run_command hear back. Control also keeps ons of its own: built-in ons that put a sandbox copy away once its work is applied or discarded and it has been quiet. A row on control; nothing waits."},
	{name: "Settings", doc: "The policy and the instructions every turn gets, and the subscriptions control holds for runners. Only an API key or a Direct agent's turn changes them or reads a subscription; a Copy or Sandbox turn may read the rest, and each subscription's plan usage (GET /api/v0/plan-usage)."},
	{name: "API keys", doc: "The person's API keys. The first one is the root key, which holds everything. A key is made from another and starts with all that one may do; its policy only takes away, so no key is wider than the key above it. Every agent has a key of its own, made with it, that has no value: its turns act with it. A key's policy has a version and changes with PATCH. A key is shown once, only its hash is kept, and it works until revoked. Any key may be revoked, the last one too, and its revoke ends every key and code below it, each refused at its next use; turns that run finish; agentbus open on the machine signs the person in again with no key. Every call made with one is recorded under its name. Where the person keeps a key is theirs: a password manager, the Keychain, an environment variable or a 0600 file."},
	{name: "Approvals", doc: "The commands the gateway held for a person (an ask entry, or a command on none of the lists under the ask default): list them and answer one, once, always or refuse. Only an API key or a Direct agent's turn answers one."},
	{name: "Events", doc: "The record as a live stream, for a cockpit, an export or a program, and a program's own events."},
	{name: "Service", doc: "Which build this is, and this description."},
	{name: "Runners", doc: "Register a runner, and take work.", runner: true},
	{name: "Attempts", doc: "Report an attempt: its start, lease, events, record, model calls and end.", runner: true},
	{name: "Blobs", doc: "Files by their SHA-256: a snapshot's, and a turn's changes. A runner's token.", runner: true},
}

const (
	turnIDDoc = "A turn id (such as t_cf58baf9ca42cb1d), as POST /api/v0/turns named it, never the turn's number in its session. Another shape gets 404."
	// turnSessionQuery is the session query of a route on one turn.
	turnSessionDoc = "Only this session's turn of that id. The same turn id can be in two sessions; without session the newest is used."
)

var routes = slices.Concat([]route{
	{method: "POST", path: "/api/v0/turns", op: "startTurn", level: policy.Write, in: inNone, res: policy.Agent,
		tag:     "Turns",
		summary: "Start a turn",
		doc: "Start the next turn of a session. The reply names the turn at once; every event of the turn carries its id.\n\n" +
			"prompt is required, with session, or with folder or folder_ref for a first turn (below); agent is required on a session's first turn. The turn continues that session, in its workspace (the folder and the mode), on the session's agent. " +
			"A first turn takes two calls: POST /api/v0/sessions with the agent and the folder, where the agent's mode picks the workspace, then this one. Or three, naming a workspace made with POST /api/v0/workspaces. " +
			"Or one: this call with agent and the folder (folder, its name, or folder_ref) in place of session opens the new session as POST /api/v0/sessions would, and runs its first turn; the reply names the session. " +
			"Nothing is made unless the turn is queued, so a refused one leaves no workspace, session or on and its idempotency_key unused; only a fault (a store or disk error, answered 500) can leave the session, with no turn and nothing queued or watching it, which the same request sent again with its key then uses. " +
			"The caller's policy decides startTurn on the agent, as Agent::<name>, in a session that goes on too (a command line, agent shell, is runShell for a key and runCommand on its session for a turn). What the turn then does is decided by its agent's own key, whoever asked. " +
			"agent is a saved agent's id or its name, and folder a folder's name as GET /api/v0/folders lists it; both are read from the record, never from a disk, so a name resolves at once and never waits for a runner, and the turn and its session record the ids it names. " +
			"Two folders of one name are 409, naming each folder_ref and its machine, until on names the machine (its name or id, as GET /api/v0/runners lists it). An agent, a folder or a machine no name or id matches is 400, naming what was not found. " +
			"A turn token may send a turn to its own session and to the sessions in its branch: those its session opened, and those below them, at any depth, whose policy is within its own; any other is 403, even one it may read (the tree rule; ask_agent with session sends one this way). Whoever sends it, a turn to a session whose turn is running is a message to that turn first: when that turn runs on the same agent and its harness takes notes, it is offered to it as a note (steer offered) and runs as no turn of its own; otherwise, or if that turn ends first, it is queued and runs as the next turn, in the same workspace with the earlier work (steer, below, says which). In an idle session it is the next turn at once. " +
			"The turn is queued before the reply; its turn.started, with the prompt, is stored once a runner starts it. " +
			"In a session whose workspace is still being made (its typed folder is being checked), the turn waits until the workspace is made, and no runner takes it before; if the check is refused, the turn ends failed with the check's reason.\n\n" +
			"A session runs on its workspace's machine for its whole life, and only that machine's runner takes its work: " +
			"the machine is picked, and the folder typed or named, when the workspace is made.\n\n" +
			"The reply comes at once, once the turn is recorded; it never waits for a runner. It answers 202 with state submitted, even when a runner takes the turn at once: " +
			"the turn runs once no job is ahead of it in its workspace's lane (one copy runs one turn or workspace action at a time; a turn still holds that lane after its process exits, until its job ends on control) and a runner can take it, and GET /api/v0/turns/{id} follows it. A retry of a turn already running answers working; one of a turn that has ended answers how it ended.\n\n" +
			"A turn an API key sends is the person's: it is not counted against any limit, and it goes ahead of delegated turns of its workspace that are still queued in the scheduler and hold no copy yet, except one a workspace action the lane is waiting on keeps in front, or one whose session has a queued person turn after it. A delegated turn a runner has taken stays ahead. No job passes a discard, update or close of the workspace. A turn a turn token sends is delegated work: " +
			"one machine runs at most its turns at once of those at once (capacity in GET /api/v0/runners, which says how many are busy and waiting; by default what its runner reports), and the rest wait, oldest first.\n\n" +
			"A turn a turn token sends, and a result an on delivers, runs under a time limit, since nobody may be watching it: timeout_minutes when the body names it, else [limits] max_minutes_per_agent_turn in the settings (180 minutes by default; 0 is off), set when the turn is queued, so a later change of the setting leaves it as it is. Its time counts from its start. Past it the turn is stopped and ends failed with reason timeout, its error says it ran past its time limit, and its asker hears so as from any turn that ended. A turn an API key sends (the cockpit, the command line) has no limit unless it names timeout_minutes.\n\n" +
			"A session whose turn runs, or has turns waiting, is never refused: the new turn queues and runs once the workspace lane lets it. " +
			"ahead says how many jobs are ahead of this turn in that lane. A turn counts until its job ends on control, including after its process exits, and another session's turn counts when it is ahead. A workspace action the lane is waiting on counts too (discard, update, close or put away), running or queued; a put away still in its quiet time holds nothing up, so it is not in ahead. A delegated turn a runner has taken is in ahead even though its turn has not started. One still queued in the scheduler is in a person's turn's ahead only when it was queued before that turn and either a workspace action the lane is waiting on is queued between them, or its session has a queued person turn after it, which keeps its queue position against person turns queued later. Otherwise a person's turn goes ahead of it, so it is not in ahead. Zero ahead does not promise a start: a runner must also be free to take it, and delegated work also waits for a place.\n\n" +
			"A session made by POST /api/v0/sessions can take its next turn whatever its turns ran (a shell turn alone too), unless it is closed: AgentBus builds each turn's context from its own record, by own replay or with the earlier turns as text before the prompt, never only from a vendor's resume id. The session's resumable says so. Its next turn can still end failed, with the reason: for one, when own replay waits for a model call of an earlier turn whose request or reply is not stored yet. " +
			"A session first seen from a terminal (no POST /api/v0/sessions made it) continues only by the vendor's resume, once a run gave it a resume id. Until then its turn is still queued, and ends failed with the reason (this session cannot be continued from here), so the record says what was tried. A delivered result (an on) into such a session ends the same way.\n\n" +
			"A session a turn token opened reports to the opening turn's session, whoever starts the turn: by default once, when the session has nothing of its own in flight, with its latest turn's reply (POST /api/v0/sessions, report); the opener's own later turns here add no second delivery. " +
			"Whoever asks hears: a turn token's turn into a session its own session did not open (one in its branch) also reports to the asking session, as report done would, once per asking session however many turns it sends there; once removed, that on is not made again (an on the asker registered itself, reporting every, stands in for it while live). To have the reply delivered to another session too, register an on over its session first (POST /api/v0/ons, event turn.completed, filter.session). The delivery field was removed in 0.6.8: a body that sends it is 410.\n\n" +
			"agent shell is no saved agent and has no model: its turn runs the prompt, and nothing else, as one shell command line (/bin/sh -c), from 1 byte to 16 KiB, in the session's workspace, with the runner's environment and home and no AgentBus variables, so no turn token. In Copy and Sandbox it runs in the workspace's copy, inside its wall; in Direct, in the folder as it is. When it exits, whatever it left running is ended too. The turn's output is the end of what it wrote (16 KiB) and the turn's exit_code how it ended; a non-zero exit ends it failed with reason exit. " +
			"It gets no earlier turn (its turn.started says continuity none), and the session's agent stays the one its model turns ran on. It is still one of the session's turns: the session's next model turn is shown the line, its exit code and the end of its output (at most 4 KiB, with a note naming GET /api/v0/turns/{id} when that was cut), whatever its continuity: in its replayed history, or as text before its prompt when it is the agent's first turn or would resume a vendor conversation that lacks the line. What it writes in a copy is the workspace's work, reviewed and applied with the rest. Its time limit is 30 minutes unless timeout_minutes says otherwise.\n\n" +
			"Two callers may send one. An API key, in any session: the person's own line (a \"!\" in a chat), queued in its workspace's lane like any turn; no command rule decides it, since the person typed it. " +
			"An agent's turn token, in a new session only (409 in a session that already has turns): run_command asks for one in a workspace made from the asking turn's copy (POST /api/v0/workspaces with from), and its result, delivered by an on, is the command, how it ended, its exit code and the end of its output. That one is held to its asking turn as a command always was: it never gets more than the turn may do (403, saying why), and the turn's command rules decide its line (a forbid rule refuses it, and one a person would have to answer is refused too). " +
			"No other token may send one.",
		body: TurnRequest{},
		at:   atBody,
		// B15: ask_agent is no longer a tool on this route; it is a default app
		// (apps.go, askAgentApp) that opens a session, whose opening registers
		// the on over it (reportToOpener), then calls this operation (startTurn). The route stays —
		// the app and an agent's own call_api both call it — but ships no
		// tool of its own. "A turn is a turn." It stays wrappable, so a person
		// may still build a custom tool (or app step) on it. Its delivery field
		// was removed in 0.6.8 (410): no shortcuts in the API.
		wrappable: true,
		replies: []reply{ok(202, Started{}, "The turn: working, or submitted and waiting behind jobs in its workspace's lane (ahead says how many), or, for delegated work, for a place."), turnRefused,
			fail(403, "A turn token's request is refused: error says why, such as a cap on asked work. Or a key the turn needs has ended: the agent's own, one above it, or the asking turn's; error names the key. Or the agent was removed."),
			fail(404, "This service keeps no queue, or the session sent has no events."),
			fail(409, "A folder name names two or more folders, or with folder_ref a machine name names two or more machines: error names each, and nothing is made. Or the session sent is closed, it already has turns and an agent's turn token sent agent shell, its machine was removed, or the idempotency key names another turn; or the agent's mode gives it less room than the session's workspace (a copy or sandbox agent in a direct workspace, a sandbox agent in a copy one), when error names the agent, both modes and how to change the agent's mode. A session whose turn is working is not refused: the new turn waits in the workspace lane (submitted)."),
			fail(http.StatusGone, "The body sent delivery, removed in 0.6.8: register an on over the session (POST /api/v0/ons) instead."),
			fail(http.StatusTooManyRequests, "Too many turns are waiting; wait for some to end."), turnFailed, stopping},
		serve: plain((*API).run)},
	{method: "GET", path: "/api/v0/turns", op: "listTurns", level: policy.Read, in: inQuery, res: policy.Session,
		tag:     "Turns",
		summary: "List turns",
		doc: "The turns, newest first, and the seq they were computed at.\n\n" +
			"The first page starts with the turns still queued, then the turns that started, newest first. " +
			"A turn that ended before it started, such as one stopped while queued, is listed among them where it was asked for, on one page only. " +
			"Page older turns with before set to the next_before of the page before. Stream from the list's store and seq to follow new events.",
		query: []param{
			{name: "session", doc: "Only this session's turns. Sent twice, empty or not a session id, it is refused (400), whoever asks."},
			{name: "before", doc: "Only turns whose started_seq is below it: the next_before of the previous page.", integer: true, min: 1},
			{name: "limit", doc: "Turns per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies:   []reply{ok(200, TurnList{}, "A page of turns."), badRequest, storeFailed},
		at:        atSessionQuery,
		wrappable: true,
		serve:     plain((*API).turns)},
	{method: "GET", path: "/api/v0/turns/{id}", op: "getTurn", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Get a turn",
		doc: "One turn, from the moment it is asked for: its state, its agent, prompt and reply, and its cost. A review is a normal turn (the review_turn app): what it found is its reply.\n\n" +
			"A turn's state is A2A's task state (0.6.14 renamed them): submitted (asked for, no runner has started it; was queued), working (its agent runs; was running), waiting-for-approval (a call of it is held for a person, A2A's auth-required), completed (was finished), failed, or canceled (someone stopped it; was stopped). AgentBus sets every one itself, from its queue and the held calls; no agent sets a state, and an agent with a question asks it in its reply. A record from a 0.6.14 development build may hold an agent's input-required mark: it is not read, and the turn reads its job's state (completed once it ended well). A session has no state of its own: it shows its latest turn's.\n\n" +
			"A turn can answer more than once (Claude Code resumes after its own background command ends): replies holds every answer, oldest first, with its text and time, and reply is the text of the last. " +
			"To wait for a turn to end, send wait=25 and call again while its state is submitted or working, with no sleep between: each call answers as soon as the turn ends, or after that many seconds with the turn as it stands. " +
			"A turn that has ended answers at once. So does one that is waiting-for-approval, every time: tell the person, and leave some seconds before the next call, since a call is held for up to a minute. " +
			"A turn just sent is submitted, and is waited for like any other. A message offered to a working turn as a note (state pending when it was sent) is no turn, so it is 404 at once, with or without wait: GET /api/v0/sessions/{id}/messages/{message} says where it is. " +
			"A turn stopped before it started, or whose runner was lost, can take some seconds more to end a wait. One key may have 64 waits open at once (a turn's own token counts as a key), and the service 512: past either, a read that would wait is 429, and its error says which limit it was. A wait that runs out can answer a second late, and a service that stops answers its waits early. The caller is checked again before the answer. Or stream from the turn's store and seq.\n\n" +
			"Once its agent exits, resources holds what the turn's own processes used, beside its cost and times: CPU time in user and kernel mode (cpu_user_ms, cpu_system_ms) and the peak memory of its largest single process (peak_memory_bytes), as its runner's OS reported them for the agent's process and the processes under it that ended and were waited for. Commands run with run_command are not in it, nor is a process still running when the agent exited. Its run.ended carries the same numbers. A turn whose runner was lost has no resources: unknown, never zero. AgentBus only records these numbers; no limit, scheduling or placement reads them.",
		query: []param{{name: "session", doc: turnSessionDoc},
			{name: "wait", doc: "Seconds to wait for the turn to end, at most 25; more is refused (400). 0 or absent answers at once.", integer: true, max: MaxTurnWait}},
		replies: []reply{ok(200, OneTurn{}, "The turn."), badRequest, fail(404, "No such turn."),
			fail(http.StatusTooManyRequests, "Too many reads are waiting for a turn to end: 64 with this key, or 512 on this service. error says which. Read the turn without wait, or retry once one has answered."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).getTurn},
	{method: "POST", path: "/api/v0/turns/{id}/stop", op: "stopTurn", level: policy.Write, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Stop a turn",
		doc: "Stop a queued or running turn. A queued turn never starts. A running turn's agent and every process it started end, as when the service stops. A turn whose copy of the folder is still being made stops making it, and never starts; what was copied is never used. " +
			"A stop ends this turn's own work only: what it asked for keeps running and reports back to its session, and keys and codes it made keep working until a key above them is revoked.\n\n" +
			"Its runner hears the stop within 2 seconds, sends SIGTERM to the turn's whole process tree, then SIGKILL after 5 seconds to what still runs. " +
			"The reply comes at once; the turn reads canceled once the tree has ended. " +
			"The session's next turn continues after it, and the model is told that the person stopped it. " +
			"A second stop while it is stopping gets 202 again and sends nothing more. " +
			"A stop of a turn that failed because its model's vendor could not be reached stops the retry that goes on with it, and the reply names that retry; 409 when none is left. A stop sent after such a turn's agent exited, while its runner still reports, gets 202 and no retry follows; the turn still reads failed. " +
			"The turn id of a message offered as a note (steer offered, state pending) withdraws the message: it is never given and never runs, as DELETE /api/v0/sessions/{id}/messages/{message} does; 409 while the working turn is giving it to its model. No body is read.",
		replies: []reply{ok(202, Stopping{}, "The turn is stopping."),
			fail(404, "This service keeps no queue, or no turn has this id."),
			fail(409, "The turn has ended, or it is not a turn of this service."),
			storeFailed},
		at:    atJob,
		serve: (*API).stopTurn},
	{method: "POST", path: "/api/v0/ons", op: "registerOn", level: policy.Write, in: inBody, res: policy.Session,
		tag:     "Reactions",
		summary: "Register an on",
		doc: "Register a standing instruction over an event kind on the record: turn.completed in the session filter.session names, from now on, has its reply delivered to a session as that session's next turn. " +
			"For example, a coordinator watches a builder's session and hears when the builder's work is done.\n\n" +
			"report says when. done, the default: a turn of the watched session that ends while that session still has something of its own in flight (a turn queued or running, a result delivered into it and not yet read, an ask, review or command it started that has not come back) is held, not delivered; once nothing is in flight, the latest such turn's reply is delivered, once, however it ended, failed and stopped too. " +
			"every: each turn of the watched session that ends after it is registered is delivered, however it ended. " +
			"A message offered to a working turn as a note (steer offered) ends no turn when that turn is given it, or when it is withdrawn: only a message that runs as a turn of its own is a turn here, and an on over its turn id fires only then. " +
			"Either way it stays until DELETE /api/v0/ons/{id} removes it. " +
			"A turn token may watch a session it may read, its own too, and the replies go to a session it may read: its own when it leaves session out. " +
			"An API key may watch any session and names the session to deliver to. " +
			"Registering an on costs nothing. Each turn it delivers is a turn the registering turn asked for, in its request tree, and held to the cost cap (Settings, Limits). It stays at the registering turn's level (level 1 for the person's own turn), since depth counts asking, not hearing back. One delivery is free: the person's own turn hearing back in the session it started. A delivery past a cap is not made, and delivery.refused in the session it was for says why. " +
			"An on may not deliver in a circle: the session it delivers to may not be the one it watches, nor one whose replies already reach the watched session through other ons (409). " +
			"A second on with the same event, filter, session and report returns the first, so a reply is delivered once, and an idempotency_key sent with it is bound to that first on; one with another report is 409. " +
			"The same key with the same fields always returns the on it names, removed or not, so a retry never makes a second; with other fields it is 409. A session a turn opens already has one, delivering to that turn's session (POST /api/v0/sessions), so an on registered the same way returns it.\n\n" +
			"The on over one turn (a body with turn) was removed in 0.6.8 and answers 410.",
		body: OnRequest{},
		replies: []reply{ok(201, OnView{}, "The on, new or the one already registered."), turnRefused,
			fail(403, "A turn token named a session it may not read."),
			fail(404, "This service keeps no queue, or a session named does not exist."),
			fail(409, "The on would deliver in a circle, an on with the same event, filter and session reports otherwise, or the idempotency_key was already used for an on with other fields (the message says which)."),
			fail(http.StatusGone, "The body named one turn (turn), a form removed in 0.6.8: watch the turn's session instead.")},
		at:    atBody,
		serve: plain((*API).registerOn)},
	costsRoute,
	{method: "GET", path: "/api/v0/ons", op: "listOns", level: policy.Read, in: inItems, res: policy.Session,
		at:      atList,
		tag:     "Reactions",
		summary: "List ons",
		doc: "The ons still waiting to react, oldest first: each one's id, its event, what it watches (filter.session for an on over a session; turn for an on over one turn or command, which control registers for a command, or was made before 0.6.8), the session it delivers to, and the turn that registered it. An on over one turn is gone once it has fired; any on is gone once removed. Control's built-in ons over the record (the put-away) are not listed.\n\n" +
			"An API key lists every on. A turn token lists the ons it may remove with DELETE /api/v0/ons/{id}: those its own turn registered, and those that deliver to a session it may read. " +
			"With session, only the ons that deliver to that session. No body is read.",
		query:   []param{{name: "session", doc: "Only the ons that deliver to this session. Sent twice, empty or not a session id, it is refused (400)."}},
		replies: []reply{ok(200, OnList{}, "The ons."), badRequest, storeFailed},
		serve:   plain((*API).listOns)},
	{method: "DELETE", path: "/api/v0/ons/{id}", op: "removeOn", level: policy.Delete, in: inBody, res: policy.Session,
		idDoc:   "An on's id (on_...), as POST /api/v0/ons named it.",
		tag:     "Reactions",
		summary: "Remove an on",
		doc:     "Remove an on: it stops reacting. Removing one already removed, or one that has fired, is accepted. A turn token may remove an on its own turn registered, or one that delivers to a session it may read (GET /api/v0/ons lists both), never one of control's built-in ons (the put-away). No body is read.",
		replies: []reply{{status: 204, doc: "Removed.", empty: true}, turnRefused,
			fail(403, "A turn token tried to remove an on another turn registered that delivers to a session it may not read, or one of control's built-in ons."),
			fail(404, "This service keeps no queue, or no on has this id.")},
		at:    atBody,
		serve: (*API).removeOn},
	{method: "GET", path: "/api/v0/turns/{id}/diff", op: "turnDiff", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Get a turn's diff summary",
		doc: "What one turn did, in summary: its agent and timing, how many files it changed and its model and tool call counts (with usage, cost and per-model counts), and whether its changes were applied or discarded. Each list is on its own paged route, so none is cut here.\n\n" +
			"files is the summary of the changed files (isolated, the checkpoints, the count); the files themselves page at GET /api/v0/turns/{id}/changes. model_calls summarises the model calls (count, usage, cost, per-model); they page at GET /api/v0/turns/{id}/calls. tools is the tool call count; they page at GET /api/v0/turns/{id}/tools, each with the commands it ran. files is null while the turn runs, for a turn that has not started (queued, or ended before it started, such as one that could not start), and for a turn this service did not run.",
		query:     []param{{name: "session", doc: turnSessionDoc}},
		replies:   []reply{ok(200, TurnDiff{}, "The turn's diff summary."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnDiff},
	{method: "GET", path: "/api/v0/turns/{id}/changes", op: "turnChanges", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "List a turn's file changes",
		doc: "A page of the files the turn added, modified or deleted, sorted by path: the list the diff's files summary counts. Each file has its change, size and SHA-256, and, in an isolated copy, its own unified diff for small text files; a file with no diff whose content changed says diff_left_out.\n\n" +
			"changes is empty while the turn runs, for a turn that has not started (queued, or ended before it started), and for a turn this service did not run. Page the earlier files (by path) with before set to the previous page's next_before.",
		query: []param{
			{name: "session", doc: turnSessionDoc},
			{name: "before", doc: "Only files before this position: the next_before of the previous page.", integer: true, min: 1},
			{name: "limit", doc: "Files per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies:   []reply{ok(200, TurnChangesPage{}, "A page of the turn's file changes."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnChanges},
	{method: "GET", path: "/api/v0/turns/{id}/calls", op: "turnCalls", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "List a turn's model calls",
		doc: "A page of the turn's model calls, oldest first: the list the diff's model_calls summary counts. Each call has its exchange (GET /api/v0/turns/{id}/calls/{exchange} shows what it sent), model, status, usage, cost and latency.\n\n" +
			"Page older calls with before set to the next_before of the page before.",
		query: []param{
			{name: "session", doc: turnSessionDoc},
			{name: "before", doc: "Only calls before this position: the next_before of the previous page.", integer: true, min: 1},
			{name: "limit", doc: "Calls per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies:   []reply{ok(200, TurnCallsPage{}, "A page of the turn's model calls."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnCalls},
	{method: "GET", path: "/api/v0/turns/{id}/tools", op: "turnTools", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "List a turn's tool calls",
		doc: "A page of the turn's tool calls, oldest first: the list the diff's tools summary counts. Each tool call has its name, its input when small, whether it errored, the forbid rule that refused it, and the shell commands it ran.\n\n" +
			"Page older tool calls with before set to the next_before of the page before.",
		query: []param{
			{name: "session", doc: turnSessionDoc},
			{name: "before", doc: "Only tool calls before this position: the next_before of the previous page.", integer: true, min: 1},
			{name: "limit", doc: "Tool calls per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies:   []reply{ok(200, TurnToolsPage{}, "A page of the turn's tool calls."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnTools},
	{method: "GET", path: "/api/v0/turns/{id}/processes", op: "turnProcesses", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "List a turn's processes",
		doc: "The processes running now that the turn started: its agent and every process it started, detached ones too. Each has its pid, command line, start time and how long it has run.\n\n" +
			"Control never reads a machine: the runner of the machine that ran the turn answers, from what its process sweep reads. Every process a turn starts carries the turn's id in its environment, and the turn's end stops every process that still carries it; the runner sweeps again every minute. When the turn starts AgentBus itself (a scratch agentbus up), the turns and commands that AgentBus runs carry the turn's id as AGENTBUS_WITHIN, and they are the turn's processes too. A process is listed only while it runs and still carries that id, so a pid another process took since is never listed. A process that cleared its own environment is not found. A command handed to run_command carries its own id (c_), not the turn's, and is not listed.\n\n" +
			"A turn still running lists what runs now. For a turn that has ended (ended true), every process listed outlived it: the sweep stops it within a minute, and one still listed after that is one the sweep could not stop. A process that ended, or that was stopped, is not listed: nothing is kept of it. A turn no runner has taken, or that this service did not run, lists none.\n\n" +
			"The reply waits up to 15 seconds for that machine. The answer is kept nowhere: each request asks the machine again.",
		query: []param{{name: "session", doc: turnSessionDoc}},
		replies: []reply{ok(200, TurnProcesses{}, "The processes the turn started that run now."), badRequest,
			fail(403, "The caller may not read this turn: a turn token reads the turns of the sessions in its authority, by the usual read rules. Or the asking turn's agent's key, or one above it, has ended: error names it."),
			fail(404, "No such turn."),
			fail(409, "The machine's runner could not list its processes, or it runs a build of AgentBus before this route; error says why."),
			tooMany, fail(503, "The machine that ran the turn is offline: its runner has not been seen for a minute."),
			fail(504, "The machine that ran the turn did not answer within 15 seconds."), storeFailed},
		at:    atTurn,
		serve: (*API).turnProcesses},
	{method: "GET", path: "/api/v0/turns/{id}/record", op: "turnRecord", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Read a turn's record",
		doc: "One turn's two halves in a single read, from the one event log: its machine half and its agent half, joined by the turn id.\n\n" +
			"The machine half leads, in review order: files is the changeset the turn made (a sandbox checkpoint; a direct-mode turn records commands only, so files is empty), without the per-file diffs that page at GET /api/v0/turns/{id}/changes; commands is each shell command the turn ran, as its tool calls reported it (a refused call is left out: it never ran), oldest first, with its output (the start inline up to a cap, the whole output on the tool call's tool.completed in the turn's events); network is each host it was refused when closed off. Then the agent half: model_calls, the turn's model calls in summary with their cost, paging at GET /api/v0/turns/{id}/calls.\n\n" +
			"The files are the changeset and each command's output is capped, so the read stays small; stream more from the store and seq. This reads the record, so it needs no runner and works after the turn's session is gone.",
		query:     []param{{name: "session", doc: turnSessionDoc}},
		replies:   []reply{ok(200, TurnRecord{}, "The turn's record."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnRecord},
	{method: "GET", path: "/api/v0/turns/{id}/context", op: "turnContext", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Read a turn's context",
		doc: "How big the turn's context got, how much of it came from the prompt cache, and what its largest prompt was made of. Nothing is stored: the turn's model.responded events and that call's stored request pieces are read now.\n\n" +
			"context_tokens is the largest prompt the turn sent, the most one of its calls read: input + cache_read + cache_write, the vendor's own count. cache_read_tokens and fresh_tokens (input + cache_write) are summed over the turn's calls: how much was re-read from the cache against processed afresh, which drives the cost. made_of breaks that largest prompt into its parts from the request's own pieces (system, tools, messages), largest first; its note says what a vendor's request does not separate, such as a file read inside a tool result. made_of is null when no call carried usage or no request body is kept.\n\n" +
			"window puts that largest prompt against the model's window, with two marks: where the turn's harness compacts (compaction_pct), and AgentBus's own history budget the turn ran under (history_budget_pct), the share of the window own replay keeps the turn's history within. The budget is the one the turn recorded on its turn.started, so a later change of the setting never moves an earlier turn's mark. A turn that recorded none, from before 0.6.14 or one whose history own replay does not build, has no history_budget: never today's setting in its place.",
		query:     []param{{name: "session", doc: turnSessionDoc}},
		replies:   []reply{ok(200, TurnContext{}, "The turn's context."), badRequest, fail(404, "No such turn."), storeFailed},
		at:        atTurn,
		wrappable: true,
		serve:     (*API).turnContext},
	// Apply is a workspace operation, on POST /api/v0/workspaces/{id}/apply: a
	// turn works in its workspace's copy, so its changes reach the folder only
	// by an apply of the workspace. There is no per-turn apply route.
	// B15: the review route is removed. Review is a default app (review_turn,
	// apps.go) — ask_agent with a review prompt — so core holds no review route,
	// kind, verdict or recipe. A review is a normal turn.
	{method: "GET", path: "/api/v0/turns/{id}/calls/{call}", op: "callContext", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Read a model call",
		doc:     "Everything one model call of the turn sent, piece by piece, with sizes, and its reply.\n\n" + callContextDoc,
		query:   []param{{name: "full", doc: "false leaves out each piece's json, for sizes and labels only. true when absent."}},
		replies: []reply{ok(200, store.CallContext{}, "The call's request."), badRequest,
			fail(404, "The turn has no such call, or no request body is stored for it."), storeFailed},
		at:    atTurn,
		serve: callOfTurn((*API).callContext)},
	{method: "GET", path: "/api/v0/turns/{id}/calls/{call}/pieces/{n}", op: "callPiece", level: policy.Read, in: inTurn, res: policy.Session,
		idDoc:   turnIDDoc,
		tag:     "Turns",
		summary: "Read a call's piece",
		doc:     "One piece of a model call's request, or its reply, byte for byte.\n\n" + callPieceDoc,
		replies: []reply{{status: 200, doc: "The piece's bytes, exactly as stored.", raw: true},
			fail(404, "The turn has no such call, no request body is stored for it, it has no piece n, or no reply is kept."), storeFailed},
		at:    atTurn,
		serve: callOfTurn((*API).callPiece)},

	{method: "POST", path: "/api/v0/workspaces", op: "createWorkspace", level: policy.Write, in: inBody,
		tag:     "Workspaces",
		summary: "Create a workspace",
		doc: "Create a workspace: where turns run. Send folder (an absolute path, or ~/... on the folder's machine) or folder_ref, optionally machine, and mode (copy by default: turns run in a copy of the folder behind a wall, under the forbid rules only; sandbox: the same, under all the permission rules; direct: in the folder as it is, under the forbid rules only). A body that sends sandbox, the switch from before mode, is refused with 400 like any unknown field. The reply names the workspace; create a session in it (POST /api/v0/sessions), then run the session's turns.\n\n" +
			"A typed folder (folder, or folder in folders) is checked on its machine first: the request answers 202 at once with the check, a folder.check machine action (GET /api/v0/machine-actions/{id} reads it, and its result names the workspace from the start), and the workspace it names is made once its machine's runner has registered every typed folder, keeping only their references. The machine is the one named, or else the only machine online; 503 when that machine, or every machine, is offline, and 400 with no machine named while several are online, naming each (name and id) so the caller can pass machine. agentbus up and server answer alike: up's own runner is one machine among them. A folder_ref with no machine is on the one machine whose report lists it. " +
			"With idempotency_key a retry returns the same workspace (201) once made, the same check (202) while it runs, or its refusal (400), and makes nothing new.\n\n" +
			"Send folders_of instead of a folder to make a new workspace of another workspace's folders (your own turn's by default): the person's folders, never that workspace's copy. With agent, the workspace takes that saved agent's mode, narrowed to your turn's when it is wider; start_agent sends both.\n\n" +
			"Send from {workspace, checkpoint} instead of a folder to make the workspace from another workspace's copy, as it was at one of its checkpoints: base, or a turn of it that changed files. It has that workspace's folders and machine and works in a copy. Its first turn makes the copy on the runner that holds the other copy, from the files the checkpoint recorded and the ignored folders that copy holds (a copy that keeps no history of its own, such as an overlay on Linux, gives its files as they are when the fork is made); that turn ends failed when the other copy is gone or holds no such checkpoint. Its turns run beside the other workspace's and never write in its copy. Their changes are recorded, never applied: apply, update and the preview refuse it. Once a turn of it ends, its copy is put away. A turn token makes one only from a workspace it may read.",
		body: WorkspaceRequest{},
		replies: createReplies(ok(201, store.Workspace{}, "The workspace."), ok(202, MachineAction{}, "The check of the typed folders (kind folder.check), queued: the workspace is made once it registers them."),
			jobKeyEnded, fail(404, "This service keeps no queue, or no such machine."), tooMany,
			fail(503, "The service is stopping, or a typed folder's machine (the one named, or every machine) is offline: error says which. Send it again once the machine's runner runs.")),
		at:    atBody,
		serve: plain((*API).createWorkspace)},
	{method: "GET", path: "/api/v0/workspaces", op: "listWorkspaces", level: policy.Read, in: inItems, res: policy.Session,
		at:      atList,
		tag:     "Workspaces",
		summary: "List workspaces",
		doc:     "Every workspace, newest first, each with its folder, machine, mode and apply state.",
		replies: []reply{ok(200, WorkspacesPage{}, "The workspaces."), storeFailed},
		serve:   plain((*API).listWorkspaces)},
	{method: "GET", path: "/api/v0/workspaces/{id}", op: "getWorkspace", level: policy.Read, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Get a workspace",
		idDoc:   "A workspace id (ws_ and 16 hex digits), as POST /api/v0/workspaces named it. Another shape gets 404.",
		doc: "One workspace: its folder, folder reference, machine, mode, when it was created, its head turn (the latest with a changeset), the turn its latest apply went up to, when its latest action was a discard, and last_action: the newest outcome of an apply, discard, update or close, as the record holds it. Those four routes answer 202 before their work runs and name the event its outcome will be; GET /api/v0/workspaces/{id}/outcome reads it by that event. " +
			"A workspace POST /api/v0/workspaces named while its typed folder is checked is 404 until the check makes it, and the 404 says it is still being made and names that check, the folder.check machine action to wait on; if the check is refused, the 404 says why.",
		replies: []reply{ok(200, store.Workspace{}, "The workspace."), fail(404, "No such workspace. One still being made says so and names its folder check (GET /api/v0/machine-actions/{id}); one whose check was refused says why."), storeFailed},
		at:      atWorkspace,
		serve:   (*API).getWorkspace},
	{method: "GET", path: "/api/v0/workspaces/{id}/outcome", op: "workspaceOutcome", level: policy.Read, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Get a workspace action's outcome",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "The outcome of one apply, discard, update or close of the workspace, by the event its 202 named: workspace.applied, workspace.discarded, workspace.updated, workspace.closed or workspace.failed, as the record holds it. " +
			"404 until the action has run. Poll this to wait for your own action: last_action on GET /api/v0/workspaces/{id} is only the newest, so a later action can replace yours there before you read it. A turn token reads the outcomes of the workspaces in its authority, as it reads the workspace.",
		query:   []param{{name: "event", required: true, doc: "The event a workspace action's 202 named (evt_...). Required, sent once."}},
		replies: []reply{ok(200, event.Event{}, "The outcome."), badRequest, fail(404, "No such workspace, or no outcome with this event yet."), storeFailed},
		at:      atWorkspace,
		serve:   (*API).workspaceOutcome},
	{method: "POST", path: "/api/v0/workspaces/{id}/discard", op: "discardWorkspace", level: policy.Delete, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Discard a workspace's unapplied changes",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "Drop a sandbox workspace's unapplied changes, including work whose end checkpoint or upload failed, or whose runner stopped before recording it: reset its copy to the last applied state, or to the folder as it was first copied when nothing was applied. The person's folder is never touched, and the conversation stays so the agent can try another way. Applied work stays in the copy, and so do files git ignores (node_modules and the like). Each session that worked in the copy is told of the reset, once, on its next agent turn (or only that its copy is a new one, when the copy was removed since): the words are in that turn's context.added, or in its turn.started's context when they go before its prompt. No body is read.\n\n" +
			"One apply or discard runs per workspace, so a discard while an apply or discard of the workspace is still running or waiting is refused with 409. A running TURN does not refuse it: the discard waits behind the turn in the lane, and what it drops is worked out when it runs, so a turn that ran while it waited is dropped and marked too. Nothing unapplied answers 200 with already true.\n\n" +
			"Otherwise the reply comes at once: 202 with state queued and event, the id the record gives the discard's outcome. Nothing waits for it to run. When it has, the record holds that event: workspace.discarded, with the turns it dropped (dropped_turns), or workspace.failed, with why the reset could not finish. A failed reset keeps the original files and checkpoints. An interrupted publication is recovered before the copy is used again; if recovery cannot finish, work is refused and the original copy stays saved on the runner. GET /api/v0/workspaces/{id}/outcome?event= reads it.",
		replies: []reply{ok(200, DiscardState{}, "Nothing to do: already true, nothing was unapplied."),
			ok(202, DiscardState{}, "Queued: event names the outcome the record will hold once the discard has run."),
			badRequest,
			jobKeyEnded, fail(404, "This service keeps no queue, or no such workspace."),
			ok(409, DiscardState{}, "Refused: an apply or discard of the workspace is still running or waiting. Nothing was dropped."),
			tooMany, fail(503, "The runner holding the copy has not been seen for a minute. Nothing was discarded."), storeFailed},
		at:    atWorkspace,
		serve: (*API).discardWorkspace},
	{method: "POST", path: "/api/v0/workspaces/{id}/close", op: "closeWorkspace", level: policy.Delete, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Close a workspace",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "Remove a sandbox workspace's copy to reclaim its disk. The person's folder is never touched. Close is reversible: the record and the turns stay, and the next turn rebuilds a fresh copy from the folder. Each session that worked in the old copy is told so, once, on its first turn in the new one: the words are in the turn's context.added, or in its turn.started's context when they go before its prompt. No body is read.\n\nA close is also how a workspace goes on when its copy is gone from its machine (removed by hand, or its disk lost). A turn then ends failed and says so, and no copy is made in its place: one made from the folder would undo work already applied. Turns not yet applied can still be applied, since their changes are kept on control. Apply what you want to keep, then close the workspace; it finishes with the copy already gone, and the next turn starts from a fresh copy.\n\n" +
			"Like a discard, a close waits behind a running or queued turn in the workspace lane; changes not applied when it runs are dropped with the copy, so apply or discard them on the session first to keep them (the cockpit signals unapplied work). A finished close is a baseline reset: a later apply starts from the rebuilt copy's base, never the removed lineage. One apply, discard, update or close runs per workspace, so a close while one is still running or waiting is refused with 409. Every close joins the lane, even if an earlier close finished. It runs after preceding turns and succeeds if no copy remains.\n\n" +
			"The reply comes at once: 202 with state queued and event, the id the record gives the close's outcome. Nothing waits for the close to run. When it has, the record holds that event: workspace.closed, and GET /api/v0/workspaces/{id} names the workspace closed until its next turn starts; or workspace.failed, with why, when the close did nothing and left the copy. Send it again then. GET /api/v0/workspaces/{id}/outcome?event= reads either. A copy is never left part removed for a turn to use: it is made unusable before any file of it goes. A close that cannot move the copy out of its place changes nothing: the copy stays whole with its record, the workspace stays open, and a close sent again tries again. Once the copy is moved, a close always finishes: what cannot be removed at once is removed when the runner starts. A copy a stopped Open or a stopped close left with no record is removed by the next close. A lock (Finder's Locked, chflags uchg) or a closed mode on the copy's files does not stop a close: they are cleared on the copy, never on the folder.\n\n" +
			"A person rarely needs it: AgentBus puts a copy away by itself once its work is all applied or discarded and the workspace has been quiet for [workspaces] put_away_after_minutes (30 by default, 0 is off). It does the same as a close, and records workspace.closed with put_away. A workspace made from another's copy (from on POST /api/v0/workspaces) is put away as soon as a turn of it ends, while putting copies away is on: its changes are never applied. No copy is put away while it holds work whose checkpoint or upload failed; a later turn must record that work or a discard must reset the copy. Any other copy with work not applied is never put away; if anything happened in the workspace since, it does nothing and records workspace.kept with why.",
		replies: []reply{ok(200, CloseState{}, "Nothing to do: already true, this workspace was permanently closed by an older build."),
			ok(202, CloseState{}, "Queued: the close runs after what waits in the workspace lane; event names the outcome the record will hold once it has run."),
			badRequest,
			jobKeyEnded, fail(404, "This service keeps no queue, or no such workspace."),
			ok(409, CloseState{}, "Refused: an apply, discard, update or close of the workspace is still running or waiting. Nothing was removed."),
			tooMany, fail(503, "The runner holding the copy has not been seen for a minute. Nothing was closed."), storeFailed},
		at:    atWorkspace,
		serve: (*API).closeWorkspace},
	{method: "POST", path: "/api/v0/workspaces/{id}/update", op: "updateWorkspace", level: policy.Write, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Update a workspace's copy",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "Bring the person's folder as it is now into a sandbox workspace's copy, so the session's unapplied work sits on top of the folder and a later apply writes only that work. Use it when an apply was refused because the folder changed since the copy was made (another session applied, or the person edited). It is a three-way merge in the copy's private git: the last applied state as the base, the copy's work as one side, the folder now as the other. The person's folder is never written, only read. The body is optional: mode merge asks for a merge (below).\n\n" +
			"The reply comes at once: 202 with state queued and event, the id the record gives the update's outcome. Nothing waits for the update to run. When it has, the record holds that event, and GET /api/v0/workspaces/{id}/outcome?event= reads it: workspace.updated with its result, or workspace.failed with why nothing was merged.\n\n" +
			"A clean merge is result updated: the copy now holds both the folder's changes and the session's, and the next apply writes just the session's work. A real conflict (the same lines changed on both sides) is result conflict with the files in conflicts; nothing changed. Ignored files (node_modules and the like) are not merged.\n\n" +
			"With mode merge, a conflict does not stop it: the copy gets each conflicting file with both sides between conflict markers, the folder baseline moves to the folder now, and the result is merged with the files in unresolved. The markers are labelled this session and your folder. The agent's next turn combines them; until an apply or discard finishes, an apply refuses, as a conflict, any file that still holds them, whatever its path (a rename or a later update does not carry one past it). A conflict markers cannot show (a file that is not text, a link, or one removed on one side) makes the merge change nothing: result conflict, with those files in unmergeable, so no side's change is lost. A merge with no conflict is an update. A merge is refused with 409 while a turn of the workspace runs or waits, so the markers land between turns.\n\n" +
			"One apply, discard or update runs per workspace, so an update while one of them is still running or waiting is refused with 409. A running TURN does not refuse it: the update waits behind the turn in the lane, and what it folds is worked out when it runs. A workspace that works in the folder as it is answers 400, and so does one made from another workspace's copy, which never takes in the folder.",
		body:    UpdateRequest{},
		bodyOpt: true,
		replies: []reply{ok(202, UpdateState{}, "Queued: event names the outcome the record will hold once the update has run."),
			badRequest,
			jobKeyEnded, fail(404, "This service keeps no queue, or no such workspace."),
			ok(409, UpdateState{}, "Refused: an apply, discard or update of the workspace is still running or waiting, or (a merge) a turn of it is. Nothing changed."),
			tooMany, fail(503, "The runner holding the copy has not been seen for a minute. Nothing changed."), storeFailed},
		at:    atWorkspace,
		serve: (*API).updateWorkspace},
	{method: "GET", path: "/api/v0/workspaces/{id}/changes", op: "workspaceChanges", level: policy.Read, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Preview a workspace's changes",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "A page of what applying the workspace's changes would do to the person's folder now, without writing anything: a preview of POST /api/v0/workspaces/{id}/apply, which applies every turn not applied yet.\n\n" +
			"The preview is made by the apply's own code, on the runner of the folder's machine, and stops before the apply would write. Control stores it as a changes.previewed event, the one source, and this route serves and pages that event. A later request reuses the stored preview until the workspace changes (a new turn or apply) or ?fresh=true asks for a new one; previewed_at says when it was taken. While a running turn of the workspace has taken in the folder (update_files), no stored preview is reused: the request answers 409 until that turn ends, and a page pinned by event says stale. An apply always re-checks the folder itself.\n\n" +
			"files is a page, sorted by path: each file the apply would write or remove, with its change (added, modified or deleted) against the folder now, how many lines it adds and removes, and its unified diff for small text files; a file with no diff says diff_left_out. count is every file. Page the rest with before set to the previous page's next_before and event set to the event id, so every page is of the same preview. truncated is set only when the stored preview kept fewer files than count because they were too many to send (some are not in the record at all); that is distinct from a page simply holding fewer than count, which next_before continues. " +
			"conflicts lists each file the apply would refuse, with why: a file in the folder that is neither as it was at the start of the changes nor already as they leave it. Those files are in files too. " +
			"unapplied is true when files or conflicts is not empty; turn is the turn to apply. When every change is applied, or the folder already holds them, unapplied is false and files is empty. " +
			"A turn's changes reach the record when its job ends: turn.changed, then turn.ended, never before. So while a turn of the workspace has not ended and the record holds nothing unapplied, the route answers 409, not ready, rather than an empty preview: read it again on turn.ended. turn.completed, the end of one model reply within a turn, is not that moment. Earlier unapplied turns are previewed as usual while a later one runs. " +
			"A workspace that works in the folder as it is, not in an isolated copy, answers isolated false, with why; so does a closed workspace, whose copy is gone. A workspace made from another workspace's copy is never applied: it answers no files, with why. The reply waits up to 30 seconds for the folder's machine when a fresh preview is run.",
		query: []param{
			{name: "fresh", doc: "true runs a new preview instead of reusing the stored one: the Refresh on the changes view, and opening the apply view."},
			{name: "event", doc: "The event id of a changes.previewed from a previous page: pages the same preview."},
			{name: "before", doc: "Only files before this position: the previous page's next_before.", integer: true, min: 1},
			{name: "limit", doc: "Files per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies: []reply{ok(200, WorkspaceChangesPage{}, "A page of the preview."),
			badRequest, jobKeyEnded, fail(404, "No such workspace."),
			fail(409, "An apply of the workspace has not ended (ask again once it has), a running turn of it took in the folder (ask again once it ends), a turn of it has not ended and nothing earlier is unapplied, so its changes are not ready (ask again on turn.ended), or the preview could not be made: error says why. Nothing was written."),
			tooMany, fail(503, "The runner of the folder's machine has not been seen for a minute. Nothing was written."),
			fail(504, "The folder's machine did not answer within 30 seconds. Nothing was written."), storeFailed},
		at:    atWorkspace,
		serve: (*API).workspaceChanges},
	{method: "POST", path: "/api/v0/workspaces/{id}/apply", op: "applyWorkspace", level: policy.Write, in: inWorkspace, res: policy.Session,
		tag:     "Workspaces",
		summary: "Apply a workspace's changes",
		idDoc:   "A workspace id (ws_ and 16 hex digits). Another shape gets 404.",
		doc: "Put the workspace's unapplied file changes into the person's folder: the folder its copy was made from. A turn works in the workspace's copy, so its changes reach the person's folder only by an apply. The body is optional: {turn} applies up to that turn (it and every earlier unapplied turn); no body, or {}, applies up to the workspace's head turn.\n\n" +
			"The apply writes each file the unapplied turns added or changed, and removes each one they deleted. " +
			"Before it writes anything it checks every file in the folder: one that is neither as it was at the changes' start nor already as they leave it refuses the whole apply, " +
			"with result refused and each file in conflicts with why. Nothing is written then, so the agent can read why and make another turn. " +
			"Each file is looked at again just before the first write, and once more just before its own: one changed meanwhile refuses the apply in the same way, nothing written; " +
			"one found changed after others were written ends it failed, files listing those written. A file already as the changes leave it is not written again, nor listed. " +
			"A file is never looked up through a link in the folder, nor written through one. A turn may put a folder where a file or a link was, a file or a link where a folder was, or change only the case of a name. " +
			"A folder makes way only when every file in it is one the changes remove. " +
			"After an update's merge left conflict markers in the copy, and until an apply or discard finishes, a file that still holds them (<<<<<<< this session ... >>>>>>> your folder) is refused the same way, until the agent combines it; a workspace with no such merge never checks. A path an update a running turn asked for could not make as its merge has it (a folder in the way, a file changed while it wrote) is refused by the same check while the copy still holds what the update left there, until a turn changes it. " +
			"Applying again when nothing is unapplied is a no-op: 200 with already true. With no turn named, while a turn of the workspace has not ended and nothing earlier is unapplied, the answer is 409 instead: that turn's changes are not ready until turn.ended. " +
			"An apply that was refused may be asked for again. " +
			"It runs on the runner of the folder's machine, in a place of its own, so it does not wait behind running turns, except one that took in the folder: from a turn's update_files until that turn ends, the workspace is not applied (409), since the turn's merges reach the record only at its end.\n\n" +
			"The reply comes at once: 202 with state queued and event, the id the record gives the apply's outcome. Nothing waits for the apply to run. " +
			"The same request again while that apply waits or runs makes no second one: it answers 202 with the same event. " +
			"When it has run, the record holds that event, workspace.applied, and GET /api/v0/workspaces/{id}/outcome?event= reads it: its result (applied, refused or failed), the files written, and on a refusal each file in conflicts with its path and why. " +
			"GET /api/v0/turns/{id}/diff shows the apply's state too. A workspace made from another workspace's copy is never applied: it answers 400.",
		body:    ApplyRequest{},
		bodyOpt: true,
		replies: []reply{ok(200, ApplyState{}, "Nothing to do: already true, nothing was unapplied, and nothing more was written. files lists what the apply that covers it wrote, when there is one."),
			ok(202, ApplyState{}, "Queued (or an apply of the same turn already waits or runs): event names the outcome the record will hold once it has run."),
			badRequest,
			jobKeyEnded, fail(404, "This service keeps no queue, or no such workspace, or the named turn is not this service's."),
			fail(409, "An apply of an earlier turn of the workspace has not ended, a discard, update or close of it still waits or runs, a running turn of it took in the folder (update_files) and has not ended, or, with no turn named, a turn of it has not ended and nothing earlier is unapplied. Nothing was queued."),
			tooMany, fail(503, "The runner of the folder's machine has not been seen for a minute. Nothing was written and no apply was made."), storeFailed},
		at:    atWorkspace,
		serve: (*API).applyWorkspace},
	{method: "POST", path: "/api/v0/sessions", op: "createSession", level: policy.Write, in: inBody, fresh: true, res: policy.Session,
		tag:     "Sessions",
		summary: "Create a session",
		doc: "Create a session: a conversation whose turns run in one workspace. Send agent and the folder (folder_ref, or folder with idempotency_key), and optionally title. AgentBus picks the workspace from the agent's mode: a copy agent gets a new copy of the folder, a sandbox agent a new Sandbox copy, and a direct agent the folder itself, in the folder's direct workspace (the oldest, or one made the first time). The reply names the session and its workspace; run its turns with POST /api/v0/turns. " +
			"A typed folder is checked by its machine's runner first: the answer is 202 with the folder check, a folder.check machine action, until it is registered, and the same request sent again then makes the session.\n\n" +
			"Or name the workspace yourself (workspace, from POST /api/v0/workspaces). A workspace that answer named while its typed folder is still being checked (202) takes the session at once: its turns wait for the workspace, then run there, or end failed with the check's own reason. Once the check was refused, the session is refused with that reason (400). With agent too, a workspace that gives the agent more room than its mode (a direct one for a copy or sandbox agent, a copy one for a sandbox agent) is refused with 409, and nothing is recorded.\n\n" +
			"A session owns only its title and its archived view; its folder and mode are its workspace's. With idempotency_key a retry returns the same session and makes nothing new.\n\n" +
			"A session a turn token opens reports to that turn, whoever starts its turns (an ask, a follow-up POST /api/v0/turns, a result AgentBus delivers into it): a reply is delivered to the opening turn's session as its next turn. report chooses when. done, the default: once the session's work is done, the reply of its latest turn; a turn that ends while the session still has something of its own in flight (a turn queued or running, a result delivered into it and not yet read, an ask, review or command it started that has not come back) sends nothing, and a turn that fails or is stopped with nothing in flight is delivered too. every: each turn's reply as it ends. none: nothing; read the record or register an on yourself. An agent that wants to say something midway sends it itself. " +
			"It is an on over the session (GET /api/v0/ons lists it, by the opening turn), held to that turn's caps as POST /api/v0/ons is, and that turn may remove it with DELETE /api/v0/ons/{id}. A retry with idempotency_key makes no second one. A session an API key opens reports to no session.",
		body: SessionRequest{},
		replies: createReplies(ok(201, CreateSessionResponse{}, "The session."), ok(202, MachineAction{}, "A session made from a typed folder: its check (kind folder.check) is queued, and its machine's runner has not registered the folder yet. Send the same request again."), fail(404, "No such workspace (none made, and no folder check of this service makes it), or this service keeps no queue."),
			fail(403, "A turn token with no workspace to create a session in, or a workspace or folder outside its reach. Or the asking turn's agent's key, or one above it, has ended: error names it."), tooMany,
			fail(503, "A typed folder's machine (the one named, or every machine) is offline: error says which. Send it again once the machine's runner runs.")),
		// The handler checks the named workspace exists (404).
		at:    atBody,
		serve: plain((*API).createSession)},
	{method: "GET", path: "/api/v0/sessions", op: "listSessions", level: policy.Read, in: inItems, res: policy.Session,
		at:      atList,
		tag:     "Sessions",
		summary: "List sessions",
		doc: "A page of sessions, newest activity first, and the seq they were computed at.\n\n" +
			"Page older sessions with before set to the next_before of the page before, and store and after set to the first page's store and seq: those pin the snapshot, so a session that gains activity meanwhile keeps its place and no page skips it. Stream from the list's store and seq to follow new events.\n\n" +
			"Each session's state is its latest turn's state (the turn asked for last), read when the page is read: a session stores no state of its own. One read of the queue serves the whole page, never one per row, and store and after do not pin it. Follow a turn's events, or read the list again, to see it change.\n\n" +
			"Each session's last is the time of its last activity, so a screen can show which sessions are old. AgentBus itself calls none old: it archives idle sessions only when [workspaces] archive_idle_days is set, and counts those days from last.",
		query: []param{
			{name: "before", doc: "The previous page's next_before: it names that page's last session, and this page is the sessions after it.", integer: true, min: 1},
			{name: "limit", doc: "Sessions per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit},
			{name: "store", doc: "The first page's store, to pin later pages to the same snapshot. With after."},
			{name: "after", doc: "The first page's seq, to pin later pages to the same snapshot. With store.", integer: true, min: 0},
			{name: "archived", doc: "archived=true also lists archived sessions (hidden by default). Any other value, or absent, leaves them out. A page may then hold fewer than limit, and next_before still steps to the next page."}},
		replies: []reply{ok(200, Snapshot{}, "A page of sessions."), badRequest, mismatch, storeFailed},
		serve:   plain((*API).sessions)},
	{method: "GET", path: "/api/v0/sessions/{id}", op: "getSession", level: policy.Read, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Get a session",
		doc: "One session, as GET /api/v0/sessions lists it, and its copy: the runner that holds the session's isolated copy of its folder, " +
			"and whether it is archived, closed and removed. A session that runs in the person's folder as it is has no copy. " +
			"Its state is its latest turn's, read now, as on the list.",
		replies: []reply{ok(200, OneSession{}, "The session."), noSession, storeFailed},
		at:      atSession,
		serve:   (*API).getSession},
	{method: "GET", path: "/api/v0/sessions/{id}/messages/{message}", op: "getMessage", level: policy.Read, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Get a message",
		doc: "Where a message sent to this session is (the message POST /api/v0/turns named). state turn: it is, or was, a turn of its own, turn. " +
			"state delivered: a turn of the session was working when it came, on the same agent, and was given it as a note at its next model call; delivered_to names that turn, whose record holds the note as a context.added piece with this message's id. " +
			"No turn of the message's own ever runs or shows then. state pending: it was offered to the working turn as a note, which has not taken it yet; " +
			"if that turn ends first, the message runs as the session's next turn and its state becomes turn. " +
			"A message sent after a discard, update or close of the workspace was asked for is pending too, but never given to the turn working before that: it runs after it, as a turn of its own. state withdrawn: it ended neither given nor run (DELETE on it, a stop of its turn id, or its session ended first). " +
			"An on watching the turn id POST /api/v0/turns answered for it fires only if the message runs as a turn: a delivered or withdrawn message ends no turn.",
		replies: []reply{ok(200, Message{}, "The message."), badRequest, fail(404, "No such message in this session.")},
		at:      atSession,
		serve:   (*API).getMessage},
	{method: "DELETE", path: "/api/v0/sessions/{id}/messages/{message}", op: "withdrawMessage", level: policy.Delete, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Withdraw a pending message",
		doc: "Withdraw a message whose state is pending: it is never given to the working turn and never runs. Its state becomes withdrawn, and no turn of it shows. " +
			"A stop of its turn id (POST /api/v0/turns/{id}/stop) does the same. " +
			"409 when it is not pending (delivered, withdrawn, or a turn of its own: stop that turn), and when the working turn is giving it to its model at that moment: read it again, it becomes delivered or runs as a turn. No body is read.",
		replies: []reply{ok(200, Message{}, "Withdrawn."), badRequest, fail(404, "No such message in this session."), fail(409, "Not pending, or being given to the working turn.")},
		at:      atSession,
		serve:   (*API).withdrawMessage},
	{method: "PATCH", path: "/api/v0/sessions/{id}", op: "updateSession", level: policy.Write, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Rename or archive a session",
		doc: "Give a session a name, or archive it. Send title, archived, closed, or a mix.\n\n" +
			"title stores a session.renamed with the new name and the old one. GET /api/v0/sessions then names the session by its latest rename; without one, by its first message. " +
			"Earlier names stay in the record, as the session's events. A rename does not change the session's last activity.\n\n" +
			"archived true archives the session: it leaves the default list (archived=true shows it), and its own home and its workspace's copy are removed from every machine that holds them. Work in the copy that was not applied goes with it, and nothing checks for it: apply it first to keep it. The person's folder is never touched. What happened in the session stays in the record, and so do its history and its name. A copy that another session of the workspace may still use, one that is not archived, stays until that one is archived too.\n\n" +
			"The answer comes at once. Turns already sent run first; then each machine removes what it holds, or does so when it is back, and records files.removed with what went, the bytes, the reason (removed.reason) and the session.archived that decided it (removed.event). It works on any session the service knows -- through the record or, while its first turn is still queued, through the queue -- and is never refused for a running or queued turn.\n\n" +
			"Only an API key archives a session: a turn token of any mode gets 403, and nothing of its request is done. " +
			"AgentBus archives no session by itself unless the person sets [workspaces] archive_idle_days to a number of days (0, the default, is off). It then archives, once a day, each session with no turn or message for that long.\n\n" +
			"archived false brings the session back, for a turn token too, and so does a turn sent to it. Its old home and copy do not come back: its next turn runs in a fresh copy of the folder, and continues from AgentBus's record, or with the earlier turns as text for a harness whose own history was in the home. That turn is told that its copy is new and that work not applied is not in it.\n\n" +
			"closed is retired: close is gone. closed true archives the session, as archived true does; closed false is refused. Send archived instead.",
		body: SessionUpdate{},
		replies: []reply{ok(200, Renamed{}, "Done."), badRequest,
			fail(403, "A turn token's request is refused: error says why."), noSession, storeFailed},
		at:    atSession,
		serve: (*API).updateSession},
	{method: "GET", path: "/api/v0/sessions/{id}/events", op: "sessionEvents", level: policy.Read, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Read a session's events",
		doc: "One session's stored events, oldest first, a page at a time. With turn, only that turn's events. " +
			"With kind and no turn, only the session's events of those kinds, such as a session's turn.started events.\n\n" +
			"Without turn or kind, the page also holds each events.dropped that names the session.",
		query: []param{qStore, qAfter,
			{name: "turn", doc: "Only this turn's events."},
			{name: "kind", doc: "Only events of these kinds, comma separated, such as turn.started,turn.completed. Ignored with turn."},
			{name: "limit", doc: "Events per page. 1000 when absent.", integer: true, min: 1, max: maxLimit}},
		replies: []reply{ok(200, Page{}, "A page."), badRequest, mismatch, storeFailed},
		at:      atSession,
		serve:   (*API).sessionEvents},
	{method: "GET", path: "/api/v0/sessions/{id}/search", op: "searchSession", level: policy.Read, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Search a session",
		doc:     "Search one session's stored history for a piece of text, newest first.\n\n" + searchDoc,
		query: []param{
			{name: "q", required: true, doc: "The text to find: 1 to 256 bytes of UTF-8, no NUL byte. Case is ignored."},
			{name: "before", doc: "The next_before of the previous page. Absent: start from the newest."},
			{name: "limit", doc: "Hits per page. 20 when absent.", integer: true, min: 1, max: maxSearchLimit}},
		replies:   []reply{ok(200, store.SearchResult{}, "A page of hits."), badRequest, noSession, storeFailed},
		at:        atSession,
		wrappable: true,
		serve:     (*API).search},
	{method: "GET", path: "/api/v0/sessions/{id}/context", op: "sessionContext", level: policy.Read, in: inPath, res: policy.Session,
		tag:     "Sessions",
		summary: "Read a session's context",
		doc: "A session's context: its token totals and a page of its turns, newest first, so the context's growth across the session is visible. Nothing is stored: the session's model.responded events are read now.\n\n" +
			"peak_context_tokens is the largest context any of the session's turns carried. cache_read_tokens and fresh_tokens (input + cache_write) are the session's calls summed. growth is a page of the turns, each with how big its context got (context_tokens) and its own cache split; later turns carry the earlier ones, so the context grows. Page older turns with before set to the previous page's next_before. For one turn's parts, see GET /api/v0/turns/{id}/context.",
		query: []param{
			{name: "before", doc: "Only turns before this position: the next_before of the previous page.", integer: true, min: 1},
			{name: "limit", doc: "Turns per page. 100 when absent.", integer: true, min: 1, max: maxTurnLimit}},
		replies:   []reply{ok(200, SessionContext{}, "The session's context."), badRequest, noSession, storeFailed},
		at:        atSession,
		wrappable: true,
		serve:     (*API).sessionContext},

	{method: "GET", path: "/api/v0/agents", op: "listAgents", level: policy.Read, in: inNone, res: policy.Agent,
		tag:     "Agents",
		summary: "List agents",
		doc: "The saved agents, in the order they were made. A turn names one by id in agent. " +
			"ready says whether all that the package an agent was made from needs is met, and why names the first need that is not, with how to meet it. No turn is refused or held for it: one on a machine without its program ends failed, and says how to install it.\n\n" +
			"A new data folder starts with none, under agentbus up as under agentbus server: add them from what GET /api/v0/harnesses reports. " +
			"A data folder that already had agents keeps them.",
		replies:   []reply{ok(200, AgentList{}, "The agents."), badRequest},
		at:        atNothing,
		wrappable: true,
		serve:     plain((*API).listSaved)},
	{method: "POST", path: "/api/v0/agents", op: "createAgent", level: policy.Permissions, in: inNone, res: policy.Agent,
		tag:     "Agents",
		summary: "Save an agent",
		doc: "Save a new agent: a harness, how it reaches its model, the model, a name and its mode. It gets a new id.\n\n" +
			"It gets a key of its own too, made with it in one write: key_id names it. The key is made by the caller's: the API key that asks (for a cockpit sign-in, the key that made the sign-in), or, for a turn, the key of that turn's agent. So it ends when that key does, and may do no more than it. policy takes away from it, as POST /api/v0/keys takes one, and is held to the same rule. PATCH /api/v0/keys/{key_id} changes it later. No request names or attaches a key for an agent.\n\n" +
			"mode is required: direct, copy or sandbox. It is the room the agent gets, so the caller says it; there is no default. " +
			"A body without mode, or with another word, is refused with 400 and the error mode must be direct, copy or sandbox, and nothing is saved.\n\n" +
			"access subscription uses the tool's own login on the machine that runs the turn (GET /api/v0/runners shows each login). access openrouter needs a model in OpenRouter's naming. Control's relay adds the OpenRouter key, the secret model/openrouter (PUT /api/v0/secrets/model/openrouter), to the agent's model calls. " +
			"key_env names the variable the agent's CLI reads its key from: it holds only a placeholder, never the key, and control reads no key from its own environment. " +
			"The key itself is never sent to a runner or an agent, and never shown or logged. " +
			"access api uses the vendor's own API key, the secret model/<name> (PUT /api/v0/secrets/model/<name>: anthropic for claude, openai for codex, gemini for agy); control's relay adds it to the agent's calls, which carry only a placeholder, and a turn while none is set is refused with the secret to set. " +
			"access xai (a provider) needs a model in xAI's naming, such as grok-4.7; control's relay adds the xAI API key, the secret model/xai (PUT /api/v0/secrets/model/xai), to the agent's calls, which carry only a placeholder, and a turn while none is set is refused. " +
			"opencode runs on access openrouter or xai." + plannedRefused() + "\n\n" +
			"Made from a package: send from {package} and with (its inputs), and any of the fields above over the package's. " +
			"Its key gets the lines the package lists under needs.policy (GET /api/v0/packages shows them), held to the same rule: a key above that does not cover one refuses the create with 403 and names the line. policy in the body takes their place, whole; the two are never joined. A package that lists none leaves the agent every line of its maker. " +
			"The agent records once what it was made from: the reply and every later read carry from {package, version}, read-only, and the create's settings.changed event carries the same under package {package, version}. " +
			"Nothing compares it with a newer package, or updates the agent or its key from it; a newer package is a new agent to make.",
		body:    NewAgent{},
		replies: []reply{ok(201, SavedAgent{}, "Saved."), badRequest, fail(403, "The caller's policy refuses createAgent, or a key above does not cover a line of policy, or of the package's needs.policy: rule names it. Or the caller is a turn whose agent's key has ended: error names the key."), fail(404, "This service keeps no saved agents."), fail(409, "Too many agents."), storeFailed},
		serve:   plain((*API).createSaved)},
	{method: "GET", path: "/api/v0/agents/{id}", op: "getAgent", level: policy.Read, in: inNone, res: policy.Agent,
		idDoc:   "A saved agent's id. Another shape gets 404.",
		tag:     "Agents",
		summary: "Get an agent",
		doc:     "One saved agent.",
		replies: []reply{ok(200, SavedAgent{}, "The agent."), badRequest, fail(404, "No such agent.")},
		at:      atNothing,
		serve:   (*API).getSaved},
	{method: "PUT", path: "/api/v0/agents/{id}", op: "updateAgent", level: policy.Permissions, in: inNone, res: policy.Agent,
		idDoc:   "A saved agent's id. Another shape gets 404.",
		tag:     "Agents",
		summary: "Edit an agent",
		doc: "Replace a saved agent's fields; its id stays. The same rules as saving one, but mode may be left out: then the agent keeps its mode. " +
			"A session already started keeps the harness and access its turns recorded; its next turns use them, not the edit.",
		body:    AgentRequest{},
		replies: []reply{ok(200, SavedAgent{}, "Saved."), badRequest, fail(404, "No such agent."), storeFailed},
		serve:   (*API).updateSaved},
	{method: "DELETE", path: "/api/v0/agents/{id}", op: "removeAgent", level: policy.Permissions, in: inNone, res: policy.Agent,
		idDoc:   "A saved agent's id. Another shape gets 404.",
		tag:     "Agents",
		summary: "Remove an agent",
		doc: "Remove a saved agent and end its key, with every key made below it, in one write. Its sessions stay in the record, and take no more turns: a turn that waits is cancelled when a runner would take it, and one that runs finishes. An agent it made stays in the list, and takes no more turns either. " +
			"An agent with a home of its own (home agent) has it removed from every machine it ran on, with the login it holds there, once its running turns end; a machine that is off does it when it is back. Each records files.removed with removed.agent. " +
			"A turn that names it afterwards is refused with 403, \"was removed; pick another\", and the id of its key. No body is read.",
		replies: []reply{{status: 204, doc: "Removed.", empty: true}, badRequest, fail(404, "No such agent."), storeFailed},
		serve:   (*API).removeSaved},
	{method: "GET", path: "/api/v0/tools", op: "listTools", level: policy.Read, in: inNone,
		at:      atNothing,
		tag:     "Tools",
		summary: "List tools",
		doc: "The tools control serves to agents, in a stable order: the built-in ones first, then the person's own. " +
			"The list carries facts only — a name, a description for a model, and where it runs (control). A tool carries no " +
			"effect; a call is decided by its name against the rules. A tool's full definition (its inputs as a JSON Schema " +
			"object and what it runs) is read from GET /api/v0/tools/{id}.",
		replies: []reply{ok(200, ToolList{}, "The tools."), badRequest},
		serve:   plain((*API).listTools)},
	{method: "POST", path: "/api/v0/tools", op: "addTool", level: policy.Permissions, in: inNone,
		tag:     "Tools",
		summary: "Add a tool",
		doc: "Add a custom tool in the stored format. A tool whose run kind is api names an AgentBus route by method and path; " +
			"its call is made as that request, with the caller's own token. App steps cannot use streaming operations. A name already served is refused, and so is one an integration has, whether or not its service lists the tool now; a built-in that was removed may be re-added as a custom tool, which then behaves as any custom tool does.",
		body:    toolreg.Tool{},
		replies: []reply{ok(201, toolreg.Tool{}, "Added."), badRequest, fail(409, "A tool of that name already exists, an integration has the name, or there are too many."), storeFailed},
		serve:   plain((*API).createTool)},
	{method: "GET", path: "/api/v0/tools/{id}", op: "getTool", level: policy.Read, in: inNone,
		at:      atNothing,
		idDoc:   "A tool's name.",
		tag:     "Tools",
		summary: "Get a tool",
		doc: "One tool's full definition in the stored format: its name, its description for a model, its inputs as a JSON Schema object, " +
			"what it runs and where it runs. A tool carries no effect. The list (GET /api/v0/tools) carries facts only; this is where a tool's whole definition is read.",
		replies: []reply{ok(200, toolreg.Tool{}, "The tool."), badRequest, fail(404, "No such tool.")},
		serve:   (*API).getTool},
	{method: "DELETE", path: "/api/v0/tools/{id}", op: "removeTool", level: policy.Permissions, in: inNone,
		idDoc:   "A tool's name. Another shape gets 404.",
		tag:     "Tools",
		summary: "Remove a tool",
		doc: "Remove a tool by name: a custom tool is dropped; a built-in is marked removed and stops being served. " +
			"A removed built-in can be re-added as a custom tool. No body is read.",
		replies: []reply{{status: 204, doc: "Removed.", empty: true}, badRequest, fail(404, "No such tool."), storeFailed},
		serve:   (*API).removeTool},
	{method: "GET", path: "/api/v0/harnesses", op: "listHarnesses", level: policy.Read, in: inNone,
		tag:     "Machines",
		summary: "List harnesses",
		doc: "The harnesses an agent can run on: whether a runner finds each, its version, whether it is logged in there (yes, no, ineligible or unknown), " +
			"and the access and models each offers, for a form that saves an agent. Each also lists what of its own AgentBus turns off on every turn, in every mode, " +
			"and says which of those it cannot turn off. Each runner probes its own machine when it starts " +
			"and once a minute after, and reports it; this service never runs an agent's program to answer. " +
			"Just after a runner starts, the answer waits for its first report, up to 15 seconds.",
		replies: []reply{ok(200, HarnessList{}, "The harnesses."), badRequest, storeFailed},
		at:      atNothing,
		serve:   plain((*API).listHarnesses)},
	{method: "GET", path: "/api/v0/runners", op: "listRunners", level: policy.Read, in: inNone,
		at:      atNothing,
		tag:     "Machines",
		summary: "List runners",
		doc: "The runners control knows, one per machine, for a person: each one's name, id, role, labels, whether it is online, " +
			"when it was last seen, and its report. A machine is named by one id, con_ and 16 hex digits, which the machine makes once and keeps in its data folder: id and machine both hold it, and every route, event and field that names a machine uses it. " +
			"A machine is listed once control knows its id: from its approval, as agentbus join sends it, or else from its runner's first report. One that signs in again with the same data folder (agentbus join again) keeps its one row: its id, its turns at once and its sessions. " +
			"Its report: each CLI installed or not, its version and its login (yes, no, ineligible or unknown, with since and, for unknown, reason), its inventory, its storage, its logins (each agent home's own sign-in, as its runner's probe read it), and its traits. Online means it asked for work in the last minute. " +
			"storage is what the runner's own folder holds, which the runner measures and control only reads: measured_at, when its walk found these figures; disk_free and disk_total, the bytes free and in all on that folder's disk; bytes, the folder whole; and kinds, one row each, in this order: " +
			"store (its own record), copies (open copies with their records and checkpoints, and count, how many), caches and temps (the copies' build caches and private temp folders), agent_homes (homes of agents whose home is their own, with count; never removed by the runner), session_homes (with count; never removed by the runner, after a close or a put-away too, since a home can hold a conversation the record cannot rebuild), blob_cache, logs, " +
			"and unrecorded (with count: what is in its work folder that it has no record of, such as a folder made there by hand, which it never uses and never removes). " +
			"On macOS a copy cloned from the person's folder counts only its own bytes, those it does not share; that is a lower bound, since blocks shared only between copies count in no kind. On Linux a reflink copy still counts in full. disk_free is the true figure. The runner walks at start, after each job and once a probe interval, measuring again only what a job touched and the rest every 30 minutes. " +
			"The runner manages its own disk, and says how in storage. It works out two marks from the disk's size: tight_mark, 15% of disk_total or 20 GB, whichever is less, and full_mark, 5% or 5 GB. state is ok, tight or full, and low is true when it is tight or full. " +
			"Under tight_mark the runner clears what rebuilds itself, in this order, until free space is back above tight_mark plus 5% of the disk: the temps of copies with no running job; the caches of those copies, least recently used first, each under its copy's job lock; its blob cache past its grace; its own store's free pages while no job runs; and its rotated service logs, oldest first, never one it writes now. It never clears a session's run log to make room: that log is not rebuildable, and goes only once unwritten for 30 days. " +
			"Whatever the state, it also clears the caches and temps of a copy with no job for 24 hours, and a session's run log unwritten for 30 days. Each removal is made under its object's job lock, after the facts it rests on are read again. " +
			"It logs what went, and freed_bytes says how much it cleared since it started, in all and on each kind's row. A copy's own files stay whole, so its unapplied work stays: only its caches and temps go, and the next turn there makes them again. Homes, the record and anything outside its folder, but its own turns' temp folders, are never touched. " +
			"Under full_mark it also asks for no new turns: taking is false, and control hands it no turn, so a turn waits, queued, until free space is back above the mark. Turns already running carry on, and apply, discard, update, close, put-away and commands still run. A turn held this way holds no place in its workspace's order: a discard, update, close, put-away or command made after it runs first, and the turn later runs on the copy as it is then; one a close or put-away passed ends failed, saying its workspace was closed. A workspace's first turn, with no copy yet, is held by the runner of the machine it names. The runner reports the state it read before it starts clearing, and again when the clear ends. why says in words what state and taking come from. " +
			"outside_bytes is what else uses the disk: the person's caches, vendor transcripts, other programs. The runner never touches it. A runner before protocol 17 reports no state and takes turns whatever its disk holds; one before 16 reports no storage. " +
			"The report's age is read by control's clock: once reported_at is 3 probe intervals old, every login reads unknown (reason stale) and the runner has no traits, whatever it said last. " +
			"A machine that runs an older AgentBus is listed with older_protocol, and its logins read unknown (reason older_agentbus): update AgentBus there. " +
			"pending lists the machines that ran agentbus join and wait for the person's approval. " +
			"capacity is each machine's turns at once: how many delegated turns it runs at once, set on its row (PUT /api/v0/runners/{id}/turns-at-once) or, when nobody set it, the default its runner reports (half its CPUs, 2 to 8). " +
			"delegated says how delegated turns stand: how many are busy and how many wait for a place, in all and on each runner. " +
			"Turns the person sends are not counted and start at once; only a turn running in their workspace, or their session's own earlier turn, holds one back. " +
			"A runner that stopped stays listed, offline, until removed. A connector of a build before 0.5 is listed only while no runner reports its machine. " +
			"record is control's record, which control reports: the disk its file takes, the bytes in use and free inside it, how many bytes it adds a day (measured from a sample control keeps once a day), the free space on its disk, and, under 8 GB free, low_disk with a warning naming the free space and the data folder. AgentBus deletes nothing to make room. " +
			"No token is in the answer. No body is read.",
		replies: []reply{ok(200, RunnerList{}, "The runners."), badRequest, storeFailed},
		serve:   plain((*API).listRunners)},
	{method: "GET", path: "/api/v0/runners/{id}", op: "getRunner", level: policy.Read, in: inNone,
		at:      atNothing,
		idDoc:   "A machine's id (con_ and 16 hex digits), as id in GET /api/v0/runners names it. Any other shape gets 404, a runner's sign-in id (run_...) of a build before 0.7.1 among them.",
		tag:     "Machines",
		summary: "Get a runner",
		doc: "One runner and its report: exactly its row of GET /api/v0/runners, built by the same code, with the same fields. " +
			"A new fact a runner reports is a new section of this report, never a new route. A runner.reported event says its CLIs changed; generation says whether the report changed: the same generation is the same report. " +
			"A connector of a build before 0.5 whose machine a runner reports is not listed, and is 404 here too. No token is in the answer. No body is read.",
		replies: []reply{ok(200, RunnerInfo{}, "The runner."), badRequest, fail(404, "No machine by that id."), storeFailed},
		serve:   (*API).getRunner},
	{method: "POST", path: "/api/v0/runners/pending/{id}/approve", op: "approveMachine", level: policy.Permissions, in: inNone,
		idDoc:   "A waiting machine's id (lgn_ and 16 hex digits), from pending in GET /api/v0/runners. Another shape gets 404.",
		tag:     "Machines",
		summary: "Approve a machine",
		doc: "Let a machine that ran agentbus join become a runner of this control. Type the code the machine shows: the list never holds it, " +
			"so only the person in front of that machine can approve it. Until approved, a machine takes no job and its token works for nothing else. " +
			"Within 2 seconds the machine gets its runner credential and starts. It is listed in GET /api/v0/runners by its machine id, which agentbus join sends from the machine's data folder, and a runner.enrolled event is stored; a request that named no machine is listed once its runner's first report names it. " +
			"When the request names a machine already listed (machine in pending), approving moves that machine to this sign-in: it keeps its row, its turns at once and its sessions, and its old sign-in's token stops working at once. Only an approval moves a machine: a runner's report that names another machine than its sign-in's is refused. Takes an API key, or a Direct agent's turn.",
		body: Approval{},
		replies: []reply{{status: 204, doc: "Approved.", empty: true}, badRequest, fail(404, "No machine waits by that id."),
			fail(409, "It was approved or refused already, or waited longer than 15 minutes."), storeFailed},
		serve: (*API).approveMachine},
	{method: "POST", path: "/api/v0/runners/pending/{id}/refuse", op: "refuseMachine", level: policy.Permissions, in: inNone,
		idDoc:   "A waiting machine's id (lgn_ and 16 hex digits), from pending in GET /api/v0/runners. Another shape gets 404.",
		tag:     "Machines",
		summary: "Refuse a machine",
		doc:     "Refuse a machine that ran agentbus join: it never becomes a runner, and agentbus join on it says so. Takes an API key, or a Direct agent's turn. No body is read.",
		replies: []reply{{status: 204, doc: "Refused.", empty: true}, badRequest, fail(404, "No machine waits by that id."),
			fail(409, "It was approved or refused already, or waited longer than 15 minutes."), storeFailed},
		serve: (*API).refuseMachine},
	{method: "POST", path: "/api/v0/runners/{id}/remove", op: "removeRunner", level: policy.Permissions, in: inNone,
		idDoc:   "A machine's id (con_ and 16 hex digits), as id in GET /api/v0/runners names it. Any other shape gets 404, a runner's sign-in id (run_...) of a build before 0.7.1 among them.",
		tag:     "Machines",
		summary: "Remove a runner",
		doc: "Remove a machine that is offline: its runner token works no more, so it never takes work again, and it leaves the list. " +
			"Its sessions, jobs and their events stay in the record, but its sessions take no more turns or reviews: a turn or review of one waiting now ends failed, and a new one gets 409, each saying the machine was removed, until the same machine joins again with its data folder. Their applies still go to the folder's machine. A runner.removed event is stored. " +
			"An online runner is refused: stop it on its machine first. To add the machine again, run agentbus join on it. Takes an API key, or a Direct agent's turn. No body is read.",
		replies: []reply{{status: 204, doc: "Removed.", empty: true}, badRequest, fail(404, "No machine by that id."),
			fail(409, "It is online."), storeFailed},
		serve: (*API).removeRunner},
	{method: "PUT", path: "/api/v0/runners/{id}/turns-at-once", op: "setTurnsAtOnce", level: policy.Permissions, in: inNone,
		idDoc:   "A machine's id (con_ and 16 hex digits), as id in GET /api/v0/runners names it. Any other shape gets 404, a runner's sign-in id (run_...) of a build before 0.7.1 among them.",
		tag:     "Machines",
		summary: "Set turns at once",
		doc: "Set how many delegated turns (turns agents started, and replies delivered into sessions agents started) this machine runs at once, 1 to 64, " +
			"or send null to return to its default, which its runner works out (half its CPUs, at least 2 and at most 8) and reports. Nobody has to set it. " +
			"The value is stored once, on the machine's row on control: a runner's beat never changes it, it stays when the machine signs in again with the same data folder, and the runner needs no restart. The next turn it takes holds to it. " +
			"Delegated turns past it wait in the queue, oldest first; none is refused. Turns the person sends are not counted. Takes an API key, or a Direct agent's turn.",
		body:    TurnsAtOnce{},
		replies: []reply{ok(200, RunnerInfo{}, "The runner, with its new capacity."), badRequest, fail(404, "No machine by that id."), storeFailed},
		serve:   (*API).setTurnsAtOnce},
	{method: "GET", path: "/api/v0/folders", op: "listFolders", level: policy.Read, in: inNone,
		at:      atList,
		tag:     "Machines",
		summary: "List folders",
		doc: "The folders the runners hold, each by its reference: a turn names one as folder_ref, with its machine as machine, and runs on that machine. " +
			"Each is a row of its machine's report: the runner on that machine owns its folders, and control keeps no list of its own, in agentbus up as in agentbus server. " +
			"A folder's path stays on the machine that owns it; the answer has only the last part of it. " +
			"A folder the machine's report no longer holds is gone from the list at its next report. A report not confirmed for 3 probe intervals reads stale, and its folders say so in reason. " +
			"Folders tidy themselves, with no route to remove one: a machine leaves out a folder no job used for 30 days (it stays protected there), marks one no longer there as missing, and forgets it after 7 days missing. " +
			"A session's copy is never listed, though a turn may run in one. No body is read.",
		replies: []reply{ok(200, FolderList{}, "The folders."), badRequest, storeFailed},
		serve:   plain((*API).listFolders)},
	{method: "POST", path: "/api/v0/machine-actions", op: "startMachineAction", level: policy.Read, in: inNone, perCall: true,
		at:      atBody,
		tag:     "Machines",
		summary: "Ask a machine to act",
		doc:     machineActionsDoc(),
		body:    MachineActionRequest{},
		replies: []reply{ok(202, MachineAction{}, "The action, queued."), badRequest,
			fail(403, "The token's grant does not hold the kind's class, or a turn token may not reach that machine. Or the asking turn's agent's key, or one above it, has ended: error names it."),
			fail(404, "This service keeps no queue."), fail(409, "idempotency_key already asked for another action, or on another machine."),
			tooMany, fail(503, "The machine named, or every machine, is offline."), storeFailed},
		serve: plain((*API).startMachineAction)},
	{method: "GET", path: "/api/v0/machine-actions/{id}", op: "getMachineAction", level: policy.Read, in: inNone,
		at:      atBody,
		idDoc:   "A machine action's id (job_ and 16 hex digits), from the 202 of POST /api/v0/machine-actions, or of POST /api/v0/workspaces or POST /api/v0/sessions with a typed folder. Another shape gets 404.",
		tag:     "Machines",
		summary: "Get a machine action",
		doc: "One machine action: queued until the machine's runner answers, then done with the kind's result, or refused with why. " +
			"A folder.check from POST /api/v0/workspaces names the workspace it makes in result.workspace from the start. " +
			"A result held in memory only (a folder.list's or folder.make's) is held for 10 minutes; read after that, or after control restarts, the action reads refused, asking to list the folder again: a make read so may have made its folder. " +
			"A turn token may read an action only when its own workspace works in that machine's folders as they are; any other is 404 to it. No body is read.",
		replies: []reply{ok(200, MachineAction{}, "The action."), fail(404, "No such machine action."), storeFailed},
		serve:   (*API).machineAction},
	{method: "GET", path: "/api/v0/folders/{id}/home-files", op: "folderHomeFiles", level: policy.Read, in: inNone,
		at:      atBody,
		idDoc:   "A folder's reference (fld_ and 16 hex digits), from GET /api/v0/folders. Another shape gets 404.",
		tag:     "Machines",
		summary: "List the usual config files",
		doc: "Which of the usual config files are in the home of the folder's machine, for \"Use my config\": a cockpit fills Home files (home_files) with them, and the person saves. " +
			"The machine's runner looks, not the server, and answers each path's name, kind (file or folder) and size only, never its content. " +
			"The paths looked for, in this order: ~/.claude/settings.json, ~/.claude/CLAUDE.md, ~/.claude/skills/, ~/.claude/commands/, ~/.claude/agents/, " +
			"~/.claude.json (its mcpServers part only), ~/.codex/config.toml, ~/.codex/AGENTS.md, ~/.gemini/config/mcp_config.json (agy's MCP servers), " +
			"~/.aws/config, ~/.gitconfig and ~/.ssh/config. A path the home does not hold is left out. " +
			"A vendor sign-in file (claude's .credentials.json, codex's auth.json, agy's token) is never listed or counted, and home_files refuses one. " +
			"Nothing is stored. The reply waits up to 15 seconds for the folder's machine. No body is read.",
		query: []param{{name: "machine", doc: "The folder's machine (con_ and 16 hex digits), from GET /api/v0/folders: needed only when two machines hold a folder of that reference."}},
		replies: []reply{ok(200, HomeFileList{}, "The config files that machine's home holds."), badRequest,
			jobKeyEnded, fail(404, "No runner holds that folder."), fail(409, "The machine's runner could not list its home: error says why."), tooMany,
			fail(503, "The folder's machine is offline."), fail(504, "The folder's machine did not answer within 15 seconds."), storeFailed},
		serve: (*API).homeFiles},

	{method: "GET", path: "/api/v0/approvals", op: "listApprovals", level: policy.Read, in: inItems, res: policy.Session,
		at:      atList,
		tag:     "Approvals",
		summary: "List commands to approve",
		doc: "The commands a person must answer: each one's id, its session and turn, the agent's shell tool, the commands, every entry an always would add to allow (rules: the ask entries they matched, or ones suggested from commands on no list), and when they were recorded. " +
			"The gateway holds a call whose command matches ask, or is on none of the lists under the ask default, and records it here; it holds the call up to 60 seconds for an answer, and with none the call is refused and the turn ends. GET it here, then POST your answer. " +
			"Once answered a command leaves this list; its approval.decided event says how it ended. No token or header value is in the answer. No body is read.",
		query:   []param{{name: "state", doc: `Only "pending" is kept here; decided commands are in the events. Absent or "pending" lists them.`}},
		replies: []reply{ok(200, HeldCalls{}, "The commands to approve, oldest first."), badRequest, storeFailed},
		serve:   plain((*API).listApprovals)},
	{method: "POST", path: "/api/v0/approvals/{id}", op: "decideApproval", level: policy.Permissions, in: inBody, res: policy.Session,
		idDoc:   "A command's id, from GET /api/v0/approvals. Another shape gets 404.",
		tag:     "Approvals",
		summary: "Answer a command",
		doc: "Answer a held command, once, always or refuse. The gateway is holding the model's reply at the command: once releases it so the agent runs these commands in the same turn and writes nothing to the settings; always releases them and also moves each matched entry to allow in the settings, for later turns; refuse refuses the held call. No continuation turn is started for any of them (an allow runs in the turn already held). (allow is the old name for always.) " +
			"An approval.decided event records the answer. Takes an API key, or a Direct agent's turn.",
		body: Decision{},
		replies: []reply{{status: 204, doc: "Answered.", empty: true}, badRequest, fail(404, "No command by that id."),
			fail(409, "That command was answered already, or is being answered now."), storeFailed},
		serve: (*API).decideApproval},
	{method: "GET", path: "/api/v0/events", op: "streamEvents", level: policy.Read, in: inQuery, res: policy.Session,
		at:      atSessionQuery,
		tag:     "Events",
		summary: "Stream events",
		doc: "A live stream of the record's events: every session's, or one session's. A cockpit follows it; an export reads it from the start. " +
			"turn.asked, turn.taken, turn.ended, on.registered and on.removed belong to no session, so one session's stream leaves them out: job_session names theirs. " +
			"With them a client follows GET /api/v0/turns and GET /api/v0/ons without polling either. " +
			"An event of a session is sent to a caller whose policy lets it read that session. One of no session is sent to a caller that may read what it holds: a key's to one that may read the key, a turn's to one that may read its session, a setting's, a secret's or a machine's to one that may list them. The rest is left out, with no notice. A key's lines hold on its open streams from the next event; a stream whose key has ended closes. " +
			"So it follows GET /api/v0/runners with runner.asked, runner.declined, runner.enrolled, runner.gone, runner.back, runner.reported and runner.removed, which belong to no session either.\n\n" + streamDoc,
		query: []param{qStore, qAfter,
			{name: "session", doc: "Only this session's events, plus the drops that name it. Sent twice, empty or not a session id, it is refused (400), whoever asks."}},
		replies: []reply{streamReply("The stream.", eventsExample), badRequest, mismatch, tooMany,
			fail(500, "This connection cannot stream.")},
		serve: plain((*API).stream)},
	{method: "POST", path: "/api/v0/events", op: "writeEvent", level: policy.Write, in: inBody, res: policy.Session,
		at:      atBody,
		tag:     "Events",
		summary: "Write a program event",
		doc:     "A program writes its own event, of a kind x.<program>.<name>, into a session's record.",
		body:    EventRequest{},
		replies: []reply{ok(201, Written{}, "Stored."), badRequest, noSession, storeFailed},
		serve:   plain((*API).writeEvent)},

	{method: "POST", path: "/api/v0/mcp", op: "mcp", level: policy.Read, in: inNone, perCall: true,
		tag:     "Service",
		summary: "Call the API as tools",
		doc: "The operations an agent uses, as tools, over the Model Context Protocol: stateless Streamable HTTP, one JSON-RPC message per POST, answered as JSON. " +
			"A turn's harness is pointed here with the turn's own token, so its agent sees the apps it may call, such as ask_agent, as tools of its own. " +
			"Reading the record (turns, diffs, sessions, saved agents), applying and stopping are the API's own routes, which an agent calls with the call_api tool: one call it names by method, path and body, with its own token. " +
			"A GET runs; any other method is decided by the rules as any tool is, by the names call_api and call_api:<METHOD>. Its reply is cut at 64 KiB, with a note naming, for a GET, the from argument that reads the next part; a write is never called again.\n\n" +
			"tools/list answers the tools the token may call: a turn token's under [agent_api] in the settings. " +
			"The list is discovery only. tools/call sends the operation it names through this API with the same token, so it is refused, limited and answered exactly as that HTTP call is. " +
			"A tool's answer is the operation's JSON; one that failed is an error result that starts with its HTTP status. " +
			"Each operation's tools are in its x-agentbus-tools. No session is kept: a token that has stopped working gets 401.",
		body:    map[string]any{},
		replies: []reply{{status: 200, doc: "The JSON-RPC answer.", raw: true}, {status: 202, doc: "A notification or a response, taken.", empty: true}, badRequest},
		at:      atBody, toolsSwitch: true,
		serve: plain((*API).mcp)},
	{method: "GET", path: "/api/v0/version", op: "getVersion", level: policy.Read, in: inNone,
		at:      atNothing,
		tag:     "Service",
		summary: "Get the version",
		doc:     "Which build of AgentBus this service is: the values agentbus version prints. No body is read.",
		replies: []reply{ok(200, Version{}, "The version."), badRequest},
		serve:   plain((*API).version)},
	{method: "GET", path: "/api/v0/openapi.json", op: "openapi", level: policy.Read, in: inNone,
		tag:     "Service",
		summary: "Get this description",
		doc:     "This description. The runner protocol's is at /api/v0/runner/openapi.json.",
		replies: []reply{ok(200, map[string]any{}, "This document.")},
		public:  true},
	{method: "POST", path: SignInPath, op: "signIn", level: policy.Permissions, in: inNone,
		tag:     "Service",
		summary: "Sign in with a code",
		doc: "Trade a one-time sign-in code for an API key: how the cockpit that agentbus up serves signs in. " +
			"agentbus up prints http://127.0.0.1:<port>/?t=<code> when it starts, and agentbus open prints and opens a new one for the running service, through its socket in the data folder; the page sends the code here once. " +
			"A code works once, for 10 minutes. Takes no token. " +
			"The reply is a new API key of the cockpit's own, the same kind as every other: it is named after the browser and the day, such as cockpit, Chrome, Dec 9 (the browser is one word of a fixed list, read from the User-Agent's product tokens; cockpit, Dec 9 when none is known). GET /api/v0/keys lists it and DELETE /api/v0/keys/{id} revokes it. Past 10 of the sign-in's keys, the one used longest ago is revoked. " +
			"Only this service's own address may call it: a request whose Origin is another address, or that the browser marks cross-site, is refused with 403, " +
			"the reply never carries Access-Control-Allow-Origin, and no preflight for it is answered. The body must be application/json.",
		body: SignInRequest{},
		replies: []reply{ok(200, SignedIn{}, "An API key."), badRequest,
			fail(http.StatusUnauthorized, "The code is wrong, used or expired."),
			fail(http.StatusUnsupportedMediaType, "The body is not application/json."),
			fail(http.StatusServiceUnavailable, "Sign-in is not available here, or the cockpit's key could not be made.")},
		public: true},
	{method: "POST", path: SignInCodesPath, op: "newSignInCode", level: policy.Permissions, in: inNone,
		tag:     "Service",
		summary: "Make a sign-in code",
		doc: "Make a new one-time sign-in code for the cockpit, with no restart: what agentbus open calls. " +
			"The link is http://<this service's address>/?t=<code>; it works once, for 10 minutes, through POST /api/v0/signin. " +
			"The key it trades for acts with the key that makes the code. Takes an API key, or a Direct agent's turn. agentbus open does not call this: it asks the service through its socket in the data folder, which only the person's OS user can open, with a proof read from the data folder that no Copy or Sandbox turn can read, and which needs no key, so the person gets back in with every key revoked. A Copy or Sandbox turn's token gets 403, since the code trades for an API key; a Direct turn may make one, as it may make a key. Each code made is recorded as a signin.code_made event, never the code. No body is read.",
		replies: []reply{ok(200, SignInCode{}, "The new code."), badRequest},
		serve:   plain((*API).newSignInCode)},
}, packageRoutes, commandRoutes, updateRoutes, runnerRoutes, settingsRoutes, subscriptionRoutes, keyRoutes(), secretRoutes, integrationRoutes, integrationHTTPRoutes, apiKeyRoutes, []route{modelsRoute})

// wholePaths are the routes' paths that hold no parameter.
var wholePaths = map[string]bool{}

func init() {
	for i := range routes {
		if p := routes[i].path; !strings.Contains(p, "{") {
			wholePaths[p] = true
		}
	}
}

// match reports whether p is rt's path, the id in it, and the values of its
// other parameters, by name.
//
// A path some route names whole (/api/v0/keys/me) is that route's alone: no
// route's {id} takes it, for any method.
func (rt *route) match(p string) (id string, vals map[string]string, ok bool) {
	if p != rt.path && wholePaths[p] {
		return "", nil, false
	}
	want, got := strings.Split(rt.path, "/"), strings.Split(p, "/")
	if last := len(want) - 1; want[last] == "{path}" && len(got) > len(want) {
		// {path}, last: one or more parts, kept whole (an integration's
		// pass-through, integrations.go).
		got = append(got[:last], strings.Join(got[last:], "/"))
	}
	if len(want) != len(got) {
		return "", nil, false
	}
	for i, w := range want {
		switch {
		case w == "{id}":
			if !sessionID.MatchString(got[i]) {
				return "", nil, false
			}
			id = got[i]
		case w == "{kind}" || w == "{name}":
			// A package's kind (packages.go), or the two parts of a secret's
			// name (secrets.go).
			if !secretPart.MatchString(got[i]) {
				return "", nil, false
			}
			if vals == nil {
				vals = map[string]string{}
			}
			vals[strings.Trim(w, "{}")] = got[i]
		case w == "{path}":
			if got[i] == "" {
				return "", nil, false
			}
			if vals == nil {
				vals = map[string]string{}
			}
			vals["path"] = got[i]
		case w == "{call}" || w == "{n}" || w == "{message}":
			if (w != "{n}" && !sessionID.MatchString(got[i])) || (w == "{n}" && !pieceNumber.MatchString(got[i])) {
				return "", nil, false
			}
			if vals == nil {
				vals = map[string]string{}
			}
			vals[strings.Trim(w, "{}")] = got[i]
		case w != got[i]:
			return "", nil, false
		}
	}
	return id, vals, true
}

// withValues hands a route's parameters to its handler, as r.PathValue.
func withValues(r *http.Request, vals map[string]string) {
	for k, v := range vals {
		r.SetPathValue(k, v)
	}
}

// route serves a request that has passed the Host, CORS and token checks, with
// the grant its token carries. Every request is checked against its grant at
// one door (allow, tokens.go) before the handler runs.
func (a *API) route(w http.ResponseWriter, r *http.Request, g run.Grant) {
	var allow []string
	for i := range routes {
		rt := &routes[i]
		if rt.public || rt.self {
			continue
		}
		id, vals, ok := rt.match(r.URL.Path)
		if !ok {
			continue
		}
		if rt.method == r.Method {
			withValues(r, vals)
			if r, ok = a.allow(w, r, rt, id, g); !ok {
				return
			}
			if a.beforeServe != nil {
				a.beforeServe(r)
			}
			rt.serve(a, w, r, id)
			return
		}
		allow = append(allow, rt.method)
	}
	if allow != nil {
		notAllowed(w, strings.Join(allow, ", "))
		return
	}
	writeError(w, http.StatusNotFound, "no such API path")
}

// self serves a request on a route that checks its own token (route.self),
// and says whether it did.
func (a *API) self(w http.ResponseWriter, r *http.Request) bool {
	for i := range routes {
		rt := &routes[i]
		if !rt.self || rt.method != r.Method {
			continue
		}
		if id, vals, ok := rt.match(r.URL.Path); ok {
			withValues(r, vals)
			rt.serve(a, w, r, id)
			return true
		}
	}
	return false
}

// Methods is every HTTP method the client API's routes take, in the order
// the route table first names them.
func Methods() []string {
	var out []string
	for i := range routes {
		if !slices.Contains(out, routes[i].method) {
			out = append(out, routes[i].method)
		}
	}
	return out
}

// plannedRefused is the sentence of createAgent's doc that names the planned
// harnesses, from the registry's list, or "" while none is planned.
func plannedRefused() string {
	if harness.PlannedList() == "" {
		return ""
	}
	return " A harness that is only planned (" + harness.PlannedList() + ") is refused: not available yet."
}

// packageRoutes are /api/v0/packages: list, read and check. The packages
// served are the built-ins this binary carries; adding one is
// POST /api/v0/agents with from.
var packageRoutes = []route{
	{method: "GET", path: "/api/v0/packages", op: "listPackages", level: policy.Read, in: inNone,
		tag:     "Packages",
		summary: "List packages",
		doc: "The packages control serves, by kind and then name: facts only, with the first line of each description as summary, and needs, what it needs to work: a secret, something a runner must have, each with how to get it and whether it is met now, and for an agent the policy lines its role needs. They can be read before anything is added, and an unmet one stops no add. The whole package is read from GET /api/v0/packages/{kind}/{id}.\n\n" +
			"Today these are the built-ins: the packages of the public registry repository, StaysUp/agentbus-registry, bundled into this release. " +
			"A folder of that repository holds one kind, one file per package: agents/ holds the agent packages, and agents/founder.yaml is the agent package founder. " +
			"A build from source that was not packed (tools/pack-registry.sh) carries none of the registry's. " +
			"Every build lists the four policy presets the framework carries itself, kind policy, source framework: read_only, builder, poster and organiser. " +
			"A policy the registry packs under a preset's name replaces it, whole, with source builtin. " +
			"Nothing reads a policy package yet: a key takes its policy in the call that makes it. " +
			"A package of kind program is refused by its check, so none is listed.",
		query:     []param{{name: "kind", doc: "Only packages of this kind: agent, integration, policy or program. Another word is 400."}},
		replies:   []reply{ok(200, PackageList{}, "The packages."), badRequest},
		at:        atNothing,
		wrappable: true,
		serve:     plain((*API).listPackages)},
	{method: "GET", path: "/api/v0/packages/{kind}/{id}", op: "getPackage", level: policy.Read, in: inNone,
		idDoc:   "The package's name, such as founder.",
		tag:     "Packages",
		summary: "Get a package",
		doc: "One package, whole: its header, its inputs, its needs as the file has them (the list says which are met) and its spec, the body of its kind's create request with $inputs.<name> where an input's value goes. " +
			"kind is the singular word, agent, while the registry repository's folder is plural: agents/founder.yaml is GET /api/v0/packages/agent/founder.",
		replies: []reply{ok(200, packages.Package{}, "The package."), badRequest, fail(404, "No such package.")},
		at:      atNothing,
		serve:   (*API).getPackage},
	{method: "POST", path: "/api/v0/packages/check", op: "checkPackage", level: policy.Read, in: inNone,
		tag:     "Packages",
		summary: "Check a package",
		doc: "Check a package, sent as the body in YAML or JSON, as a file of the registry repository holds it. Nothing is stored. " +
			"It is the one check: the same code checks the built-ins this binary carries, the registry repository's pull requests (agentbus packages check), and every package read. " +
			"The reply says whether it is valid and, when it is not, the field and why: one refusal, the first found. " +
			"It refuses any field that could hold a secret (by its name, such as api_key or token, or a value shaped like a key), a value that holds $inputs other than as the whole value $inputs.<name>, an input no field uses, and the kind program, which this release does not add yet; harness is no kind. " +
			"An agent's spec is checked as POST /api/v0/agents checks its body, with each input's default, first enum value or a fitting sample in its place. " +
			"An agent package may have needs, with policy only: the lines its role needs, checked as the policy of POST /api/v0/keys is, with no $inputs. Another field there, such as a harness or a server it depends on, is refused: this release matches no runner to them. " +
			"A policy's spec (allow, forbid) is checked by its shape: each line has an action, and optionally on and except; on, present, and each object of except must be written Type::name, never empty; " +
			"an input stands only in on, each one required or with a default, and its default and every enum value an object; no field takes a decimal. A line that names an action, a type or an object AgentBus does not know is kept: warnings names it, and it matches nothing.",
		body:    packages.Package{},
		replies: []reply{ok(200, PackageChecked{}, "Checked: valid, or the field and why."), badRequest, fail(413, "The body is over 64 KiB."), storeFailed},
		at:      atNothing,
		serve:   plain((*API).checkPackage)},
}
