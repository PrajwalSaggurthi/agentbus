// Package event defines the vendor-neutral events the framework emits.
//
// Every vendor's traffic becomes the same shape. A program reads these and never
// learns which vendor or which harness produced them.
package event

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/staysup/agentbus/applied"
	"github.com/staysup/agentbus/ids"
)

// Kind names what happened.
type Kind string

const (
	TurnStarted    Kind = "turn.started"
	ModelRequested Kind = "model.requested"
	ModelResponded Kind = "model.responded"
	ToolRequested  Kind = "tool.requested"
	ToolCompleted  Kind = "tool.completed"
	TurnCompleted  Kind = "turn.completed"

	// EventsDropped says that events were lost because the output did not keep
	// up. Dropped holds how many, and Sessions every session that lost one.
	EventsDropped Kind = "events.dropped"

	// SessionRegistered: written by older versions, when a launcher or a run
	// registered the session with its agent and folder. Nothing writes it now;
	// old stores keep theirs and readers still accept them.
	SessionRegistered Kind = "session.registered"
	// RunStarted and RunEnded: a run's child started or exited. Hold
	// names that child, so each run.started has its own run.ended.
	RunStarted Kind = "run.started"
	RunEnded   Kind = "run.ended"

	// SchemaUnexpected: the vendor sent a shape the adapter does not know, such
	// as a new block type or usage field. Unexpected says what, as names only.
	SchemaUnexpected Kind = "schema.unexpected"

	// ReplayFailed: a model request of a replayed turn could not be given the
	// earlier turn's history, so the gateway refused it rather than send it
	// without that history. Error says why.
	ReplayFailed Kind = "replay.failed"

	// HistoryShortened: own replay shortened the history it puts in front of
	// a turn, to keep it within the history budget. History says the step.
	// HistoryCompacted: the gateway's verdict on one main-thread call, that
	// its harness had compacted it; it went on as sent. Own replay reads it
	// in a turn that carries a history; in a turn with none it applies the
	// same test to the stored request (replay's compacted).
	HistoryShortened Kind = "history.shortened"
	HistoryCompacted Kind = "history.compacted"
	// HistoryMissing: a turn started without part of its session's past,
	// because the record lacks it. Missing names the turns; Text says why.
	HistoryMissing Kind = "history.missing"
	// NoteHeld: own replay sent a main-thread request without the turn's
	// notes, because with them it would break the vendor's order rules.
	// Error says why; the notes wait for the next call.
	NoteHeld Kind = "note.held"

	// ToolRefused: the gateway refused a tool call of a run's turn, because
	// its command matched a forbid entry of permissions.toml, or because an
	// AgentBus tool replaces the tool, or the tool in that mode, on any turn
	// with AgentBus tools whatever its mode (harness.Info.Replacements). The
	// agent did not run it. Rule names the entry or the replacement.
	ToolRefused Kind = "tool.refused"
	// WallRefused: a turn's wall refused a write (macOS only for now).
	WallRefused Kind = "wall.refused"
	// RecordLeftOut: an event of a turn too big for control's record took
	// its place there (LeftOut names it).
	RecordLeftOut Kind = "record.left_out"

	// ApprovalRequested: a call of a run's turn is held for a person (or, where
	// it cannot be held, refused) because an ask entry or no rule matched it.
	// Approval is its id, Commands the held commands, Rules what an "always"
	// adds to allow (never a wildcard); Rule is the first entry and Text the
	// commands one per line. Control lists the
	// pending ones from the record (a requested with no approval.decided), so a
	// refusal on a separate runner is still answered on control.
	ApprovalRequested Kind = "approval.requested"
	// ApprovalDecided: a recorded ask command was allowed or refused, written by
	// control when a person answers. Approval ties it to its approval.requested.
	// Text says how it ended and who answered.
	ApprovalDecided Kind = "approval.decided"

	// SessionCreated: a session was created in a workspace (POST
	// /api/v0/sessions), before any turn of it. Session is its id, Workspace
	// the workspace its turns run in, and Title its name when one was given. A
	// session groups turns; it owns only a title and its archived view, never a
	// folder or a mode -- those are the workspace's. A session may have no turn
	// yet: created and then left, which is harmless.
	SessionCreated Kind = "session.created"
	// SessionRenamed: the person, or a turn of the session's request tree,
	// gave the session a name (PATCH /api/v0/sessions/{id}). Title is the new
	// name and OldTitle the one it replaced. The latest names the session.
	SessionRenamed Kind = "session.renamed"
	// SessionAgent: the session got its agent, the one saved agent that
	// answers every turn in it. AgentID names it. Stored once per session,
	// keyed on the event id sa_<session>: by the session's first turn that
	// names an agent, or, for a session from before 0.6.14, by the upgrade,
	// from its latest turn. The first one stored decides.
	SessionAgent Kind = "session.agent"

	// SessionArchived: the session was archived or un-archived. Archived is
	// true to archive it, false to bring it back; the latest decides. An
	// archive with Why (person or retention) is the decision by which every
	// runner that holds the session's home or its workspace's copy removes
	// them (jobs/lifecycle.go); each says so in a files.removed. One with no
	// Why was stored before 0.7.2, when an archive was only a view, and
	// removes nothing. Stored like a rename, so it works on a session that
	// has no workspace row yet (its first turn still queued).
	SessionArchived Kind = "session.archived"
	// FilesRemoved: one machine dealt with an archive or an agent's removal:
	// Removed says what it removed there, and by which event. A session's
	// joins the session's stream and is no activity of it; an agent's names
	// no session.
	FilesRemoved Kind = "files.removed"

	// SessionStatusChanged: retired before it was published, with the session
	// status of 0.6.14's development builds. A session stores no state: it
	// shows its latest turn's (his rule, 0.6.14). Records those builds made
	// keep these events; every read ignores them (no activity, no turn's
	// event, no state), and a runner may not send one (jobs.RunnerKinds).
	SessionStatusChanged Kind = "session.status_changed"

	// ToolsListed: control served a turn's tool list (the tool server's
	// tools/list, [agent_api] tools), once per turn. Server is the start of
	// the tool server's name, agentbus (harness.ToolServer: the turn's own
	// name adds _ and 8 hex digits), Tools the tools it served, and
	// ToolsHidden the harness's own tools the turn does not get, with why.
	// Names only, never a value.
	ToolsListed Kind = "tools.listed"

	// ToolServed: control's tool server answered one tool call of a turn.
	// ToolName names the tool, ToolError says whether it answered with an
	// error, and Status is the HTTP status a call tool's call (call_api)
	// got, when it got one. The tool server's own word, for every
	// harness: a vendor's tool.completed may carry no error flag. No input
	// or output.
	ToolServed Kind = "tool.served"

	// ContextAdded: what the run engine gave a turn besides the person's
	// words, stored once, just before its agent starts. Added holds each
	// piece: its kind, size and text. Settings and folder content, never a
	// secret.
	ContextAdded Kind = "context.added"

	// NetworkRefused: a closed-off agent asked to reach a host the policy
	// does not allow ([network] of permissions.toml), and the runner's proxy
	// refused it. Host is what it asked for; Error says why.
	NetworkRefused Kind = "network.refused"

	// CallRefused: a gateway with a credential of control's refused a
	// turn's call to its vendor: not a call the vendor's adapter records
	// (method, path or query), or a reply in a format it does not read. Call
	// says which; Error says why. VendorCalled: a call of the harness's own
	// besides its model calls, which the adapter names (adapter.Call
	// Service), recorded by Call and Status, its body unread.
	CallRefused  Kind = "call.refused"
	VendorCalled Kind = "vendor.called"

	// The person's shell command in a session's copy, with no model call:
	// the "!" of 0.4 (POST /api/v0/sessions/{id}/commands). Retired in 0.5,
	// where a "!" is a message to the session's agent, which runs it with its
	// own shell tool. Nothing writes these any more; they stay known so a
	// record from before reads as it is. Command.ID ties them.
	CommandQueued  Kind = "command.queued"
	CommandStarted Kind = "command.started"
	CommandRan     Kind = "command.ran"
	CommandFailed  Kind = "command.failed"

	// Control's own operations, in no session: a subscription connected or
	// failed to (Harness, and Error says why), a runner enrolled, stopped
	// answering or was removed (Runner), and a settings file changed (File). Never a value.
	SubscriptionConnected Kind = "subscription.connected"
	SubscriptionFailed    Kind = "subscription.failed"
	RunnerEnrolled        Kind = "runner.enrolled"
	RunnerGone            Kind = "runner.gone"
	RunnerReported        Kind = "runner.reported"
	RunnerRemoved         Kind = "runner.removed"
	// RunnerAsked and RunnerDeclined: a machine asked to join (agentbus
	// join), and that request ended unapproved (Join, with its reason);
	// approved, it is runner.enrolled. RunnerBack: a runner that was gone
	// asks for work again (Runner). All three are written by control from
	// its queue, as turn.asked is (jobs/due.go).
	RunnerAsked     Kind = "runner.asked"
	RunnerDeclined  Kind = "runner.declined"
	RunnerBack      Kind = "runner.back"
	SettingsChanged Kind = "settings.changed"
	// SignInCodeMade: a one-time sign-in code was made through the API
	// (agentbus open). Never the code.
	SignInCodeMade Kind = "signin.code_made"
	// KeyCreated and KeyRevoked: an API key was made or revoked (KeyID,
	// KeyName). Never its value or its hash.
	KeyCreated Kind = "key.created"
	KeyRevoked Kind = "key.revoked"
	// SecretSet and SecretRemoved: a secret was set in, or removed from,
	// control's secret store (Secret, SecretSource, SecretVersion, By).
	// Never its value.
	SecretSet     Kind = "secret.set"
	SecretRemoved Kind = "secret.removed"

	// IntegrationAdded and IntegrationRemoved: an integration (a block an
	// agent reaches another service through, at the tools edge) was added
	// to or removed from control (Integration, Package, By).
	// IntegrationRequested and IntegrationCompleted: one call of a turn
	// through an integration, recorded before it leaves and once it is
	// answered (Integration, ToolName, ToolID, IntegrationKind, Secret,
	// Status, LatencyMS, IntegrationBytes, Error; of git, Repository and
	// IntegrationSent too). Names only: never a
	// header, an input, an answer or a value of the secret.
	IntegrationAdded     Kind = "integration.added"
	IntegrationRemoved   Kind = "integration.removed"
	IntegrationRequested Kind = "integration.requested"
	IntegrationCompleted Kind = "integration.completed"

	// TurnChanged: control's record of what a turn changed in its copy,
	// stored when control accepts the turn job's finish. A Direct turn (in
	// the person's folder as it is) has none. Changes holds the changed files and the diffs. The list can be
	// cut: truncated says it is not complete.
	// TurnApplied: an apply of a session's turns to the person's folder
	// ended. Applied says which turns, who asked, how it ended and the files.
	// Pre-workspace records keep theirs; the workspace reader reads them as the
	// apply history of the turn's workspace. Nothing writes it now.
	TurnChanged Kind = "turn.changed"
	TurnApplied Kind = "turn.applied"

	// WorkspaceCreated, WorkspaceApplied and WorkspaceDiscarded are a
	// workspace's own events. A workspace is where turns run: it owns the
	// folder, the machine, the sandbox mode (copy + wall, or the real folder),
	// its checkpoints, Apply and Discard. One workspace backs one session.
	//
	// WorkspaceCreated is written by control when a workspace is created,
	// before any turn job of it is queued. Workspace is its id, FolderRef (and
	// Folder on a local agentbus up) the folder, Machine the connector, and
	// Sandbox the mode (always present: true for a copy behind a wall, false
	// for the person's real folder). It is the single source of the
	// workspace's folder, machine and mode. Stored once per workspace
	// (AppendOnce with event id wc_<workspace>).
	//
	// WorkspaceApplied is written when an apply job of the workspace ends on
	// the folder's machine. Workspace, Session and Turn name it; Applied holds
	// the turns carried, the from/to changesets, the result, the files and who
	// asked. Old turn.applied events are read by the same reader for
	// pre-workspace turns.
	//
	// WorkspaceDiscarded is written when the unapplied changes of a sandbox
	// workspace are dropped. Workspace and Session name it; Discarded holds the
	// changeset it was reset to (or "base" when never applied), the turns whose
	// file changes were dropped, and who asked. The conversation stays.
	//
	// WorkspaceUpdated is written when an update job of the workspace ends: the
	// person's folder as it is now is merged into the copy, so the session's
	// work sits on top of it and the next Apply writes only that work. Workspace
	// and Session name it; Updated holds the result (updated or conflict), the
	// new baseline (from, the folder's current state) and target (to, the merge)
	// changesets on a clean update, the folded turns, the conflicting files on a
	// conflict, and who asked.
	WorkspaceCreated   Kind = "workspace.created"
	WorkspaceApplied   Kind = "workspace.applied"
	WorkspaceDiscarded Kind = "workspace.discarded"
	WorkspaceUpdated   Kind = "workspace.updated"
	// WorkspaceClosed records removal of a sandbox copy. The next turn rebuilds
	// from the folder; the record and conversation stay.
	WorkspaceClosed Kind = "workspace.closed"
	// WorkspaceFailed records a discard, update or close of a sandbox
	// workspace that ended without doing its work: the runner refused it, or
	// was lost while it ran, or was removed before it took it. failed says
	// which action and why. It takes the id the action's success would have
	// taken (workspace.discarded, workspace.updated or workspace.closed), so
	// one request has one outcome event in the record, whichever it is. An
	// apply records its own refusals in workspace.applied.
	WorkspaceFailed Kind = "workspace.failed"
	// WorkspaceKept records a put-away that kept the copy: when it came due,
	// the workspace was not quiet or not settled. put_away says why.
	WorkspaceKept Kind = "workspace.kept"
	// WorkspaceSnapshot is the applied state of a workspace whose record was
	// written before 0.6.6, when its outcome events did not yet carry it all
	// (a turn's changeset, an apply's to, an update's head and checkpoints):
	// written once, at control's start, from the job rows of that time, by
	// releases 0.6.6 to 0.7.0. Nothing writes it now. A reader folds the
	// workspace's applied state from it on.
	WorkspaceSnapshot Kind = "workspace.snapshot"

	// FolderRegistered is control's record that a folder a person typed was
	// checked and registered on its machine's runner (queue.KindFolder), so a
	// folder becoming known to control is in the record and not only in the
	// folder registry. FolderRef is its reference and Machine the connector
	// that holds it. The path is not carried: it is kept off control's disk
	// (queue/folder.go). No session. Stored once per folder reference and
	// machine, as the folder is first registered.
	FolderRegistered Kind = "folder.registered"

	// TurnEnded: control's record that a turn job ended, written for every
	// ended turn job whatever its outcome (finished, failed, stopped,
	// cancelled or its runner lost), once per turn job. It is the signal a
	// reactor reads to learn a turn ended -- from the record, not from the
	// scheduler's job table (C0). state is how it ended; error says why.
	// It is keyed on the turn and carries NO session: a reactor trigger, not
	// part of a session's event stream, so a turn refused before it ran cannot
	// conjure a phantom session or shift a real one's snapshot.
	// The changes and the reply are elsewhere (turn.changed, the job result).
	TurnEnded Kind = "turn.ended"

	// TurnAsked: control's record that a turn appeared in GET /api/v0/turns,
	// before its turn.started. It names the turn, and its session in JobSession, for
	// the reason TurnEnded does. Written by jobs/due.go.
	TurnAsked Kind = "turn.asked"

	// TurnTaken: control's record that a runner started on a turn, the moment
	// GET /api/v0/turns reads it working. Its copy is made after it, so its
	// turn.started can come much later. No session, as TurnAsked. Written by
	// jobs/due.go.
	TurnTaken Kind = "turn.taken"

	// OnRegistered and OnRemoved: control's record that an on that delivers
	// a result was made, and that it ended, with why. On holds it, and
	// JobSession the session it delivers to. Written by jobs/due.go.
	OnRegistered Kind = "on.registered"
	OnRemoved    Kind = "on.removed"

	// CommandEnded: control's record that a command an agent handed to
	// AgentBus (POST /api/v0/commands, the run_command tool) ended, whatever
	// its outcome, once per command. Command holds its id, line, exit code,
	// the end of its output and how long it ran; State is how it ended and
	// Error why. Turn is the command's id (c_...), the key its delivery on
	// watches, and Origin the turn that asked for it. Like turn.ended it is a
	// reactor trigger and carries no session.
	CommandEnded Kind = "command.ended"

	// DeliveryRefused: control's record that an on did not deliver a result,
	// once per on and result, such as a delivery past a cap on asked work.
	// Session is the session it would have gone to, Origin (kind result) the
	// work whose result it was, and Error why.
	DeliveryRefused Kind = "delivery.refused"

	// ChangesPreviewed: what applying a workspace's changes to the person's
	// folder would do now, the dry run's result, stored so GET
	// /workspaces/{id}/changes serves it from the record (one source) and pages
	// it. Previewed holds it. It is keyed by its workspace (its session field is
	// empty). Stored when a preview runs; reused until the workspace changes.
	ChangesPreviewed Kind = "changes.previewed"

	// PlanUsage: how much of a subscription's plan is used in one of its
	// windows, as the vendor said in a model reply's headers (gateway/plan.go).
	// Plan holds the reading. Stored when the reading changes, and again
	// at most every few minutes while it holds. It goes with the call's
	// record: none of a session on a call control's relay credentialed, the
	// call's session and turn on a call on the tool's own login, which the
	// runner records.
	PlanUsage Kind = "plan.usage"
)

// KindInfo says what one framework kind means and which fields it always
// carries, beyond those every stored event carries. The API's description is
// built from Kinds, so a kind added here is documented with no other edit.
type KindInfo struct {
	Kind  Kind
	Doc   string
	Needs []string // JSON field names
}

// Kinds lists every framework kind. A program's own kind, x.<program>.<name>,
// is not one of them. A test checks that every Kind constant is listed.
var Kinds = []KindInfo{
	{WorkspaceClosed, "A sandbox workspace's copy was removed, by POST /api/v0/workspaces/{id}/close or by AgentBus putting it away. The record and turns stay. The next turn rebuilds from the folder. Resets all apply and update baselines of the removed copy. Stored once per close. put_away is present when AgentBus put the copy away by itself: the on and the event that queued it, when it was queued and when it came due. removed is present when an archive removed the copy: its why and its event.", []string{"workspace"}},
	{WorkspaceFailed, "A discard, update or close of a sandbox workspace ended without doing its work (POST /api/v0/workspaces/{id}/discard, /update or /close): workspace names it, and failed holds the action (discard, update or close), why it failed (error), and who asked. The action may be sent again. It has the id the action's success event would have had, the event the route's 202 named, so one request has one outcome. A refused apply is not one: workspace.applied records it, with result refused and the files. Stored once per action. Show it as an error.", []string{"workspace", "failed"}},
	{WorkspaceKept, "AgentBus came to put a sandbox workspace's copy away and kept it: workspace names it, and put_away holds the on and the event that queued the put-away, when it was queued, when it came due, and why it kept the copy (putting copies away was turned off, a put-away for a later event decides instead, other work waiting or running, the workspace used since, work not applied or discarded, no copy, or the record could not be read). Nothing was removed. Stored once per put-away.", []string{"workspace", "put_away"}},
	{TurnStarted, "A person's message started a turn. Stored once per turn id; text holds their words; agent and folder name the run's agent and folder, empty when no run started the session (a record from before 0.6.10 only). A turn started by POST /api/v0/turns has its turn.started stored by the API, with the prompt as sent, before its agent starts. Since 0.6.10 only a run starts a turn: a model call never writes a turn.started.", nil},
	{ModelRequested, "The harness sent a request to the model: model and tools_offered. A request that offers no tools is a side call, and so is one of a run turn that offers tools under another system prompt (or conversation key) than the turn's line, set by its first request that offers tools and carries the person's message: side is set on every event of its exchange.", nil},
	{ModelResponded, "The model replied: status, text, stop_reason, usage, latency_ms, cost_usd, or error.", nil},
	{ToolRequested, "The model asked for a tool: tool_id, tool_name, tool_input.", []string{"tool_id"}},
	{ToolCompleted, "A tool's result reached the model: tool_id, tool_output, tool_error. Match it to its call by tool_id, never by turn.", []string{"tool_id"}},
	{TurnCompleted, "The turn ended, from the model's stop reason: outcome and stop_reason. A side call (side) never writes one. " +
		"A record from before 0.6.10 can hold turns a model call started with no run, from traffic pointed at the gateway by hand: their turn id is a hash of the conversation, " +
		"and one with no turn.completed reads running. Since 0.6.10 every turn is a run's.", []string{"outcome"}},
	{EventsDropped, "Events were lost because the output did not keep up: dropped, and sessions or all_sessions.", []string{"dropped"}},
	{SessionRegistered, "Older stores only: a launcher or a run registered the session, with agent and folder. Nothing writes it now.", []string{"session"}},
	{RunStarted, "A run's child is starting: hold names it; agent and folder say what and where; turn is the turn it runs. Stored just before the child starts.", []string{"session", "hold"}},
	{RunEnded, "A run's turn ended: its child exited, or could not start. hold, exit_code, resume_id, turn, state (finished, failed or stopped), error when it failed (the agent's own error line from its stderr, or plain words in its place for a failure its harness knows, else its exit code, or why it could not start), stopped when the person stopped the turn, lingered when its child ran on past its harness's end of the turn and was ended, error_tail (the last lines the agent wrote to stderr, when it exited with an error), unsettled when the gateway could not confirm all of the turn's calls were stored, and resources (the CPU time and peak memory of the agent's own processes, from its runner, once its agent exited). Also stored at start, with unsettled and state failed, for a child the previous service left running, and by control for a turn whose runner stopped answering.", []string{"session"}},
	{SchemaUnexpected, "The vendor sent a shape the adapter does not know, or a usage field whose value it cannot read: unexpected, as names only. Show it as a quiet warning.", []string{"unexpected"}},
	{ReplayFailed, "A model request of a replayed turn (a turn.started with replay_from) could not be given the earlier turn's history: error says why, such as the harness's request layout not being one the gateway knows. The gateway refused that request with 400 and did not send it to the vendor, so the turn fails rather than continue without its history. Show it as an error.", []string{"error"}},
	{HistoryShortened, "Own replay shortened the history it put in front of the turn, to keep it within the history budget (the policy's context.history_budget, a share of the model's window, 0.4 by default). history holds the step: from (the earlier turn whose history it is), model, window_tokens, budget_tokens, before_tokens and after_tokens (rough counts, AgentBus's own, not the vendor's), results_shortened and inputs_shortened (long tool results and tool-call inputs made a stub that says where the full text is), turns_summarised (the oldest turns folded into AgentBus's summary), turns_left_out (the oldest logs left out of the summary for one line, so it stays bounded), newest_shortened (the newest earlier turn was shortened too: the budget wins over keeping it whole) and turns_whole (the newer turns left whole). On Claude, the signed thinking blocks of the messages after the first one the step changed are left out of the history, because Claude checks each against what came before it. Stored on the turn's first main request, once per step (again if the service restarted inside the turn). Each step is frozen: later turns carry the shortened history byte for byte, so the prompt cache keeps working. The record keeps every byte of every call; the turn's stored requests are what the model saw. Show it as a quiet line.", []string{"history"}},
	{HistoryCompacted, "The gateway's verdict on one model call of a turn's main thread: its harness had compacted its context, so the request was not in the layout a fresh process sends (the turn's prompt where a fresh process puts it). It went on as the harness sent it (codex's under the session's thread id). Stored on each such call, with its exchange, in any turn, replayed or not. Own replay builds the next turn from the record, from the turn's last call before it, never from the harness's summary. In a replayed turn this event is what says a call was compacted; in a turn with no earlier history, whose stored requests are the agent's own, own replay applies the same layout test to the stored request, so a record from before 0.6.7 reads the same.", []string{"exchange"}},
	{HistoryMissing, "A turn started without the whole history of its session, because the record lacks part of it: missing names the earlier turns whose history could not be rebuilt, and text says why in plain words (such as a turn the record may be missing events of, as when a runner gave part of its record up and control closed the turn unsettled). The turn got the earlier turns as text in its prompt instead, and that text says the same. Stored at the turn's start, after turn.started. Show it as a line the person sees.", []string{"session"}},
	{NoteHeld, "Own replay sent this model call without the turn's waiting notes, because with them the request would break the vendor's order rules (such as a user message after a role-system message in a Claude request): error says why. The call went on as the harness sent it, and the notes wait for the turn's next call. Show it as a quiet warning.", []string{"exchange"}},
	{ToolRefused, "The gateway refused a tool call before the agent could run it, because its command matched a forbid entry of permissions.toml, or because an AgentBus tool replaces the harness's tool, or the tool in that mode (on any turn with AgentBus tools, Sandbox, Copy or Direct): tool_id, tool_name, tool_input, rule (the entry, or the replacement such as Bash run_in_background=true -> run_command), and text (what the model is told in place of the output). The call's tool.requested is still stored, and its tool.completed carries that text. Show it as a warning.", []string{"tool_id", "rule"}},
	{ApprovalRequested, "A call of a turn matched an ask entry of the settings (or is a command on no list, or a tool with no rule), and the gateway recorded it for a person: approval (its id), tool_id, tool_name, rule (the first entry an always would add), commands (every held command in the reply) and rules (what an always adds to allow: the named ask entries they matched, an entry suggested from the command, or tool:<name> for a tool; never a wildcard); text lists the commands one per line. Where it can, the gateway holds the call until a person answers or the hold times out; otherwise the call is refused at once and the record keeps the request. Control derives the pending list from the record, a requested with no approval.decided for the same approval id, so it works when the gateway runs on a separate runner. GET /api/v0/approvals lists it and POST /api/v0/approvals/{id} answers it: once lets a held call run; always also adds the rules to allow and takes them out of ask; refuse refuses a held call. No new turn is started. Show it as a prompt to allow or refuse.", []string{"approval", "tool_id", "commands", "rules"}},
	{ApprovalDecided, "A recorded ask command was answered, written by control when a person answers: approval ties it to its approval.requested, rule is the first ask entry, and text says how it ended (allowed or refused) and who answered. Show it beside the request.", []string{"approval"}},
	{ToolsListed, "Control served the turn's tool list: its agent's tool server (POST /api/v0/mcp, [agent_api] tools in permissions.toml) answered tools/list for the turn's token. Stored once per turn, at the first tools/list, however often the agent asks. server is the tool server's name, as tool names carry it (claude calls a tool mcp__agentbus__<name>); tools are the names it served, which the turn's token may call; tools_hidden are the harness's own tools the turn does not get, each with why. A turn with no tools.listed got no tool server, or its agent never asked for the list. Names only: never an input, a value or a token.", []string{"server"}},
	{ToolServed, "Control's tool server answered one tool call of the turn's token: tool_name, tool_error (true when it answered with an error: refused, held and not allowed, failed, or a call_api call whose route answered 400 or more), and status (the HTTP status a call_api call got: its route's, or 403 when the turn's token may not call that route; absent when the call was refused before that, such as a malformed path). Written by the tool server itself, so it says how a call ended whichever harness made it; the harness's own tool.completed may carry no error flag. Never the input or the output. Show it as a quiet line.", []string{"tool_name"}},
	{ContextAdded, "What AgentBus gave the turn besides the person's words, the same for every harness: added, each piece with its kind, bytes and text. Kinds: agents_md (the folder's AGENTS.md, when the harness does not read it by itself), instructions (instructions.md, filled in), asked_by (who asked an asked agent for the work), new_copy (that the session's copy was removed since its last turn and this turn runs in a new one, or that a discard reset it), mcp_instructions (the tool server's own instructions, when the turn has it), and, in records from before 0.5, commands (the shell commands the person ran in the session since its previous turn, with their output). Stored once per turn, after its turn.started, just before its agent starts. Absent when nothing was added. One more kind, note (a short note AgentBus attached to the session's running turn, with its id as note; or a message sent to the session while the turn ran, on the same agent, with the message's id as message and its sender as from), has a context.added of its own, stored once the vendor accepted (2xx) the first model call that carried it, with that call's exchange and the note's place in the conversation (at). Every later model call of the turn carries it again: at that place, or right after the summary in a call whose harness had compacted its context (the call's history.compacted). A note no call the next turn's history is rebuilt from carried, as one given after a compaction, is carried at the next turn's start. A turn of a harness that takes notes is told who asked, and of a new or reset copy, in a note, not in an asked_by or new_copy piece. Each text is as the agent got it: AGENTS.md is bounded at 32 KiB and instructions.md at 64 KiB.", []string{"added"}},
	{NetworkRefused, "A turn's agent runs closed off from the network ([network] of permissions.toml), and asked its runner's proxy for a host the policy does not allow: host (host:port as asked) and error (why). The connection was refused. Each refusal is its own event. Show it as a warning.", []string{"host"}},
	{CallRefused, "A turn's agent sent its vendor a call that control adds no credential to, because it is not a call the vendor's adapter records: call (method and vendor path), status and error (why). " +
		"Refused before sending (a path, method or query the adapter does not read): status 403, the vendor got nothing and the credential went nowhere. " +
		"Refused after (a reply in a format the adapter does not read): the call's model.responded says so too, and the reply was not passed on. Show it as a warning.", []string{"call"}},
	{VendorCalled, "A call of the harness's own to its vendor besides its model calls, such as agy's loadCodeAssist, which the vendor's adapter names as one the harness needs, and which got the turn's credential: call (method and vendor path), status, latency_ms, and error when it failed. Its body is not read or kept.", []string{"call"}},
	{CommandQueued, "Retired in 0.5; only in older records. The person asked for a shell command in the session's copy (the ! of 0.4): command holds its id and line. No turn.", []string{"session", "command"}},
	{CommandStarted, "Retired in 0.5; only in older records. The session's runner started the queued command: command holds its id and line. No turn.", []string{"session", "command"}},
	{CommandFailed, "Retired in 0.5; only in older records. The command did not run, or its runner stopped answering while it ran: command holds its id and line, error says why. No turn. Show it as an error.", []string{"session", "command", "error"}},
	{CommandRan, "Retired in 0.5; only in older records. The person ran a shell command in the session's copy, with no model call (the ! of 0.4): command holds its id, the line, exit_code, timed_out, stdout and stderr (each at most 64 KiB, the start kept), output_bytes (all the command wrote) and duration_ms. No turn. Show it as a shell entry in the conversation.", []string{"session", "command"}},
	{SubscriptionConnected, "Retired in 0.6.11 with Connect; only in older records. Control kept a token from the person's own login for a subscription: agent is the harness. No session. The token is never in the record.", []string{"agent"}},
	{SubscriptionFailed, "Retired in 0.6.11 with Connect; only in older records. A subscription's connect ended without a token: agent is the harness, error says why, such as a wrong code or the login waiting too long. No session. Show it as an error.", []string{"agent", "error"}},
	{RunnerEnrolled, "A runner or a connector enrolled with control, by a request to join (agentbus join) the person approved, or as the built-in runner of agentbus up: runner is its machine's id. An approved request's is always after its runner.asked, whether the request named its machine or its runner's first report did. A machine that signs in again, as the same machine, has a runner.enrolled for each sign-in. A request to join that named no machine is recorded once its runner's first report names it, which is when it is listed. No session.", []string{"runner"}},
	{RunnerGone, "A runner stopped asking control for work for a minute: runner is its machine's id. Control finds it so at most every 10 seconds, and only once it has itself been up a minute, so its own restart is no runner's absence. Stored at most once per absence; runner.back follows when it asks again. A runner's runner.gone and runner.back take turns, the latest last: control writes them as soon as they come true, and should an absence and its return come and go again before it does (as when the record cannot be written), they are told as one. It may come back; a turn it was running whose lease runs out ends as runner_lost. No session. Show it as a warning.", []string{"runner"}},
	{RunnerBack, "A runner that was gone (runner.gone) asked control for work again: runner is its machine's id. Stored at most once per return, always after a runner.gone of its own, never per report or heartbeat (see runner.gone for returns told as one). A machine told gone that signs in again (agentbus join, approved) is back when its new runner first asks for work. A runner quiet when control is upgraded to this release is told gone once, and back when it asks again. No session.", []string{"runner"}},
	{RunnerAsked, "A machine asked to join (agentbus join, POST /api/v0/runner/login) and waits for the person to approve it on the Runners page: join holds the request's id, as the pending list of GET /api/v0/runners names it, the name the machine gave, and when it stops waiting (expires). Never the code the machine shows, nor its token: approving needs the code from the machine's own screen. Approved, it is runner.enrolled; else runner.declined follows. At most 20 requests wait at once, a withdrawn one counting until it would have expired. A request made before this release is not told of, and neither is its end unless it is approved. No session.", []string{"join"}},
	{RunnerDeclined, "A request to join ended without the machine joining: join holds its id and name, as runner.asked had them, and reason: refused (the person refused it), withdrawn (the machine stopped waiting, as agentbus join does on Ctrl-C) or expired (nobody approved it in 15 minutes; told within about 10 seconds of its expiry). Stored once per request. No session.", []string{"join"}},
	{RunnerReported, "A runner's report changed what a client reads of its CLIs: its first report since it started, or a CLI found or no longer found, its version, its login or its models. runner is its machine's id; GET /api/v0/runners/{runner} and GET /api/v0/harnesses hold the report. A client that shows sign-in states reads them again on it, rather than waiting for its next poll. No session.", []string{"runner"}},
	{RunnerRemoved, "The person removed a runner that was offline (POST /api/v0/runners/{id}/remove): runner is its machine's id. Its token works no more and it is no longer listed; its sessions, jobs and their events stay, but its sessions take no more turns or reviews. No session.", []string{"runner"}},
	{SettingsChanged, "The settings changed, through the API or by the one-time import of the settings files: setting is permissions, instructions or agents; keys names what changed (a policy key such as limits.max_cost_usd_per_tree, text for the instructions, an agent id, id.field such as a_1234.model, or with the id a_1234.removed when the agent was removed); settings_version is the settings version the change made. On an import, file is the file the setting came from. An agent made from a package: package names it (its name and version), kept once, on this create. A build that changed a default writes the old value into the person's policy on its first start: a change of permissions with no file, whose keys are those defaults. Names only: never a value, so never a secret. The change and this event are stored together: the settings database keeps the event until the record has it. No session.", []string{"setting", "settings_version"}},
	{SignInCodeMade, "A new one-time sign-in link for the cockpit was made through the API (POST /api/v0/signin/codes with an API key), or through agentbus open's socket in the data folder, which needs no key. The code is never in the record. No session.", nil},
	{KeyCreated, "An API key was made: by POST /api/v0/keys, with a key or by a Direct agent's turn (by says which), by the cockpit's sign-in (POST /api/v0/signin), or as the person's first key at setup or upgrade. key_id and key_name name it. Its value and its hash are never in the record. No session.", []string{"key_id", "key_name"}},
	{SecretSet, "A secret was set in control's secret store (PUT /api/v0/secrets/{kind}/{name}), in place of any set before: secret is its name, such as model/anthropic, secret_source the store that keeps it (control), secret_version the version the set made, and by who set it: the person (through a key, named) or a Direct agent's turn. Its value is never in the record. Stored before the set answers; a set whose event cannot be stored is undone. No session.", []string{"secret", "secret_source", "secret_version"}},
	{SecretRemoved, "A secret was removed from control's secret store (DELETE /api/v0/secrets/{kind}/{name}): secret is its name, secret_source the store that kept it, and by who removed it. A remove of a name with nothing kept stores none. Stored before the remove answers; a remove whose event cannot be stored is undone. No session.", []string{"secret", "secret_source"}},
	{IntegrationAdded, "An integration was added to control (POST /api/v0/integrations): integration is its name, package the package it was made from (its name and version), and by who added it. Its tools are listed to a turn whose rules allow them. No session.", []string{"integration"}},
	{IntegrationRemoved, "An integration was removed from control (DELETE /api/v0/integrations/{id}): integration is its name, and by who removed it. Its tools are served no more. No session.", []string{"integration"}},
	{IntegrationRequested, "A turn's call through an integration was allowed by the rules and is about to leave for the integration's service, with the integration's secret added by control: integration, tool_name (the tool or HTTP path's name, such as github_create_pull_request or github_git_push), tool_id (the same on its integration.completed), integration_kind (what the call does, from the integration's package: tool:read, tool:send or tool:delete) and secret (the secret's name, such as integration/github), and for git repository. Stored before the call leaves. Names only: never a header, an input or a value of the secret.", []string{"integration", "tool_name", "tool_id", "integration_kind"}},
	{IntegrationCompleted, "A turn's call through an integration ended: the same integration, tool_name, tool_id, integration_kind and secret as its integration.requested, status (the service's HTTP status; absent when no answer came), latency_ms, integration_bytes (the size of the answer the turn got), for git repository and integration_sent_bytes (what went up), and error when it failed, was refused or ended before its answer was whole, such as no secret set. A refusal at the edge has a completed with no status. On a github_git_push a status of 200 does not say the service took the push: git's own answer to the turn says that, and AgentBus does not read it. Names only: never a header, an input, an answer or a value of the secret. Show a failure as a warning.", []string{"integration", "tool_name", "tool_id", "integration_kind"}},
	{KeyRevoked, "An API key was revoked (DELETE /api/v0/keys/{id}, or a sign-in past the cockpit's ten): key_id and key_name name it, and by who revoked it. It works no more. No session.", []string{"key_id", "key_name"}},
	{TurnChanged, "What the turn changed in its session's copy, from its start to its end. Stored by control once it accepts the turn's end, at most once per turn: changes holds the changed files (path, change, size, sha256 at the end, sha256_before at the start) and, for small text files, each one's unified diff (at most 1 MiB for the whole turn; diffs_cut says some were left out) and content. A binary file has its path, size and hashes only. The file list can be cut: truncated says it is not complete, because files were left out (past 1,000, or when the whole was too large to send; count still counts them) or because the copy held more files than a checkpoint keeps (then count misses some too). GET /api/v0/turns/{id}/changes lists it, and /diff summarises it. Absent for a turn that ran in no folder; for a turn in a direct workspace (sandbox false), whose changes went straight into the person's folder and AgentBus keeps no record of them; and for turns from before 0.5, whose changes are in their job. A direct turn from before 0.6.5 may still have one. From 0.6.6 changeset and checkpoint name what an apply up to the turn writes; changes is absent when the turn's end sent no file list.", []string{"session", "turn"}},
	{TurnApplied, "An apply of the session's turns to the person's folder ended (POST /api/v0/turns/{id}/apply): turn is the turn asked for, and applied holds every turn whose changes it carried, who asked (by: the person or an agent, never a token), the result (applied, refused or failed), the files written or removed, and on a refusal the files that refused it, each with why. Stored once per apply. Pre-workspace records only; the workspace reader reads it as an apply of the turn's workspace. Show a refusal as a warning.", []string{"session", "turn", "applied"}},
	{RecordLeftOut, "An event of the turn is not in the record because of its size: text says so in fixed words, \"An event of this turn is not in the record: it is N bytes, and an event may be at most 16 MiB.\", and left_out names the event (its id), its kind and its bytes, never any of its content. It takes the left-out event's place in the turn's order. Its id is the left-out event's id with .left_out added, so it is stored once. Every event of up to 16 MiB reaches the record whole, in parts when it is too big for one batch. Show it as a warning.", []string{"left_out"}},
	{WallRefused, "A Copy or Sandbox turn's wall refused a write of one of its processes, read from srt's log of the kernel's denies once the turn's command ended, before its run.ended: refused holds the path, the operation (file-write-create, file-write-data, file-write-unlink and the like) and the process's name, and text says why in fixed words (a write under the shared /tmp or the system's temp folder names $TMPDIR, the turn's own temp folder). When the wall could not read the log whole, the last event says so (refused.incomplete), and a turn with none read gets one event with only that. Each distinct refusal once, and paths that differ only in a random part of a name once, with a count. A write an agent CLI's harness lists as refused on purpose is marked expected, one event per listed path with a count, and is not counted; of the rest at most 20 per turn, and the last event's more says how many refused writes were past them. Recorded on macOS only: Linux records none yet. Show it as a warning.", []string{"refused"}},
	{WorkspaceCreated, "A workspace was created, before any turn of it ran: workspace is its id, folder_ref (and folder on a local agentbus up) the folder it runs in, machine the connector that owns the folder, and sandbox whether it works in a copy behind a wall (true) or in the person's real folder (false; always present); mode names its mode: direct, copy, or sandbox (a copy whose turns run under the permission rules); one stored before 0.6.14 names sandbox only. It is the single source of the workspace's folder, machine and mode. Stored once per workspace, keyed on the event id wc_<workspace>.", []string{"workspace", "sandbox"}},
	{WorkspaceApplied, "An apply of a workspace's changes to the person's folder ended (POST /api/v0/workspaces/{id}/apply): workspace and session name it, turn is the turn applied up to, and applied holds every turn whose changes it carried, the from and to changesets, who asked (by: the person or an agent, never a token), the result (applied, refused or failed), the files written or removed, and on a refusal the files that refused it, each with why. Stored once per apply. Show a refusal as a warning.", []string{"workspace", "applied"}},
	{WorkspaceDiscarded, "The unapplied changes of a sandbox workspace were dropped (POST /api/v0/workspaces/{id}/discard): workspace and session name it, and discarded holds the changeset it was reset to (the last applied one, or base when never applied), the turns whose file changes were dropped, and who asked. The conversation stays in the record. Stored once per discard.", []string{"workspace", "discarded"}},
	{FolderRegistered, "A folder a person typed was checked and registered on its machine's runner (POST /api/v0/workspaces with folder): folder_ref is the reference its machine issued, and machine the connector that holds it. The path is not carried; it is kept off control's disk. No session. Stored once per folder reference and machine, as the folder is first registered, so a folder becoming known is in the record and not only in the folder listing (GET /api/v0/folders).", []string{"folder_ref", "machine"}},
	{WorkspaceUpdated, "The person's folder as it is now was merged into a sandbox workspace's copy (POST /api/v0/workspaces/{id}/update), so the session's work sits on top of it and the next Apply writes only that work: workspace and session name it, and updated holds the result (updated, merged or conflict), on a clean update or a merge the new baseline changeset (from, the folder now) and the merged changeset (to) with the folded turns, on a merge the files left with conflict markers (unresolved), on a conflict the files that conflicted, and who asked. Nothing is written to the folder; the copy's private git does the three-way merge. Stored once per update. A running turn's own update (POST /api/v0/updates, the update_files tool) is stored the same way, once per merge, when its turn ends, before the turn's turn.changed: it names the turn, and by says kind turn.", []string{"workspace", "updated"}},
	{WorkspaceSnapshot, "The applied state of a workspace whose record was written before 0.6.6, when its outcome events did not yet carry all of it: workspace names it, and snapshot holds its appliable turns with their changesets and checkpoints, how far a successful apply went and what it wrote, the update in force and whether a merge left conflict markers. Written once, when control started, by releases 0.6.6 to 0.7.0, from what control held then; nothing writes it now. It stands for every turn.changed, apply, discard and update of the workspace before it; later ones add to it.", []string{"workspace", "snapshot"}},
	{TurnAsked, "A turn has appeared in GET /api/v0/turns: a person's turn, a shell line, an agent's ask, a result delivered back, or the continue of a turn whose vendor could not be reached. Control writes it once per turn, before the turn's turn.started and turn.ended, so a client that follows the stream need not poll GET /api/v0/turns. It carries no session, as turn.ended does not: the session may not be in the record yet, and an event with a session would make one appear in the lists, or change one before anything ran in it. job_session names the session control gave the turn's job, and job_workspace its workspace, when it named one. message is its message's id, and origin why AgentBus started it (absent for a person's own). A message offered to its session's running turn as a note is no turn yet and has none: one that turn takes in, or that is withdrawn, never gets one, and one it does not take in gets its own when a runner takes it as a turn. A request sent again with its idempotency key writes none. Never the prompt.", []string{"turn"}},
	{TurnTaken, "A runner started on a turn: GET /api/v0/turns reads it working from here on. The runner makes the turn's copy, or waits for it, next, so turn.started can come much later, and never when the turn is stopped or fails before its agent starts: turn.ended says so then. runner names the machine, job_session the turn's session. It carries no session, for turn.asked's reason. Control writes it once per turn, after its turn.asked and before its turn.started and turn.ended. A turn a runner picked up and gave back before it started on it (its runner stopped answering) reads submitted all along, so it has no turn.taken until a runner does start on it; a turn once taken is never given back, and ends if its runner is lost. A message a running turn takes in as a note has none.", []string{"turn"}},
	{OnRegistered, "An on that delivers results was registered: by POST /api/v0/ons, or by a turn that opened a session or asked in one, as ask_agent, review_turn and run_command do. on holds it: its id, the event it waits for, the session it watches (watches) or the one turn or command (subject), and when it reports. by says who made it. It carries no session, as turn.ended does not: the session may not be in the record yet, and an event with a session would make one appear in the lists, or change one before anything ran in it. job_session names the session it delivers to. Stored once per on; a request that found an on already there writes none. Control's own ons, which GET /api/v0/ons does not list, have none.", []string{"on"}},
	{OnRemoved, "An on that delivers results ended and fires no more: on holds it, as on.registered does, with reason: withdrawn (DELETE /api/v0/ons/{id}) or fired (an on over one turn or command, once it fired, whether or not the result could be delivered; no route makes such an on now, and one made by an earlier release may still fire). An on over a session goes on when it fires, so only a withdrawal ends it. Revoking the key that made it does not end it: its deliveries are refused (delivery.refused). It carries no session, for on.registered's reason; job_session names the session it delivered to. Stored once per on.", []string{"on"}},
	{TurnEnded, "A turn job ended, whatever its outcome: control writes it once per turn job for every ended turn (completed, failed, canceled, or its runner lost), so a reactor (a delivery) learns a turn ended from the record, not from the scheduler's job table. It is keyed on the turn and carries no session -- a reactor trigger, not part of a session's event stream. job_session names the session control gave the turn's job when it made it, which may not be in the record (a turn refused before its session existed). job_workspace names the workspace control gave the turn's job, when it named one, even if the turn never started. state is how it ended, as the turn's state: completed, failed or canceled (records from before 0.6.14 say finished and stopped); error says why. end_seq orders ends. The changes and the reply are not here: those are turn.changed and the job's result.", []string{"turn", "state"}},
	{DeliveryRefused, "An on did not deliver a result to session, and never will: error says why, such as a cap on asked work reached (a delivered turn counts as work the on's maker asked for, in its request tree). origin (kind result) names the work whose result it was: its session and turn. Control writes it once per on and result. Show it as a warning.", []string{"session", "error"}},
	{CommandEnded, "A command an agent handed to AgentBus through POST /api/v0/commands ended (the route is removed; run_command now runs a turn of the agent shell, whose end is a turn.completed), whatever its outcome: finished, failed (a non-zero exit, its time limit, or its runner lost) or stopped. Control writes it once per command, after the command's job has ended. turn is the command's id (c_...), the key its delivery on watches, and origin the turn that asked for it. command holds the line, exit_code, output (the end of stdout and stderr together, at most 16 KiB), output_bytes (all it wrote), timed_out and duration_ms; state is how it ended and error says why. No session: the asking session gets the result as a later turn.", []string{"turn", "state", "command"}},
	{ChangesPreviewed, "What applying a workspace's changes to the person's folder would do now, the dry run of POST /api/v0/workspaces/{id}/apply computed on the folder's machine, nothing written: previewed holds the files it would write or remove (with diffs), the conflicts it would refuse, the turn it would apply up to and the turns it would carry. workspace names the workspace it is of (its session field is empty, so it never enters the session namespace). Stored so GET /api/v0/workspaces/{id}/changes serves and pages it from the record, as of this event's time; a new one is stored when a preview runs again (the workspace changed, or a fresh one was asked for). The file list can be cut (truncated) when too many to send; count still counts them all.", []string{"workspace", "previewed"}},
	{PlanUsage, "How much of a subscription's plan is used in one of its windows, as the vendor said in a model reply: plan holds the subscription (the harness, such as claude), the window, its length in minutes, the percent used, when it resets and the vendor's status word, and whose plan it is: before 0.6.11, on a call that carried a token control kept, the connect it came from (connection); on a call on the tool's own login, the account key its runner's probe made (account, a one-way hash; absent when the tool names no account) and the runner (runner, set by control). A reading the runner's probe took from the tool's own status command (agy usage) is recorded by control with no session, turn or exchange, when it changes and again every 10 minutes at most while it stays the same. " +
		"exchange names the call it was read from. Stored when the reading changes, and again every 10 minutes at most while calls keep it the same. " +
		"The latest per subscription, connect, account (else runner) and window is kept, so one account on two machines is one reading; GET /api/v0/subscriptions shows those of the tools' own logins, never one with a connection. A reading of control's own relay has no session; one of a call on the tool's own login has the call's session and turn, since it comes with the turn's record from the runner, which control takes only for a turn on its tool's own login. Read only from the reply headers and the reply body the harness's registry entry lists; no other header.", []string{"plan"}},
	{SessionCreated, "A session was created in a workspace with POST /api/v0/sessions, before any turn of it: session is its id, workspace the workspace its turns run in, and title its name when one was given. A session groups turns and owns only its title and archived view; its folder and mode are its workspace's. Stored once per session, keyed on the event id sc_<session>. A session may be created and left with no turn, which is harmless.", []string{"session", "workspace"}},
	{SessionRenamed, "The session was given a name with PATCH /api/v0/sessions/{id}: title is the new name, old_title the one it had before (absent when it had none). The latest names the session in GET /api/v0/sessions; earlier names stay in the record.", []string{"session", "title"}},
	{SessionStatusChanged, "Retired in 0.6.14, before it was published; only in records of its development builds. It held a session status, which is gone: a session shows its latest turn's state (GET /api/v0/sessions, state). Every read ignores it. Nothing writes it now.", []string{"session"}},
	{SessionAgent, "The session got its agent: agent_id is the saved agent that answers every turn in it. Each turn runs on that agent as it is when the turn is asked for (its harness, access and model), so editing the agent changes the session's next turn. Stored once per session, keyed on the event id sa_<session>: when the session is made with agent (POST /api/v0/sessions; shell for a command session, as run_command makes it), else by the first turn asked for in the session on an agent (a shell command line binds none). For a session from before 0.6.14, once by the upgrade, from its latest turn on an agent; for a command session from before 0.6.15 (one an agent's turn asked for, whose first turn ran a command), once by the 0.6.15 upgrade, as shell. agent is the agent's harness, from 0.6.15 on. A turn that names another agent is refused. Not activity: it does not move the session in GET /api/v0/sessions.", []string{"session", "agent_id"}},
	{SessionArchived, "The session was archived or brought back: archived true archived it, false (absent) brought it back. The latest decides. archive_why on an archive says what archived it: person (asked for with PATCH /api/v0/sessions/{id}, by names the API key; a turn cannot) or retention (idle past [workspaces] archive_idle_days, which is off unless the person sets it). Each machine that holds the session's home or its workspace's copy then removes them, and records files.removed. An archive with no archive_why is from before 0.7.2 and removed nothing. A message to an archived session brings it back (archived false, archive_why message).", []string{"session", "archived"}},
	{FilesRemoved, "One machine dealt with an archived session or a removed agent: machine names it, and removed gives the reason (person, retention or agent_removed), the event that decided it, whether the home and the workspace's copy were removed, with the bytes each held, and why something stayed or could not be removed. session and workspace name an archived session's; removed.agent names an agent's. What happened in the session stays in the record. Stored once per decision and machine.", []string{"machine", "removed"}},
}

// Unexpected names one unknown shape: where on the wire, and the unknown value
// or field name. Only identifiers, never content.
type Unexpected struct {
	Where string `json:"where" doc:"Where on the wire, such as response.content[].type."`
	Value string `json:"value,omitempty" doc:"The unknown name, or (not a name). (unreadable) when where names a known usage field whose value is not of the type it should be: its count is unknown, and the value itself is not kept."`
	Field string `json:"field,omitempty" doc:"The unknown field name, or (not a name). With value (unreadable), the key in where whose value could not be read."`
}

// Outcome is how a turn ended, in the framework's words. The vendor's own word
// is kept beside it in StopReason, as evidence.
type Outcome string

const (
	Finished Outcome = "finished"
	Partial  Outcome = "partial"
	Refused  Outcome = "refused"
	Unknown  Outcome = "unknown"
)

// Outcomes lists every Outcome. A test checks that every constant is listed.
var Outcomes = []Outcome{Finished, Partial, Refused, Unknown}

// Usage is the token count of one model call.
type Usage struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
	// ContextTokens is the size of the prompt the call ended with: input plus
	// cache reads and writes of the final pass. It differs from the sum of the
	// token fields when one call spans several passes, as with server-side
	// compaction, where the counts above are summed for billing, or when the
	// cached part of a prompt could not be read, which leaves InputTokens
	// unknown and the whole prompt known (adapter.Unread.Mark). Nil means the
	// counts above are the prompt. Zero means the call ended with no prompt.
	// When a count of the prompt itself could not be read (CostPartial, and
	// schema.unexpected names it), the prompt's size is unknown, and this, or
	// the counts above when it is nil, is a lower bound of it.
	ContextTokens *int `json:"context_tokens,omitempty" doc:"The size of the prompt the call ended with (input plus cache reads and writes of the final pass), when it differs from the summed token counts, as with server-side compaction. Also set when the cached part of the prompt could not be read: input_tokens is then 0 and unknown, and this is the whole prompt. Zero means the call ended with no prompt. Absent when the token counts are the prompt. When one of the prompt's counts could not be read (cost_partial is true and schema.unexpected names it), this, or the token counts when it is absent, is a lower bound of the prompt."`
	// CacheWrite5mTokens and CacheWrite1hTokens split CacheWriteTokens by
	// cache lifetime, when the vendor said which. Each lifetime has its own
	// price. When they do not add up to CacheWriteTokens, the rest has an
	// unknown lifetime.
	CacheWrite5mTokens int `json:"cache_write_5m_tokens,omitempty" doc:"The part of cache_write_tokens with a 5 minute lifetime, when the vendor said."`
	CacheWrite1hTokens int `json:"cache_write_1h_tokens,omitempty" doc:"The part of cache_write_tokens with a 1 hour lifetime, when the vendor said."`
	// CacheWrite30mTokens and CacheWrite12hTokens are OpenAI's two write
	// lifetimes, from input_tokens_details.cache_write_tokens_details. Each has
	// its own price.
	CacheWrite30mTokens int `json:"cache_write_30m_tokens,omitempty" doc:"The part of cache_write_tokens with a 30 minute lifetime, when the vendor said."`
	CacheWrite12hTokens int `json:"cache_write_12h_tokens,omitempty" doc:"The part of cache_write_tokens with a 12 hour lifetime, when the vendor said."`
	// ServiceTier and Speed are the tier and speed the vendor reports it
	// served the call at, in its own words. Empty when it reported none.
	ServiceTier string `json:"service_tier,omitempty" doc:"The tier the vendor says served the call, in its own words."`
	Speed       string `json:"speed,omitempty" doc:"The speed the vendor says served the call, such as fast."`
	// InferenceGeo is where the vendor says the call ran: Anthropic's
	// usage.inference_geo, "global" or "us". Empty when it reported none.
	InferenceGeo string `json:"inference_geo,omitempty" doc:"Where the vendor says the call ran, such as global or us."`
	// ServerToolUse counts the tools the vendor ran itself, keyed by the
	// vendor's own name: Anthropic's usage.server_tool_use counts (such as
	// "web_search_requests"), and OpenAI's hosted tool call item types (such
	// as "web_search_call"). Some are charged per use.
	ServerToolUse map[string]int `json:"server_tool_use,omitempty" doc:"Counts of tools the vendor ran itself, by the vendor's own name."`
	// OutputIncomplete means the reply ended before the vendor sent its final
	// output count, or that count could not be read, so OutputTokens is a
	// lower bound, not the real number.
	OutputIncomplete bool `json:"output_incomplete,omitempty" doc:"The reply ended before the final count, or the count could not be read: output_tokens is a lower bound."`
	// CostUSD is what the vendor says it charged for the call, in US
	// dollars: OpenRouter's usage.cost. Nil when it said nothing.
	CostUSD *float64 `json:"cost_usd,omitempty" doc:"What the vendor says it charged for the call, in US dollars, such as OpenRouter's usage.cost. Absent when it said nothing; then the cost comes from the price table."`
	// CostPartial means the usage or CostUSD leaves out part of the charge:
	// an OpenRouter call on the person's own provider key (BYOK) whose reply
	// gave OpenRouter's fee but not the provider's charge, or a reply whose
	// usage carries a pass this adapter does not know how to count (such as
	// an unknown compaction iteration type), or a usage field whose value could
	// not be read: that count is 0 here and unknown, and schema.unexpected
	// names the field.
	CostPartial bool `json:"cost_partial,omitempty" doc:"The usage or cost_usd leaves out part of the charge, such as the provider's charge on an OpenRouter call with your own key (BYOK) that OpenRouter did not report, a usage pass the adapter could not count, or a usage field whose value could not be read (that count is unknown, and schema.unexpected names the field). The call's cost is then incomplete."`
}

// WorkspaceFolderEntry is one folder of a workspace with several, on its
// workspace.created.
type WorkspaceFolderEntry struct {
	Name      string `json:"name" doc:"The folder's name: its place under the copy's top, and the group its files are listed under. Set when the workspace is made."`
	Folder    string `json:"folder,omitempty" doc:"The folder's path, kept only on the machine that owns it."`
	FolderRef string `json:"folder_ref" doc:"The folder's reference (fld_ and 16 hex digits)."`
}

// WorkspaceFrom is where a workspace made from another workspace's copy
// comes from, on its workspace.created.
type WorkspaceFrom struct {
	Workspace  string `json:"workspace" doc:"The workspace whose copy this one is made from (ws_ and 16 hex digits)."`
	Checkpoint string `json:"checkpoint" doc:"The checkpoint of that copy this workspace's copy holds at its start: base, or a turn of that workspace that changed files."`
}

// Event is one step of an agent's work.
//
// The gateway fills ID, Time, Session, Exchange, Vendor and Client. An adapter
// fills the rest.
type Event struct {
	Seq      int64     `json:"seq,omitempty" doc:"The store's order: 1, 2, 3, without gaps, within one store. Absent until stored."`
	ID       string    `json:"id" doc:"Unique and opaque."`
	Kind     Kind      `json:"kind" doc:"What happened: a framework kind, or a program's own x.<program>.<name>."`
	Time     time.Time `json:"time"`
	Session  string    `json:"session,omitempty" doc:"The session; default for agent requests without /s/<session>. Absent on events.dropped."`
	Exchange string    `json:"exchange" doc:"One model request and its reply. Empty on events the API stores itself."`
	Vendor   string    `json:"vendor" doc:"anthropic, openai, or program for a program's own event. Empty on events the API stores itself."`
	Client   string    `json:"client,omitempty" doc:"The harness, from its User-Agent, such as claude-cli/2.1.318."`
	Turn     string    `json:"turn,omitempty" doc:"The turn this event belongs to. A turn started by POST /api/v0/turns: the id its reply named, on every event of it. A call outside a run (no turn in its path): a hash of the conversation up to the person's message. Such a call starts no turn since 0.6.10; a record from before can hold turns named this way."`
	// Owner is the owner whose authority the event happened under: the
	// record's owner id (store.Owner), set by the store on every event it
	// keeps, beside the actor (Turn, Origin). It is history: a later change of
	// access never rewrites it.
	Owner string      `json:"owner,omitempty" doc:"The owner whose authority this happened under: the id of the one owner of this record (own_ and 16 hex digits), made once. Every event carries it beside who acted: an agent's turn (turn, origin), or the person. A later change of access never rewrites it. Absent on events stored before 0.6.x."`
	From  *Caller     `json:"from,omitempty" doc:"Who supplied this turn's message: the person, or the saved agent and turn that asked (including reviews). Repeated on every event of the turn, including probes linked by run. A retry keeps the original caller. Events without a turn carry it only when origin names a caller. Absent when unknown, including old stored events."`
	To    ids.AgentID `json:"to,omitempty" doc:"The id of the saved agent answering this turn, repeated on its events and probes linked by run. Absent for a harness-only turn, an event with no turn or run, or an old stored event. The existing agent_id field keeps its meaning."`
	For   *Owner      `json:"for,omitempty" doc:"The owner whose authority and subscription the answering agent uses. Today the person who owns this record, also on events without a turn such as settings changes and machine reports. Absent on old stored events. This adds identity only and changes no authority checks."`
	// Message is the id of the message the turn carries, made by control
	// when the turn was asked for (queue.Links.Message).
	Message ids.MessageID `json:"message,omitempty" doc:"The id of the message this turn carries (m_ and 16 hex digits), made by control when the turn was asked for: the person's message, an agent's ask, or a result AgentBus delivered. A retry repeats its message and keeps its id. Repeated on every event of the turn, including probes linked by run. An answer delivered to the asker names it in origin.reply_to. Absent on events of no turn or run, and on events stored before 0.6.14."`

	Model        string   `json:"model,omitempty" doc:"On model.requested: the model asked for. On a run's turn.started and run.started: the model the run was started with, absent for the harness's default; a session's next turn that names no agent and no model keeps it."`
	Text         string   `json:"text,omitempty" doc:"The person's words on turn.started, the reply on model.responded, a program's text."`
	ToolsOffered []string `json:"tools_offered,omitempty" doc:"On model.requested: the tools the harness offered."`
	StopReason   string   `json:"stop_reason,omitempty" doc:"The vendor's own word for how the reply ended."`
	Outcome      Outcome  `json:"outcome,omitempty" doc:"On turn.completed: how the turn ended, in the framework's words."`
	Usage        *Usage   `json:"usage,omitempty" doc:"On model.responded: absent when the vendor sent none, never zeros."`
	LatencyMS    *int64   `json:"latency_ms,omitempty"`
	Status       int      `json:"status,omitempty" doc:"The HTTP status of the vendor's reply. Absent on a call the agent closed before the vendor replied, as when its turn is stopped."`
	Error        string   `json:"error,omitempty" doc:"Why it failed or was refused, such as the vendor's own error message. Anything in it shaped like a credential (an API key, a token, a value named as a secret) is replaced by [hidden], as in every field that says why something ended. A credential AgentBus handled (a key or token it sent, got or gave a turn) is replaced by [hidden] in the vendor and tool text of every event too, the conversation included. A file's content and diff in a turn's changes are the person's own and may keep one (SECURITY.md)."`
	// Probe marks every event of an exchange that is the harness's own check,
	// not a person's request, such as Claude Code's startup quota check. Such
	// an exchange starts no turn and has no turn id. A cockpit may hide it.
	Probe bool `json:"probe,omitempty" doc:"The harness's own check, not a person's request. No turn. A cockpit may hide it."`
	// Run, on every event of a probe made inside a run, is the run's turn:
	// the probe takes no turn, and this ties it to the run whose agent made
	// it, so the gateway that sent it can hand its record on with the run's.
	Run string `json:"run,omitempty" doc:"On a probe's events made inside a run: the run's turn. The probe has no turn of its own."`
	// Side marks every event of a side call: a model call made through the
	// turn's gateway beside the agent's own line. Two rules mark one, the
	// same for every API format, read from the request: it offers the model
	// no tools (the gateway's sideCall), such as Claude Code's check of a
	// command, a title or a summary; or it offers tools on another line than
	// the turn's (offLine: another system prompt, or another conversation
	// key, than the turn's line, set by its first request that offers tools
	// and carries the turn's prompt), such as a subagent, a hook's program
	// that called before the agent, or another program the agent's shell
	// ran. A side call keeps
	// its turn; its reply is never the turn's reply and never ends the turn,
	// so it has no turn.completed.
	Side bool `json:"side,omitempty" doc:"On every event of a side call: a model call made through the turn's gateway beside the agent's own line. Either its request offered the model no tools (such as Claude Code's check of a command, a title or a summary), or it offered tools under another system prompt, or another conversation key, than the turn's line: that of the turn's first request that offered tools and carried the person's message (such as a subagent, a hook's program that called before the agent, or a claude -p the agent's shell ran). It belongs to its turn and is recorded with its cost, but its reply is never the turn's reply and never ends the turn: a side call has no turn.completed. A side call that offers no tools is passed on as the harness sent it. A cockpit folds it under its turn. Absent on the agent's own calls, on events recorded before 0.7.0, and, for calls that offered tools, on events recorded before 0.7.1."`
	// CostUSD and CostComplete, only on model.responded. CostUSD is nil when
	// the cost is unknown (KnownCost): no usage, or nothing in the call had a
	// price. CostComplete false means CostUSD is a lower bound, or absent.
	CostUSD      *float64 `json:"cost_usd,omitempty" doc:"On model.responded: the call's cost from the built-in price table. Absent when it is unknown: the reply had no usage, or nothing in it has a price (a model the table does not hold). Never 0 for an unknown cost."`
	CostComplete *bool    `json:"cost_complete,omitempty" doc:"On model.responded: false means cost_usd is a lower bound, or absent."`

	ToolID     string          `json:"tool_id,omitempty" doc:"Match a tool.completed to its tool.requested by this, never by turn."`
	ToolName   string          `json:"tool_name,omitempty"`
	ToolInput  json.RawMessage `json:"tool_input,omitempty" doc:"On tool.requested: the tool's input, as the model sent it."`
	ToolError  *bool           `json:"tool_error,omitempty"`
	ToolOutput string          `json:"tool_output,omitempty"`
	// Rule, on tool.refused, approval.requested and approval.decided. A
	// refusal names the forbid entry that matched. An approval names the first
	// entry an always would move to allow: a matched ask entry, or a suggested
	// tool name or folder when none matched.
	Rule string `json:"rule,omitempty" doc:"On tool.refused: the forbid entry of permissions.toml that matched, such as git push, or the harness's replacement that took the call, written tool, mode when it has one, and the AgentBus tool, such as Bash run_in_background=true -> run_command. On approval.requested and approval.decided: the first entry an always would move to allow, a matched ask entry or a suggested tool name or folder when none matched."`
	// Approval, Commands and Rules, on approval.requested and approval.decided:
	// the held reply a person answers. Approval is its id, the same on the
	// request and its decision, and the id in POST /api/v0/approvals/{id};
	// control derives the pending list from the record (a requested with no
	// decided), so it needs no per-gateway memory. Commands and Rules are on
	// the request only.
	Approval string   `json:"approval,omitempty" doc:"On approval.requested and approval.decided: the held reply's id, the same on both, and the id in POST /api/v0/approvals/{id}."`
	Commands []string `json:"commands,omitempty" doc:"On approval.requested: every ask command in the reply, in order, deduplicated. A cockpit shows one card with a row per command; an allow or a refusal covers them all."`
	Rules    []string `json:"rules,omitempty" doc:"On approval.requested: the ask entries of permissions.toml the commands matched, deduplicated. An allow moves each from the ask list to the allow list."`
	// Server, Tools and ToolsHidden, only on tools.listed: the tool
	// server's name, the tools it served the turn, and the harness's own
	// tools hidden from the turn.
	Server      string       `json:"server,omitempty" doc:"On tools.listed: the start of the tool server's name, agentbus. A turn's harness names the server agentbus_ and 8 hex digits only that turn uses, and its tool names carry that whole name (mcp__agentbus_1a2b3c4d__call_api in claude)."`
	Tools       []string     `json:"tools,omitempty" doc:"On tools.listed: the names of the tools the server served the turn, in its order. Absent when it served none."`
	ToolsHidden []HiddenTool `json:"tools_hidden,omitempty" doc:"On tools.listed: the harness's own tools the turn does not get, each with why. Absent when none are hidden."`
	// History, only on history.shortened: the step own replay took.
	History *HistoryStep `json:"history,omitempty" doc:"On history.shortened: how own replay shortened the history it put in front of the turn."`
	// Added, only on context.added: each piece AgentBus gave the turn.
	Added []Added `json:"added,omitempty" doc:"On context.added: each piece AgentBus gave the turn besides the person's words, in the order the agent got them."`
	// Call, only on call.refused and vendor.called: method and vendor path.
	Call string `json:"call,omitempty" doc:"On call.refused and vendor.called: the call's method and vendor path, such as POST /v1internal:loadCodeAssist. Never its query or body."`
	// Host is what a closed-off agent asked to reach.
	Host string `json:"host,omitempty" doc:"On network.refused: the host and port the agent asked for, such as example.com:443."`
	// Command, only on the retired command.* events of records from before
	// 0.5: the person's shell command and how it ended.
	Command *Command `json:"command,omitempty" doc:"On command.ran: the person's shell command, how it ended and its output."`
	// Runner, only on turn.taken and the runner.* events: the machine's id (con_...). An
	// event written before 0.7.1 holds the runner row's own id (run_...) and
	// is read as it was written.
	Runner string `json:"runner,omitempty" doc:"On turn.taken, runner.enrolled, runner.reported, runner.gone, runner.back and runner.removed: the machine's id (con_ and 16 hex digits), as GET /api/v0/runners names it. An event stored before 0.7.1 holds the runner's sign-in id (run_...) as it was written."`
	// KeyID and KeyName: on key.created and key.revoked, the key; on a turn's
	// events, the API key the person started the turn with, bound by control
	// from the turn's job (jobs/record.go). Never its value.
	KeyID   string `json:"key_id,omitempty" doc:"On key.created and key.revoked: the API key's id (key_ and 16 hex digits). On a turn's events: the key the person started the turn's request with: the key of the person's own turn, carried to the turns it asked for, the results delivered back and the retries. Absent when no key was used, on a turn an agent asked for before 0.6.16, and before 0.6.15."`
	KeyName string `json:"key_name,omitempty" doc:"On key.created and key.revoked: the API key's name. On a turn's events: the name of the key in key_id. Never its value."`
	// Secret, SecretSource and SecretVersion, on secret.set and
	// secret.removed: the secret's name, the store that keeps it and the
	// version a set made. Never its value.
	Secret        string `json:"secret,omitempty" doc:"On secret.set and secret.removed: the secret's name, kind/name, such as model/anthropic. On model.requested: the secret control's relay sends the call with, such as model/openrouter. Never its value."`
	SecretSource  string `json:"secret_source,omitempty" doc:"On secret.set and secret.removed: the store that keeps the secret: control, its own store in its data folder."`
	SecretVersion string `json:"secret_version,omitempty" doc:"On secret.set: the version the set made, as GET /api/v0/secrets lists it. Nothing of the value."`
	// Integration, IntegrationKind and IntegrationBytes, on the
	// integration.* events: the integration's name, what a call does by
	// its package, and the size of its answer. Repository and
	// IntegrationSent, on a git call's: the repository, and the size of
	// what the turn sent.
	Integration      string `json:"integration,omitempty" doc:"On integration.added, integration.removed, integration.requested and integration.completed: the integration's name, such as github."`
	IntegrationKind  string `json:"integration_kind,omitempty" doc:"On integration.requested and integration.completed: what the call does, as the integration's package labels it: tool:read, tool:send or tool:delete. A tool the package does not label is tool:delete."`
	IntegrationBytes int64  `json:"integration_bytes,omitempty" doc:"On integration.completed: the bytes of the answer the turn got. Never the answer itself."`
	IntegrationSent  int64  `json:"integration_sent_bytes,omitempty" doc:"On integration.completed of git: the bytes of the turn's request that went to the service, such as a push's pack. Never the request itself."`
	Repository       string `json:"repository,omitempty" doc:"On integration.requested and integration.completed of git: the repository, <owner>/<repo>, as the turn's git named it."`
	// LeftOut, on record.left_out: the event of the turn it stands for.
	LeftOut *LeftOut `json:"left_out,omitempty" doc:"On record.left_out: the event of the turn that is not in the record because of its size."`
	// ModelSource, on turn.started: why the turn runs its model, bound by
	// control from the turn's job (queue.ModelSourceOf).
	ModelSource string `json:"model_source,omitempty" doc:"On turn.started: why the turn runs the model it does. request: the turn named it. agent: the saved agent's model. session: a retry keeps the model of the turn it continues. harness: none was named, so the harness's default ran, and model is absent. Absent before 0.6.16."`
	// Policy, on a turn's events: the turn's own policy (policy.Policy's
	// preset), bound by control from the turn's job, never a runner's word.
	Policy string `json:"policy,omitempty" doc:"On a turn's events: the policy the turn ran under, direct, copy or sandbox, the same as its wall. Each turn has its own: an asked turn's may be narrower than its asker's. Absent before 0.6.16."`
	// By, on key.created, key.revoked, secret.set, secret.removed, on.registered,
	// settings.changed and a person's approval.decided: who did it.
	By *By `json:"by,omitempty" doc:"On key.created and key.revoked: who made or revoked it: the person (through a key, named), a Direct agent's turn, or absent when AgentBus did (the first key, a sign-in past ten). On secret.set and secret.removed: who set or removed the secret. On on.registered: who registered it, a turn or the person (through a key, by its id). On settings.changed: who changed the settings, absent for AgentBus's own changes (an import, an upgrade) and before 0.6.16. On session.archived: who archived the session or brought it back, absent for retention and before 0.7.2. On approval.decided: who answered through the approvals API, absent when the gate or the runner ended it, and before 0.6.16."`
	// Setting, Keys and File, only on settings.changed: which setting
	// changed, the names of what changed, and on an import the file it came
	// from. Never a value.
	Setting string   `json:"setting,omitempty" doc:"On settings.changed: permissions, instructions or agents."`
	Keys    []string `json:"keys,omitempty" doc:"On settings.changed: the names of what changed, never a value: policy keys such as limits.max_cost_usd_per_tree, text, agent ids, id.field, or id.removed for an agent removed. Absent when the import found nothing changed from the defaults."`
	File    string   `json:"file,omitempty" doc:"On settings.changed of the one-time import: the file the setting came from, permissions.toml, instructions.md or agents.json. Before 0.5: the file written."`
	// Package, only on the settings.changed of an agent made from a
	// package: which package, by name and version.
	Package *PackageRef `json:"package,omitempty" doc:"On settings.changed of an agent made from a package (POST /api/v0/agents with from), once, on its create: {package, version}, the package's name and the version the agent was made from. The agent keeps the same as its from. Absent on every other change, a later edit of that agent too."`
	// SettingsVersion, on settings.changed and a run's turn.started: the
	// settings version.
	SettingsVersion int64 `json:"settings_version,omitempty" doc:"On settings.changed: the settings version the change made. On a run's turn.started: the settings version the turn started under. It moves up by one with every change; absent before 0.5."`
	// RulesVersion, on a run's turn.started: the version of the rules (the
	// permissions) the turn took when it started. Everything the turn does is
	// decided by them: its commands, its tools and its calls to the API.
	RulesVersion string `json:"rules_version,omitempty" doc:"On a run's turn.started: the version of the permissions the turn took when it started, as GET /api/v0/settings/permissions sends it in ETag. Everything the turn does is decided by these rules: its commands, its tools and its calls to the API. A change of the permissions applies from the next turn. Absent before 0.6.x."`
	// HistoryBudget, on a run's turn.started: the history budget the turn
	// started under, a share of the model's window. Own replay fits the
	// turn's history by this record, so a later change of the setting never
	// changes what an earlier turn ran under.
	HistoryBudget float64 `json:"history_budget,omitempty" doc:"On a run's turn.started: the history budget the turn started under, the share of the model's window (above 0, at most 1) that own replay keeps the history it puts in front of the turn within (the policy's context.history_budget). Absent when own replay does not build the turn's history: a harness that continues by the vendor's resume, a service run without own replay, a turn with no model. Absent before 0.6.14."`
	// Title and OldTitle, only on session.renamed: the new name and the one
	// it replaced.
	Title    string `json:"title,omitempty" doc:"On session.renamed: the session's new name."`
	OldTitle string `json:"old_title,omitempty" doc:"On session.renamed: the name the session had before, absent when it had none."`
	// Archived, only on session.archived: true archived the session, false
	// un-archived it. The latest session.archived decides. Absent (false) is
	// an un-archive.
	Archived bool `json:"archived,omitempty" doc:"On session.archived: true archived the session, false brought it back. The latest one decides."`
	// ArchiveWhy, only on session.archived: what archived the session or
	// brought it back (the Archive* words). Absent before 0.7.2.
	ArchiveWhy string `json:"archive_why,omitempty" doc:"On session.archived: person (somebody asked, by says who), retention (idle past [workspaces] archive_idle_days, which is off unless the person sets it), or, on one that brought the session back, person or message (a turn was asked for in it). Absent before 0.7.2, when an archive removed nothing."`
	// Removed, on files.removed, and on the workspace.closed of a copy an
	// archive removed.
	Removed *Removed `json:"removed,omitempty" doc:"On files.removed: what the machine removed, and by which decision. On workspace.closed: the archive that removed the copy; absent on any other close."`
	// Join, only on runner.asked and runner.declined: the request to join.
	Join *Join `json:"join,omitempty" doc:"On runner.asked and runner.declined: the machine's request to join, as GET /api/v0/runners lists it under pending. Never its code or its token."`
	// On, only on on.registered and on.removed: the on.
	On *On `json:"on,omitempty" doc:"On on.registered and on.removed: the on, as GET /api/v0/ons lists it by id."`
	// JobSession, on turn.ended, turn.asked, turn.taken and the on.* events: the session control gave the turn's job
	// when it made the job (queue.Job.Session), so a turn stopped while still
	// queued, which has no turn.started, still names its session.
	// It is not Session on purpose: turn.ended joins no session's stream and
	// never makes a session appear (jobs/ended.go). Only control writes
	// turn.ended (jobs.RunnerKinds), so a runner never names it.
	JobSession string `json:"job_session,omitempty" doc:"On turn.asked, turn.taken and turn.ended: the session control gave the turn's job when it made it. On on.registered and on.removed: the session the on delivers to. Not the event's session: these events belong to no session's stream, and the session may not be in the record (a turn refused before its session existed)."`
	// JobWorkspace, only on turn.ended, turn.asked and turn.taken: the workspace control gave the
	// turn's job (queue.Spec.Workspace), so the put-away a turn's end
	// queues finds its workspace even when the turn never started: one
	// stopped while its copy was being made has no turn.started (12-16:
	// TestXProcStoppedAskIsPutAway waited for a put-away that was never
	// queued). Not Workspace, for the reason JobSession is not Session.
	JobWorkspace string `json:"job_workspace,omitempty" doc:"On turn.asked, turn.taken and turn.ended: the workspace control gave the turn's job, when it named one (an asked session's, or one made from another's copy). It names the workspace even when the turn never started."`
	// EndSeq, only on turn.ended: the job's end number (queue.Job.EndSeq),
	// control's queue's order of ends.
	EndSeq int64 `json:"end_seq,omitempty" doc:"On turn.ended: the job's end number, counting up across control's queue in the order jobs ended. Of a session's turns, the one with the highest ended last. Absent on ends recorded before 0.6.14."`

	Dropped  int      `json:"dropped,omitempty" doc:"On events.dropped: how many events were lost. Never 0."`
	Sessions []string `json:"sessions,omitempty" doc:"On events.dropped: every session that lost events."`
	// AllSessions, only on events.dropped: more sessions lost events than the
	// report can list, so every session counts as affected. Sessions is empty.
	AllSessions bool `json:"all_sessions,omitempty" doc:"On events.dropped: too many sessions to list, so every session counts as affected."`

	// Harness and Folder, on turn.started and run.started: the harness a
	// run started, such as claude, and the folder it started in. On
	// turn.started they are empty for a session no run started, which only a
	// record from before 0.6.10 holds (one pointed at the gateway by hand,
	// when a model call could start a turn). The JSON name stays agent, for the
	// records already kept.
	Harness string `json:"agent,omitempty" doc:"On turn.started and run.started: the run's agent, such as claude. Empty on a turn of a session no run started (a record from before 0.6.10). On session.agent: the harness of the session's agent, shell for a command session; absent on one stored before 0.6.15."`
	Folder  string `json:"folder,omitempty" doc:"On turn.started and run.started: the folder the run's agent started in. Empty on a turn of a session no run started (a record from before 0.6.10)."`
	// FolderRef: the reference of the person's folder the session was
	// started in, issued by its connector. The path stays there.
	FolderRef string `json:"folder_ref,omitempty" doc:"On turn.started, run.started, workspace.created and folder.registered: the reference (fld_ and 16 hex digits) of the folder, as its connector issued it. Absent for a session started before references, or in a folder no connector owns."`
	// Workspace, Machine and Sandbox name a workspace and its mode.
	// Workspace is on workspace.created, workspace.applied,
	// workspace.discarded and every turn.started (the workspace the turn ran
	// in). Machine is the connector that owns the workspace's folder. Sandbox
	// is the workspace's mode, only on workspace.created: a pointer so its
	// false (the person's real folder) is always present, told apart from a
	// kind that carries no mode at all.
	Workspace string `json:"workspace,omitempty" doc:"On workspace.created, workspace.applied, workspace.discarded, workspace.updated, workspace.closed, workspace.failed and turn.started: the workspace the turn ran in (ws_ and 16 hex digits)."`
	Machine   string `json:"machine,omitempty" doc:"On files.removed: the machine that removed the files (con_ and 16 hex digits). On workspace.created and folder.registered: the connector that owns the folder (con_ and 16 hex digits). Absent when no connector owns the folder, as for hook or gateway traffic."`
	Sandbox   *bool  `json:"sandbox,omitempty" doc:"On workspace.created: true for a workspace that works in a copy behind a wall (Copy mode, or Sandbox mode with mode sandbox) and false for the person's real folder (Direct). Always present on workspace.created; absent on every other kind."`
	// Mode, only on workspace.created, and only ModeSandbox: the workspace
	// is a Sandbox one, a copy behind a wall whose turns run under the
	// person's permission rules. Absent for Copy and Direct, which Sandbox
	// (true, false) tells apart, so every workspace.created written before
	// Sandbox mode reads as it always did.
	Mode string `json:"mode,omitempty" doc:"On workspace.created: direct (the person's folder as it is, sandbox false), copy (a copy behind a wall, no rules) or sandbox (a copy behind a wall whose turns run under the permission rules). Absent on a workspace.created stored before 0.6.14, where sandbox false is direct, sandbox alone is copy, and mode sandbox is sandbox."`
	// Folders, only on workspace.created of a workspace with several folders:
	// each folder, in order, with its name. Folder and FolderRef are then
	// empty, so no reader takes one folder for the whole workspace. A
	// workspace with one folder keeps it in Folder and FolderRef, as before.
	Folders []WorkspaceFolderEntry `json:"folders,omitempty" doc:"On workspace.created of a workspace with several folders: each folder, in order. Absent for a workspace with one folder, which names it in folder and folder_ref."`
	// MadeFrom, only on workspace.created of a workspace made from another
	// workspace's copy: that workspace and the checkpoint of its copy.
	MadeFrom *WorkspaceFrom `json:"made_from,omitempty" doc:"On workspace.created of a workspace made from another workspace's copy: that workspace and the checkpoint its copy starts from. Its folders, machine and mode are the other workspace's."`
	// Asked, on workspace.created: AgentBus made the workspace for an asked
	// session, because the asked agent's mode was narrower than its asker's
	// workspace. Its copy is put away when a turn of it ends with nothing
	// unapplied.
	Asked bool `json:"asked,omitempty" doc:"On workspace.created: true for a workspace AgentBus made for an asked agent whose mode was narrower than its asker's workspace (ask_agent, review_turn). Its copy is put away when a turn of it ends with nothing left to apply; with changes it stays until they are applied or discarded."`
	// ReviewsTurn and ReviewsWorkspace, on session.created of a review
	// session: the one turn, or the one workspace's unapplied set, its turns
	// may read beyond their own reach.
	ReviewsTurn      string `json:"reviews_turn,omitempty" doc:"On session.created of a review session: the turn it reviews. Its turns may read that turn (GET /api/v0/turns/{id}, its diff, changes and record), and nothing else of the asker's beyond their own reach."`
	ReviewsWorkspace string `json:"reviews_workspace,omitempty" doc:"On session.created of a review session with no turn: the workspace whose unapplied set it reviews. Its turns may read that workspace's changes (GET /api/v0/workspaces/{id}/changes), and nothing else of it beyond their own reach."`
	// AgentID, Access and KeyEnv, on a run's turn.started and run.started:
	// the saved agent the run started, how it reaches its model, and for an
	// OpenRouter agent the name of the variable that holds its key. Never
	// the key itself. A session's next turn reads them back.
	AgentID ids.AgentID `json:"agent_id,omitempty" doc:"On a run's turn.started and run.started: the saved agent the run started, as GET /api/v0/agents names it. Absent for a turn started by harness name alone. On session.agent: the session's agent."`
	Access  string      `json:"access,omitempty" doc:"On a run's turn.started and run.started: how the agent reaches its model: subscription, openrouter or api. Absent means subscription."`
	KeyEnv  string      `json:"key_env,omitempty" doc:"On a run's turn.started and run.started of an OpenRouter agent: the name of the environment variable that holds the key. Never the key."`
	// OwnLogin, on run.started: the run ran on its tool's own login, in the
	// real home of the runner's user. A next turn reads it to know which home
	// holds the vendor's resume (store.Continuation's ResumeOwnLogin).
	OwnLogin bool `json:"own_login,omitempty" doc:"On run.started: the run ran on its tool's own login, in the real home of the runner's user. Absent for a run on a key, and for a run from before 0.6.11."`
	// SessionHome, on run.started: the run ran with HOME at the session's
	// own home in a wall (harness.Info.WallHome), so its vendor's resume is
	// there whatever its login (store.Continuation's ResumeSessionHome).
	SessionHome bool `json:"session_home,omitempty" doc:"On run.started: the run ran in a Copy or Sandbox wall with HOME at the session's own home, which its harness needs there. Its vendor's resume is in that home, whatever its login. Absent for every other run."`
	// AgentHome, on run.started: the run's harness ran in the home of this
	// saved agent, its own (agents.HomeAgent), on the runner, so its
	// vendor's resume is there (store.Continuation's ResumeAgentHome).
	AgentHome ids.AgentID `json:"agent_home,omitempty" doc:"On run.started: the run's harness read the config of this saved agent's own home on its runner, not the person's (the agent's home is agent). Absent for a run in the person's config."`
	Hold      string      `json:"hold,omitempty" doc:"On run.started and run.ended: names one run's child."`
	// ExitCode, only on run.ended from a run: the child's exit code, or
	// 128 plus the signal that ended it. Nil for a child closed by a service
	// restart.
	ExitCode *int `json:"exit_code,omitempty" doc:"On a run's run.ended: the child's exit code, or 128 plus its signal."`
	// ResumeID, only on run.ended from a run or a turn: the vendor's own
	// session id, read from the child's stdout (claude's session_id, codex's
	// thread_id). It is what the session's next turn continues.
	ResumeID string `json:"resume_id,omitempty" doc:"On a run's run.ended: the vendor's own session id, which the next turn continues."`

	// ErrorTail, only on a run's run.ended of a child that exited with
	// an error and was not stopped: the last lines it wrote to stderr,
	// bounded, with anything shaped like a secret hidden.
	// Output and OutputBytes, only on the run.ended of a turn with no model
	// (agent shell): the end of what its command line wrote.
	Output      string `json:"output,omitempty" doc:"On the run.ended of a turn with no model (agent shell): the end of what its command line wrote to stdout and stderr together, at most 16 KiB, as valid UTF-8."`
	OutputBytes int64  `json:"output_bytes,omitempty" doc:"With output: all the bytes the command line wrote, kept or not."`
	ErrorTail   string `json:"error_tail,omitempty" doc:"On a run's run.ended of an agent that exited with an error: the last lines it wrote to stderr, at most 20 lines and 2 KiB, with anything shaped like a token or key replaced by [hidden]. Absent when it exited 0, was stopped, or wrote nothing there, and when all it kept is one line whose start was cut (it may begin inside a secret)."`
	// State, only on a run's run.ended: how the turn ended, as the
	// turn list says it (finished, failed or stopped). With failed, Error
	// says why (ErrorLine).
	State string `json:"state,omitempty" doc:"On a run's run.ended: how the turn ended: finished (its agent exited 0), stopped (someone stopped it) or failed (anything else). A failed turn's error says why: the agent's own error line from its stderr, else its exit code, or why it could not start. Absent on records from before 0.5.7."`

	// Changeset and Checkpoint, only on turn.changed: what an apply up to the
	// turn writes, kept apart from Changes (the file list), which a finish may
	// not carry. The record owns which turns are appliable: a turn is appliable
	// only with a changeset.
	Changeset  string `json:"changeset,omitempty" doc:"On turn.changed: the copy at the turn's end, from its base, as kept in control's store: what an apply up to the turn writes, unless the turn heads an update in force, whose merge it writes then. In an isolated copy only. Absent when it could not be kept, so the turn cannot be applied; and on turns recorded before 0.6.6, whose workspace's workspace.snapshot holds it."`
	Checkpoint string `json:"checkpoint,omitempty" doc:"On turn.changed: the copy's checkpoint at the turn's end. With a file list, the same as changes.to."`
	// Snapshot, only on workspace.snapshot: the workspace's applied state
	// when control took it.
	Snapshot *applied.AppliedSnapshot `json:"snapshot,omitempty" doc:"On workspace.snapshot: the workspace's applied state when control took it -- its appliable turns with their changesets, how far a successful apply went and what it wrote, the update in force -- standing for every apply, discard, update and turn.changed of the workspace before it."`
	// Changes, only on turn.changed: what the turn changed.
	Changes *TurnChanges `json:"changes,omitempty" doc:"On turn.changed: every file the turn added, modified or deleted, with diffs."`
	// Applied, on turn.applied and workspace.applied: what the apply did.
	Applied *Applied `json:"applied,omitempty" doc:"On turn.applied and workspace.applied: the turns applied, the from/to changesets, who asked, the result and the files."`
	// PutAway, on workspace.closed and workspace.kept: a put-away's why.
	PutAway *PutAway `json:"put_away,omitempty" doc:"On a workspace.closed AgentBus asked for itself, and on workspace.kept: the on and the record event that queued the put-away, when it was queued and came due, and on workspace.kept why the copy was kept."`
	// Discarded, only on workspace.discarded: what the discard dropped.
	Discarded *Discarded `json:"discarded,omitempty" doc:"On workspace.discarded: the changeset the workspace was reset to, the turns dropped, and who asked."`
	// Failed, only on workspace.failed: the action that did nothing, and why.
	Failed *Failed `json:"failed,omitempty" doc:"On workspace.failed: the action (discard, update or close), why it failed, and who asked."`
	// Updated, only on workspace.updated: what the update from the folder did.
	Updated *Updated `json:"updated,omitempty" doc:"On workspace.updated: the result, the new baseline (from) and merged (to) changesets on a clean update, the folded turns, the conflicting files on a conflict, and who asked."`
	// Previewed, only on changes.previewed: the apply dry run's result.
	Previewed *Previewed `json:"previewed,omitempty" doc:"On changes.previewed: what applying the workspace's changes would do to the folder now, listed and paged by GET /api/v0/workspaces/{id}/changes."`
	// Plan, only on plan.usage: the reading.
	Plan *Plan `json:"plan,omitempty" doc:"On plan.usage: how much of the subscription's plan is used in one window."`

	// ReplayFrom, only on turn.started: the earlier turn of the session whose
	// history the gateway puts in front of every model request of this turn,
	// in place of the vendor's own resume. Empty when the turn continues by
	// the vendor's resume, or is a session's first.
	ReplayFrom string `json:"replay_from,omitempty" doc:"On turn.started: the session's earlier turn whose history the gateway replays in front of every model request of this turn, in place of the vendor's resume. Absent for a first turn and for a turn continued by the vendor's resume."`
	// Unsettled, only on a run's run.ended: the gateway could not
	// confirm that all of the turn's model calls were stored (it gave up
	// waiting, or a queue was full), so the turn may be missing calls.
	Unsettled bool     `json:"unsettled,omitempty" doc:"On a run's run.ended: the gateway could not confirm that every model call of the turn was stored, so the turn may be missing calls. Own replay does not continue from such a turn: the next turn gets the earlier turns as plain text (continuity transcript)."`
	Missing   []string `json:"missing,omitempty" doc:"On history.missing: the earlier turns of the session whose history the turn did not get."`
	// Stopped, only on a run's run.ended: the person stopped the turn
	// (POST /api/v0/turns/{id}/stop) while its child ran.
	Stopped bool `json:"stopped,omitempty" doc:"On a run's run.ended: the person stopped the turn with POST /api/v0/turns/{id}/stop while its child ran. The session's next turn continues after it, told that the person stopped it."`
	// Lingered, only on a run's run.ended: its harness wrote the end of its
	// turn, and its child, still running a grace later, was ended (run.DoneGrace).
	Lingered bool `json:"lingered,omitempty" doc:"On a run's run.ended: the harness wrote the end of its turn, but its child was still running 10 seconds later, waiting on a process it had started, so AgentBus ended it and what it started. The turn ended as its harness's own end says, not by that signal."`
	// Resources, only on a run's run.ended its runner wrote once it waited
	// for the agent: what the run's own processes used (run.ResourcesOf).
	// Nil when no runner had the agent's process state, as for a run whose
	// runner was lost or that never started: unknown, never zero.
	Resources *Resources `json:"resources,omitempty" doc:"On a run's run.ended, written by its runner once its agent exited: the CPU time and peak memory of the agent's own processes, as the runner's OS reports them for the agent's process and the processes under it that ended and were waited for before it exited. Not counted: a process still running when the agent exited (AgentBus ends those then), one whose parent never waited for it, and commands run for the turn with run_command, which are jobs of their own. In a Copy or Sandbox wall the wall's own launcher (Node and the sandbox program) is among the processes counted, so peak memory can be the launcher's. On Linux the runner and its agents run in a user namespace of their own, which does not change these counts. Absent when no runner had the agent's process state, as for a run whose runner was lost: unknown, never zero. Recorded only: no limit, schedule or placement reads it."`
	// Continuity, on a next turn's turn.started: how it reaches the
	// session's earlier turns, "replay", "resume" or "transcript"; "none" on
	// the turn.started and run.started of any turn with no model.
	Continuity string `json:"continuity,omitempty" doc:"On the turn.started of a session's next turn started by POST /api/v0/turns: replay (own replay, see replay_from), resume (the vendor's resume_id) or transcript (the turn's harness differs from the previous turn's, the previous turn's history cannot be rebuilt, the turn would resume a vendor conversation that lacks a turn with no model since, or the vendor's resume cannot carry on (no resume_id, or the session used own replay), so it got the earlier turns as plain text, see context). transcript is only on a turn that got some text: when the earlier turns have nothing to show as text, continuity is absent, as on a first turn. transcript is also on an agent's first turn in a session whose earlier turns all ran no model: it got those as text. none, on the turn.started and run.started of a turn with no model (agent shell), first or not: it ran its own command line and took no earlier turn. The session's next model turn continues from it and is shown its line, exit code and the end of its output; the session's agent stays the one its model turns ran on. Absent on any other first turn."`
	// Context, only on the turn.started of a next turn: the earlier turns as
	// plain text when its continuity is transcript (before 0.5, then the
	// person's shell commands since the previous turn). The agent's prompt
	// was Context followed by Text; Text stays the person's own words.
	Context string `json:"context,omitempty" doc:"On a turn.started whose continuity is transcript: the session's earlier turns as plain text, each person's message and the agent's final reply, oldest first. Before 0.5 it could also hold the shell commands the person ran since the previous turn (command.ran), after any transcript. In a turn whose session's copy was removed or reset by a discard since its last turn, it also says so; for a harness that takes neither notes nor instructions it can hold those words alone, whatever the continuity. The agent got context followed by text as its prompt; text is the person's own words."`
	// RecoveredFrom and RecoveredReason, only on a next turn's turn.started:
	// the turn before it did not finish (it was interrupted, its last model
	// call failed, or it never reached the model), and this turn continues
	// after it anyway. The replayed history ends with a note saying so.
	RecoveredFrom   string `json:"recovered_from,omitempty" doc:"On a replayed turn's turn.started: the session's previous turn, which did not finish (interrupted, its last model call failed, or it never reached the model). This turn continues after it, and the model is told what happened. Absent when the previous turn finished."`
	RecoveredReason string `json:"recovered_reason,omitempty" doc:"With recovered_from: one sentence saying how that turn ended, such as its last model request getting status 529. The same words the model is told."`
	// Unkept, only on a run's turn.started: settings its agent has no way to
	// keep, which the turn runs without, each one plain sentence.
	Unkept []string `json:"unkept,omitempty" doc:"On a run's turn.started: the settings this turn's agent has no way to keep, so it ran without them, each in one plain sentence, such as Antigravity's own subagents, which it cannot turn off. Show it as a quiet warning. Absent when it kept them all."`
	// CommandsRun and CommandLimit, only on a run's turn.started: whether a
	// command AgentBus runs for this turn (POST /api/v0/commands) may run, and
	// why not (run's commandLimit), decided at launch from the turn's
	// effective limits. A turn.started without CommandsRun (an older runner's)
	// takes no command.
	CommandsRun  bool   `json:"commands_run,omitempty" doc:"On a run's turn.started: a command this turn hands to AgentBus (the run_command tool, a turn of the agent shell) may run, since it would get no more than the turn itself may do. Absent: it is refused, with command_limit saying why."`
	CommandLimit string `json:"command_limit,omitempty" doc:"On a run's turn.started without commands_run: why a command this turn hands to AgentBus would get more than the turn itself may do, such as edits forbidden or the harness's own sandbox."`
	// Wall, only on a run's turn.started: the wall the turn's processes ran
	// in, as the runner built it. Nil for a turn with no wall (Direct).
	// Refused, only on wall.refused: the write the turn's wall refused.
	Refused *WallRefusal `json:"refused,omitempty" doc:"On wall.refused: the write the wall refused, its operation and the process."`
	Wall    *Wall        `json:"wall,omitempty" doc:"On a run's turn.started: the wall every process of this turn ran in, as its runner built it: level copy or sandbox, or level direct (no engine, no settings) for a turn in a Direct folder, which has no wall. Absent on a turn.started stored before 0.6.14 by a Direct turn, and on one no run wrote."`
	// IdempotencyKey and RequestHash, only on the turn.started of a turn
	// started by POST /api/v0/turns with idempotency_key: the client's key,
	// and the SHA-256 of the request's fields, so a retry with the same key
	// finds this turn and a different request under it is refused.
	IdempotencyKey string `json:"idempotency_key,omitempty" doc:"On turn.started: the idempotency_key POST /api/v0/turns was sent with. A retry with the same key returns this turn and starts nothing."`
	RequestHash    string `json:"request_hash,omitempty" doc:"With idempotency_key: the SHA-256, in hex, of the request's fields. A request with the same key and other fields is refused."`
	// Origin, on a run's turn.started: the turn was not typed by the
	// person. Another agent's turn asked for it through the API, or AgentBus
	// started it to deliver the result of work this session asked for. On a
	// session.created or workspace.created: the agent's turn that made it.
	Origin *Origin `json:"origin,omitempty" doc:"On a run's turn.started: who started this turn when the person did not. On session.created and workspace.created: the agent's turn that made it (kind asked). On a program's own event: the agent's turn that wrote it. Absent for what the person started or made."`
	// Replayed, only on model.requested: how many messages of the earlier
	// turn's history the gateway put in front of this request.
	Replayed int `json:"replayed,omitempty" doc:"On model.requested: how many messages of the earlier turn's history the gateway put in front of this request. Absent when it put none."`
	// Edited, only on model.responded: what AgentBus changed in the
	// harness's request before the vendor got it, so the record tells the
	// vendor's answer to the harness's own bytes from its answer to
	// AgentBus's (principle 26).
	Edited []string `json:"edited,omitempty" doc:"On model.responded: what AgentBus changed in the harness's request before the vendor got it, each one word: notes (it put the turn's notes in), history (it put the earlier turn's history in front). Absent when the vendor got the harness's request as sent."`

	// Data, only on a program's own event (kind x.<program>.<name>): the JSON
	// object it sent.
	Data json.RawMessage `json:"data,omitempty" doc:"On a program's own event: the JSON object it sent."`

	Unexpected *Unexpected `json:"unexpected,omitempty" doc:"On schema.unexpected: the unknown shape."`
}

// Command is one shell command the person ran in a session's copy
// (command.ran, retired in 0.5: only in older records).
type Command struct {
	ID   string `json:"id" doc:"The command's id: on command.ended c_ and 16 hex digits, as POST /api/v0/commands, since removed, answered it; on the retired events cmd_ and 16 hex digits."`
	Line string `json:"line" doc:"The command line as sent, run by /bin/sh -c."`
	// The rest only on command.ran.
	ExitCode    int    `json:"exit_code,omitempty" doc:"On command.ran and command.ended: its exit code, or 128 plus the signal that ended it. Absent means 0 (on command.ended, or that it never ran: see state)."`
	TimedOut    bool   `json:"timed_out,omitempty" doc:"On command.ran and command.ended: it ran past its time limit and was ended."`
	Output      string `json:"output,omitempty" doc:"On command.ended: the end of what it wrote to stdout and stderr together, at most 16 KiB."`
	Stdout      string `json:"stdout,omitempty" doc:"On command.ran: what it wrote to stdout, at most 64 KiB, the start kept."`
	Stderr      string `json:"stderr,omitempty" doc:"On command.ran: what it wrote to stderr, at most 64 KiB, the start kept."`
	OutputBytes int64  `json:"output_bytes,omitempty" doc:"On command.ran and command.ended: all the bytes it wrote to stdout and stderr, kept or not."`
	Truncated   bool   `json:"truncated,omitempty" doc:"On command.ran: some output was cut, as stdout or stderr went past 64 KiB."`
	DurationMS  int64  `json:"duration_ms,omitempty" doc:"On command.ran and command.ended: how long it ran."`
}

// TurnChanges is what one turn changed (turn.changed).
type TurnChanges struct {
	Isolated bool   `json:"isolated" doc:"The turn ran in an isolated copy, between two checkpoints: POST /api/v0/turns/{id}/apply can put its changes in the person's folder."`
	From     string `json:"from,omitempty" doc:"The checkpoint the turn started from. In an isolated copy only."`
	To       string `json:"to,omitempty" doc:"The checkpoint the turn ended with. The same as from: the turn changed nothing."`
	Count    int    `json:"count" doc:"The files the turn added, modified or deleted; with truncated, see there."`
	// Truncated: Files is not every change.
	Truncated bool `json:"truncated,omitempty" doc:"files is not every change: files were left out past 1000, or to fit the runner's finish, and count still counts them; or the copy held more files than a checkpoint keeps, and count misses some too."`
	// Partial: taken while the turn may still have run.
	Partial bool `json:"partial,omitempty" doc:"Taken while the turn may still have run, so it may miss later changes."`
	// DiffsCut: some files' diffs were left out, as all diffs together
	// passed 1 MiB.
	DiffsCut       bool          `json:"diffs_cut,omitempty" doc:"Some text files have no diff here: all the turn's diffs together passed 1 MiB, and the later ones were left out (each marked diff_left_out)."`
	DiffsWhy       string        `json:"diffs_why,omitempty" doc:"Why no file has a diff here, when the runner could make none: its git, from AgentBus's tools bundle, is missing (a build without the bundle, and no git on PATH). Fixed wording."`
	ContentLeftOut bool          `json:"content_left_out,omitempty" doc:"Some small text files have no content here, to keep the event small."`
	Error          string        `json:"error,omitempty" doc:"The workspace could not be read at the end of the turn."`
	Files          []ChangedFile `json:"files" doc:"Each changed file, sorted by path."`
}

// ChangedFile is one file a turn changed.
type ChangedFile struct {
	Path   string `json:"path"`
	Change string `json:"change" doc:"added, modified or deleted."`
	Size   int64  `json:"size" doc:"The file at the end; for a deleted file, at the start."`
	SHA256 string `json:"sha256" doc:"The file's SHA-256 at the end; for a deleted file, at the start."`
	// SHA256Before is the file at the start; empty for an added file.
	SHA256Before string  `json:"sha256_before,omitempty" doc:"The file's SHA-256 at the turn's start. Absent for an added file."`
	Diff         *string `json:"diff,omitempty" doc:"The file's unified diff, from the turn's start to its end, for small text files whose earlier content is kept."`
	DiffLeftOut  bool    `json:"diff_left_out,omitempty" doc:"The content changed and no diff is here: a binary file, a link, a file over 256 KiB, past the 1 MiB of all diffs, or its earlier content is no longer kept."`
	Content      *string `json:"content,omitempty" doc:"The whole file at the end, when it is small UTF-8 text."`
}

// Resources is what a run's own processes used, as the OS reported it to
// the runner when it waited for the run's agent (run.ResourcesOf). Nothing
// acts on it: it is recorded and shown.
type Resources struct {
	CPUUserMS   int64 `json:"cpu_user_ms" doc:"CPU time in user mode, in milliseconds: the agent's process and every process under it that ended and whose parent waited for it before the agent exited, summed, as the OS counts it (getrusage of a waited-for child). 0 is a measured 0."`
	CPUSystemMS int64 `json:"cpu_system_ms" doc:"CPU time in the kernel for the same processes, in milliseconds, summed. 0 is a measured 0."`
	// PeakMemoryBytes is nil on a platform whose OS gives no peak (only
	// Linux and macOS do here).
	PeakMemoryBytes *int64 `json:"peak_memory_bytes,omitempty" doc:"The highest peak resident memory of any one of those processes, in bytes: the largest single process, never their sum, so a turn whose tools ran one after another reads as its biggest. Absent when the runner's OS gives none (only Linux and macOS do)."`
}

// Plan is one reading of a subscription's plan usage in one window, from a
// model reply's headers.
type Plan struct {
	Subscription string `json:"subscription" doc:"The plan the call used: the harness whose own login it was, such as claude or codex."`
	Connection   string `json:"connection,omitempty" doc:"Before 0.6.11 only: the connect of the token control kept that the call carried, its connected_at. Such a reading is no longer shown: that token is no longer used. Absent on a call on the tool's own login."`
	Account      string `json:"account,omitempty" doc:"On a call on the tool's own login: the account key of the login, a SHA-256 in hex the runner's probe made from the fields the tool's status command names the account by, so one account on two machines is one key. No account value leaves the runner. Absent when the tool names no account; the reading is then the runner's."`
	Runner       string `json:"runner,omitempty" doc:"On a call on the tool's own login: the machine whose runner's record carried the reading, by its id (con_ and 16 hex digits), set by control. Absent on a reading of control's own relay. A reading stored before 0.7.1 holds the runner's sign-in id (run_...)."`
	Window       string `json:"window" doc:"The vendor's name for the window: 5h or 7d for claude, primary or secondary for codex."`
	// WindowMinutes is the window's length: fixed for claude's named
	// windows, as codex says for its own.
	WindowMinutes int        `json:"window_minutes,omitempty" doc:"The window's length in minutes, such as 300 (5 hours) or 10080 (a week). Absent when the vendor did not say."`
	UsedPercent   float64    `json:"used_percent" doc:"How much of the window is used, 0 to 100, as the vendor says. It can pass 100 when the plan is over its limit."`
	ResetsAt      *time.Time `json:"resets_at,omitempty" doc:"When the window resets, as the vendor says. Absent when it did not say."`
	Status        string     `json:"status,omitempty" doc:"The vendor's own word for the window, such as allowed or rejected (claude). Absent when it sent none."`
}

// Applied is what one apply did (turn.applied and workspace.applied).
type Applied struct {
	Turns []string `json:"turns" doc:"Every turn whose changes the apply carried to the folder, oldest first: the turns after the workspace's last apply, up to the one asked for."`
	// From and To are the changeset range the apply carried, on
	// workspace.applied: from the last applied (or discarded) baseline to the
	// turn's end. Empty on a pre-workspace turn.applied.
	From      string        `json:"from,omitempty" doc:"On workspace.applied: the baseline changeset the apply started from (the last applied or discarded one, or base). Absent on a pre-workspace turn.applied."`
	To        string        `json:"to,omitempty" doc:"On workspace.applied: the changeset the apply carried up to. Absent on a pre-workspace turn.applied."`
	By        *By           `json:"by,omitempty" doc:"Who asked for the apply. Absent for an apply made before 0.5."`
	Result    string        `json:"result" doc:"applied, refused (a file in the folder changed, or the turn cannot be applied: error says why), or failed (the apply did not finish)."`
	Files     []string      `json:"files,omitempty" doc:"The files the apply wrote or removed in the person's folder, sorted."`
	Count     int           `json:"count,omitempty" doc:"How many files the apply wrote or removed. files may list fewer, with truncated."`
	Truncated bool          `json:"truncated,omitempty" doc:"files or conflicts was cut to keep the event small."`
	Pruned    bool          `json:"pruned,omitempty" doc:"The checkpoints before the turn's end were removed."`
	Conflicts []RefusedFile `json:"conflicts,omitempty" doc:"On a refusal: each file in the folder that is neither as it was at the turn's start nor as the turn left it, with why. Nothing was written."`
	Error     string        `json:"error,omitempty" doc:"Why it was refused or failed."`
	// Against is what the apply was planned against (applied.Against): a
	// successful apply resolves these and nothing recorded after its plan.
	Against *applied.Against `json:"against,omitempty" doc:"On workspace.applied: what the apply was planned against, the update in force, the updates with unresolved conflict markers and the paths updates left. A successful apply resolves these only; an update recorded after the plan, by a turn that ran meanwhile, still stands. Absent on an apply recorded before 0.6.10, which resolved all."`
}

// RefusedFile is one file that refused an apply.
type RefusedFile struct {
	Path    string `json:"path"`
	Why     string `json:"why"`
	Markers bool   `json:"markers,omitempty" doc:"The file still holds the conflict markers an update's merge left (<<<<<<< this session ... >>>>>>> your folder), rather than having changed in the folder: the agent combining it in a turn clears it, an update does not."`
}

// PutAway is why AgentBus put a workspace's copy away, or kept it
// (workspace.closed, workspace.kept).
type PutAway struct {
	On     string    `json:"on" doc:"The on that queued the put-away: the built-in one over workspace.applied or workspace.discarded."`
	Event  string    `json:"event" doc:"The record event the on fired on: the apply or discard that settled the workspace."`
	Queued time.Time `json:"queued" doc:"When the put-away was queued."`
	Due    time.Time `json:"due,omitempty" doc:"When it came due: the event's time plus the quiet time of the settings ([workspaces] put_away_after_minutes)."`
	Kept   string    `json:"kept,omitempty" doc:"On workspace.kept: why the copy was kept."`
}

// Why a session was archived or brought back (Event.ArchiveWhy), and why a
// machine removed files (Removed.Why).
const (
	ArchivePerson       = "person"
	ArchiveRetention    = "retention"
	ArchiveMessage      = "message"
	RemovedAgentRemoved = "agent_removed"
)

// Removed is what one machine removed for an archived session or a removed
// agent (files.removed).
type Removed struct {
	Why       string      `json:"reason" doc:"person or retention: the session was archived so. agent_removed: the saved agent was removed."`
	Event     string      `json:"event" doc:"The record event that decided it: the session.archived, or the settings.changed that removed the agent."`
	Agent     ids.AgentID `json:"agent,omitempty" doc:"The removed agent, whose home it is."`
	Home      bool        `json:"home" doc:"The session's own home, or the agent's, was on the machine and was removed."`
	HomeBytes int64       `json:"home_bytes,omitempty" doc:"The disk the home took."`
	HomeGone  bool        `json:"home_gone,omitempty" doc:"The home is not on the machine any more: removed now, by an attempt before whose end was lost, or never there."`
	Copy      bool        `json:"copy" doc:"The workspace's copy was on the machine and was removed."`
	CopyBytes int64       `json:"copy_bytes,omitempty" doc:"The disk the copy took, with its record, caches and temp files."`
	Kept      string      `json:"kept,omitempty" doc:"Why something stayed on purpose, such as a copy another open session of the workspace still uses."`
	Error     string      `json:"error,omitempty" doc:"Why something could not be removed. It is still on the machine."`
}

// Failed is a workspace action that could not finish
// (workspace.failed).
type Failed struct {
	Action string `json:"action" doc:"discard, update or close: the route the request came to."`
	Error  string `json:"error" doc:"Why it failed, in plain words, including when a discard may have changed the copy."`
	By     *By    `json:"by,omitempty" doc:"Who asked, by the kind of token it came with. Never the token itself. Absent on a close AgentBus asked for itself."`
}

// Discarded is what one discard dropped (workspace.discarded).
type Discarded struct {
	// ResetTo is the checkpoint the workspace's copy was reset to: the last
	// applied turn's end checkpoint, or "base" when the workspace was never
	// applied.
	ResetTo string `json:"reset_to,omitempty" doc:"The checkpoint the workspace's copy was reset to: the last applied turn's, or base when never applied."`
	// DroppedTurns are the unapplied turns whose file changes were dropped,
	// oldest first. Their conversation stays in the record.
	DroppedTurns []string `json:"dropped_turns,omitempty" doc:"The unapplied turns whose file changes the discard dropped, oldest first. The conversation stays."`
	By           *By      `json:"by,omitempty" doc:"Who asked for the discard, by the kind of token it came with. Never the token itself."`
}

// Updated is what one update from the folder did (workspace.updated). On a
// clean merge From is the new baseline changeset (the folder's current state,
// which the next Apply diffs against) and To the merged changeset (the copy's
// new head); FoldedTurns are the turns whose changes the merge folded into To,
// so they are no longer applied on their own. On a conflict Conflicts names the
// files and nothing changed.
type Updated struct {
	Result      string   `json:"result" doc:"updated (the folder was merged into the copy), merged (a merge: as updated, with the files in unresolved left holding conflict markers for the agent) or conflict (the same lines changed on both sides; nothing changed)."`
	From        string   `json:"from,omitempty" doc:"On a clean update: the new baseline changeset, the folder as it is now. A later Apply diffs the session's work against it."`
	To          string   `json:"to,omitempty" doc:"On a clean update: the merged changeset the copy now holds."`
	FoldedTurns []string `json:"folded_turns,omitempty" doc:"The turns whose changes the merge folded into the copy's new head, oldest first; they are no longer applied on their own."`
	HeadTurn    string   `json:"head_turn,omitempty" doc:"On a clean update: the workspace's latest unapplied turn, kept as the copy's head. An apply up to it writes the merged changeset (to). Absent when nothing was unapplied."`
	// TheirsCheckpoint and MergedCheckpoint are the copy's own checkpoints of
	// from and to: the merge base of the next update, and the reset point of a
	// discard after the merge is applied.
	TheirsCheckpoint string             `json:"theirs_checkpoint,omitempty" doc:"On a clean update: the copy's checkpoint of the folder as it was read (from)."`
	MergedCheckpoint string             `json:"merged_checkpoint,omitempty" doc:"On a clean update: the copy's checkpoint of the merge (to)."`
	By               *By                `json:"by,omitempty" doc:"Who asked for the update, by the kind of token it came with. Never the token itself."`
	Conflicts        []string           `json:"conflicts,omitempty" doc:"On a conflict: the folder-relative files that conflicted, sorted. Nothing changed; the agent can be asked to resolve them in a turn."`
	Unresolved       []string           `json:"unresolved,omitempty" doc:"On a merge: the folder-relative files that changed on both sides, sorted, now in the copy with both sides between conflict markers."`
	Left             []applied.LeftFile `json:"left,omitempty" doc:"On an update a running turn's agent asked for: the paths its write left as they were (a folder in the way, a nested repository, a file changed while it wrote, a file whose content was replaced and kept), each with what it held then. They are in unresolved too. An apply refuses one that still holds it; a turn that changes the path resolves it."`
	Unmergeable      []string           `json:"unmergeable,omitempty" doc:"On a merge that changed nothing (result conflict): the conflicting files conflict markers cannot show -- not text, a link, or removed on one side -- sorted."`
	Error            string             `json:"error,omitempty" doc:"Why the update failed."`
}

// Previewed is an apply's dry run (changes.previewed): what applying the
// session's changes would do to the person's folder now, nothing written.
type Previewed struct {
	// Turn and Applies are the session's appliable cursor when the preview was
	// taken: the turn it goes up to, and how many apply jobs the session had.
	// The route reuses the preview only while the session's current cursor
	// still equals these, so a new appliable turn or any apply (even a refused
	// one) retakes it, while a not-yet-ended turn or a failed upload -- neither
	// of which is appliable -- does not.
	Applies   int             `json:"applies,omitempty" doc:"How many apply jobs the session had when the preview was taken; part of the cursor it is reused against."`
	Turn      string          `json:"turn,omitempty" doc:"The turn an apply would go up to; POST /api/v0/workspaces/{id}/apply applies the workspace's changes up to it."`
	Turns     []string        `json:"turns,omitempty" doc:"Every turn whose changes that apply would carry, oldest first."`
	Count     int             `json:"count" doc:"Every file the apply would write or remove, and every conflict, counted whole; files may list fewer, with truncated."`
	Truncated bool            `json:"truncated,omitempty" doc:"files is not every file: too many to send, so later ones were left out; count still counts them, so count minus the files listed is how many are not here."`
	DiffsCut  bool            `json:"diffs_cut,omitempty" doc:"Some text files have no diff: all diffs together passed 1 MiB and the later ones were left out (each diff_left_out)."`
	DiffsWhy  string          `json:"diffs_why,omitempty" doc:"Why no file has a diff or line counts here, when the runner could make none: its git, from AgentBus's tools bundle, is missing (a build without the bundle, and no git on PATH). Fixed wording. Each such file is diff_left_out, with added and removed 0."`
	Files     []PreviewedFile `json:"files" doc:"Each file the apply would write or remove, and each conflict, sorted by path."`
	Conflicts []RefusedFile   `json:"conflicts,omitempty" doc:"Each file in the folder that would refuse the apply, with why. Those files are in files too."`
}

// PreviewedFile is one file an apply would change (changes.previewed).
type PreviewedFile struct {
	Path        string  `json:"path"`
	Change      string  `json:"change" doc:"added, modified or deleted, against the folder now."`
	Added       int     `json:"added" doc:"Lines the change adds, as git diff --numstat counts them. 0 when no diff could be made."`
	Removed     int     `json:"removed" doc:"Lines the change removes, as git diff --numstat counts them. 0 when no diff could be made."`
	Diff        *string `json:"diff,omitempty" doc:"git's unified diff from the folder now to what the apply would write, for small text on both sides."`
	DiffLeftOut bool    `json:"diff_left_out,omitempty" doc:"The content changes and no diff is here: binary, a link, over 256 KiB, or past the 1 MiB of all diffs."`
	OldMode     string  `json:"old_mode,omitempty" doc:"The file's permission bits in the folder now, in octal such as 0644, when the apply changes them; with new_mode."`
	NewMode     string  `json:"new_mode,omitempty" doc:"The permission bits the apply leaves, in octal such as 0755, when they change; with old_mode."`
}

// PackageRef names one version of a package (GET /api/v0/packages): what a
// thing made from one keeps as its from.
type PackageRef struct {
	Package string `json:"package" doc:"The package's name: an agent package, as GET /api/v0/packages?kind=agent lists it."`
	Version int    `json:"version" doc:"The package's version the thing was made from."`
}

// By says who asked for something, by the kind of token it came with. Never
// the token itself.
type By struct {
	Kind    string `json:"kind" doc:"person (an API key) or agent (a turn's own token). Only on a note's from: agentbus, for a result AgentBus delivered."`
	Session string `json:"session,omitempty" doc:"agent: the session of the turn whose token asked."`
	Turn    string `json:"turn,omitempty" doc:"agent: the turn whose token asked."`
	// Agent is the saved agent the asking turn ran as, read from its token.
	Agent ids.AgentID `json:"agent,omitempty" doc:"agent: the saved agent the turn whose token asked ran as, read from that token. Absent for a turn named by harness alone, and on events stored before 0.6.14."`
	// KeyID and KeyName: the API key the person asked with, from control's
	// table of them. Never its value.
	KeyID   string `json:"key_id,omitempty" doc:"person: the id of the API key the person asked with. Absent before 0.6.15."`
	KeyName string `json:"key_name,omitempty" doc:"person: the name of the API key the person asked with, as control keeps it. Absent before 0.6.15."`
}

// The kinds of a By.
const (
	ByPerson = "person"
	ByAgent  = "agent"
	// ByAgentBus: a note's message is a result AgentBus delivered
	// (Added.From only).
	ByAgentBus = "agentbus"
)

// HiddenTool is one of a harness's own tools a turn does not get.
type HiddenTool struct {
	Name string `json:"name" doc:"The tool's name, as the harness names it, such as Task."`
	Why  string `json:"why" doc:"Why the turn does not get it, such as replaced by AgentBus tools."`
}

// HistoryStep is one step of own replay's history budget (history.shortened).
type HistoryStep struct {
	From             string `json:"from" doc:"The earlier turn whose history this turn carries."`
	Model            string `json:"model,omitempty" doc:"The model the window is for, from the turn's request."`
	WindowTokens     int    `json:"window_tokens" doc:"The model's assumed context window in tokens (the context view's window_tokens)."`
	BudgetTokens     int    `json:"budget_tokens" doc:"The history budget in tokens: the budget share of window_tokens. Over it, the history is shortened to about half of it."`
	BeforeTokens     int    `json:"before_tokens" doc:"The history's size before the step: a rough count (bytes / 2.66, an image counted as 1,600), not the vendor's."`
	AfterTokens      int    `json:"after_tokens" doc:"The history's size after the step, counted the same way."`
	HeadTokens       int    `json:"head_tokens,omitempty" doc:"The harness's standing context in the history, counted the same way: what the budget never shortens or summarises (Claude Code's context blocks in the first message, codex's context items, OpenCode's system message). Over budget_tokens, the history stays over the budget by it."`
	ResultsShortened int    `json:"results_shortened,omitempty" doc:"Tool results over 2 KiB made a stub: what it was, how it began, and where the agent fetches it back."`
	InputsShortened  int    `json:"inputs_shortened,omitempty" doc:"Tool-call inputs over 2 KiB made a stub the same way."`
	TurnsSummarised  int    `json:"turns_summarised,omitempty" doc:"The oldest turns now in AgentBus's summary: the person's words and the model's last words, cut past 2,000 bytes; a line per tool call; and the newest of the messages the turn was given while it worked, of AgentBus's notes and of the command lines that ran after it, with a line saying how many earlier ones are left out. An earlier summary is kept word for word inside it."`
	TurnsLeftOut     int    `json:"turns_left_out,omitempty" doc:"The oldest turns' logs this step left out of the summary, for one line naming how many turns and their range: the summary stays bounded however long the session runs. Their records stay in full."`
	NewestShortened  bool   `json:"newest_shortened,omitempty" doc:"The newest earlier turn was shortened too, because the history did not fit the budget otherwise: the budget wins over keeping it whole."`
	TurnsWhole       int    `json:"turns_whole,omitempty" doc:"The newer turns besides the newest that are not in the summary (their long tool output may be stubs)."`
}

// Added is one piece of what AgentBus gave a turn besides the person's
// words (context.added).
type Added struct {
	Kind  string `json:"kind" doc:"agents_md, instructions, asked_by, new_copy, mcp_instructions, note, or commands in records from before 0.5."`
	Bytes int    `json:"bytes" doc:"The size of text, in bytes."`
	Text  string `json:"text" doc:"The text as the agent got it."`
	Note  int64  `json:"note,omitempty" doc:"For note: the note's id. Each note is given to one turn, once."`
	// At is a note's place in its turn's conversation: own replay puts it
	// back there in each later model call the agent did not compact
	// (replay/notes.go).
	At int `json:"at,omitempty" doc:"For note: how many messages of the agent's conversation came before it in the model call that first carried it."`
	// Message and From, for a note that carries a message sent to the
	// session while its turn ran (a steer, queue/notes.go).
	Message ids.MessageID `json:"message,omitempty" doc:"For a note that carries a message sent to the session while this turn ran: the message's id (m_ and 16 hex digits). That message's own turn never runs: it ends with reason delivered, and its delivered_to names this turn. Absent for AgentBus's own notes."`
	From    *By           `json:"from,omitempty" doc:"For a note that carries a message: who sent it. kind person (an API key), agent (an agent's turn, with its session, turn and saved agent), or agentbus (the result of work this session asked for, which AgentBus delivered). The text the agent got names the sender the same way."`
}

// The kinds of an Added.
const (
	AddedAgentsMD        = "agents_md"
	AddedInstructions    = "instructions"
	AddedAskedBy         = "asked_by"
	AddedNewCopy         = "new_copy"
	AddedMCPInstructions = "mcp_instructions"
	// AddedNote: a short note AgentBus attached to a running turn, such as
	// that its folder changed. The gateway adds it to the turn's next
	// main-thread model call, and once the vendor accepts that call (a 2xx)
	// records it in a context.added with the call's exchange and its place.
	AddedNote = "note"
	// AddedCommands: the shell commands the person ran in the session since
	// its previous turn (command.ran), with their output. Retired in 0.5:
	// only in older records.
	AddedCommands = "commands"
)

// NoteMark starts every note as the agent gets it, so own replay knows the
// message the gateway added (replay/notes.go, replay/chatcompletions.go).
const NoteMark = "[AgentBus] A note"

// NotePrefix starts a note of AgentBus's own, so the agent never takes it
// for the person's words.
const NotePrefix = NoteMark + " from AgentBus, not from the person: "

// NoteMessage starts a note that carries a message sent to a session while
// its turn worked. Who sent it follows, in words ("from the person"), then
// NoteMessageSent and the rest of the note's first paragraph; the message's
// text comes after a blank line (runner/notes.go, noteText).
const (
	NoteMessage     = NoteMark + " with a message "
	NoteMessageSent = ", sent to this session while you work"
)

// MessageOfNote reads a note that carries a message back: who sent it, in
// the note's own words, and the message's text. ok is false for any other
// text, a note of AgentBus's own (NotePrefix) too. What reads a turn's notes
// back as the conversation knows them reads them through it, so the note's
// layout has one owner.
func MessageOfNote(note string) (who, text string, ok bool) {
	rest, ok := strings.CutPrefix(note, NoteMessage)
	if !ok {
		return "", "", false
	}
	head, text, _ := strings.Cut(rest, "\n\n")
	who, _, ok = strings.Cut(head, NoteMessageSent)
	if !ok {
		return "", "", false
	}
	return who, text, true
}

// NotesGiven are the ids of the notes e gave its turn: e's note pieces, when
// e is a context.added.
func NotesGiven(e Event) []int64 {
	if e.Kind != ContextAdded {
		return nil
	}
	var ids []int64
	for _, a := range e.Added {
		if a.Kind == AddedNote && a.Note > 0 {
			ids = append(ids, a.Note)
		}
	}
	return ids
}

// Origin says who started a turn when the person did not.
type Origin struct {
	Kind string `json:"kind" doc:"asked: another agent's turn started this turn through the API with its turn token. result: AgentBus started this turn to deliver the result of work this session asked for; text is that result. Its prompt starts [AgentBus] This message is from AgentBus, not from the person, and names the agent, the turn, its state and session, the changed files (in at most 20 lines, and one for the rest: in a longer list a folder with many is one line, with how many were added, modified and deleted), and the reply (at most 8 KiB). A review's findings are in its reply. retry: AgentBus started this turn to go on with its session's turn that failed because the model's vendor could not be reached (no connection could be made); turn is that failed turn. It waits before it starts, longer each try, and a turn that fails the same way gets the next try, up to a limit; until the last of them ends, an asker of the session is not told. A turn made later in the session, or a stop of the failed turn, ends a retry that has not started: it reads canceled, and its error says it was not needed and why."`
	// For asked: the session and turn that asked. For result: the session
	// and turn of the work whose result this is.
	Session string `json:"session,omitempty" doc:"asked: the session of the turn that asked. result: the session the work ran in. retry: the turn's own session."`
	Turn    string `json:"turn,omitempty" doc:"asked: the turn that asked. result: the work's turn. retry: the failed turn it goes on with."`
	// TurnKind, for result: the kind of the work's turn. A turn.started
	// stored before 0.4 holds job and job_kind instead.
	TurnKind string `json:"turn_kind,omitempty" doc:"result: turn or review: the kind of the work's turn."`
	Agent    string `json:"agent,omitempty" doc:"result: the saved agent, or harness, that did the work."`
	// ReplyTo, for result: the message the delivered work answers.
	ReplyTo ids.MessageID `json:"reply_to,omitempty" doc:"result: the id of the message the delivered work answers: the latest message its session was given before the work ended, not counting results delivered into it. For an ask_agent session it is the ask (ask_agent's message). Absent for a command's result and for work asked for before 0.6.14."`
}

// Origin kinds.
const (
	OriginAsked  = "asked"
	OriginResult = "result"
	OriginRetry  = "retry"
)

// Sink receives events. Implementations must be safe for concurrent use.
type Sink interface {
	Emit(Event)
}

// JSONLines writes one JSON object per line.
type JSONLines struct {
	mu  sync.Mutex
	enc *json.Encoder
}

func NewJSONLines(w io.Writer) *JSONLines {
	return &JSONLines{enc: json.NewEncoder(w)}
}

// Emit writes the event. An event that cannot be encoded still leaves a line,
// so a reader sees that something happened.
func (j *JSONLines) Emit(e Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	// A line written is a record: no credential reaches it (Clean).
	e, err := e.Clean()
	if err == nil {
		err = j.enc.Encode(e)
	}
	if err != nil {
		_ = j.enc.Encode(Event{ID: e.ID, Kind: e.Kind, Time: e.Time, Session: e.Session,
			Exchange: e.Exchange, Vendor: e.Vendor, Error: "this event could not be encoded"})
	}
}

// Memory keeps events in order. Useful in tests and small programs.
type Memory struct {
	mu     sync.Mutex
	events []Event
}

func (m *Memory) Emit(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, e)
}

// Events returns a copy of what was emitted so far.
func (m *Memory) Events() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.events...)
}

// WallRefusal is one write a turn's wall refused (wall.refused). The path
// is where the write went, outside the turn's own folders: the person's own
// path, kept on the record as a run's folder is.
type WallRefusal struct {
	Path       string `json:"path" doc:"Where the refused write went, as the kernel saw it (a real path: /private/tmp for /tmp on macOS). Empty, with operation and process, on the one wall.refused of a turn whose wall saw no refused write but is incomplete."`
	Operation  string `json:"operation" doc:"The kernel's name of the operation, such as file-write-create or file-write-data."`
	Process    string `json:"process" doc:"The name of the process that tried it, such as bash or node."`
	Count      int    `json:"count,omitempty" doc:"How many refused writes this one stands for, when more than one: paths that differ from path only in a random part of a name (xcrun_db-XXXXXX, a process id), by the same process and operation; and, when expected, every refused write under the same listed path. Path is the first."`
	Expected   bool   `json:"expected,omitempty" doc:"The wall refused this on purpose: a path an agent CLI writes that its harness lists as refused (its config, code, or files a copy of it outside the wall trusts, such as Claude Code's plugins or Codex's sessions), and it works without it. Text says why. Not counted toward a turn's 20."`
	More       int    `json:"more,omitempty" doc:"On the last wall.refused of a turn: how many other refused writes the turn had that were not recorded, past its 20 that were not expected."`
	Incomplete bool   `json:"incomplete,omitempty" doc:"On the last wall.refused of a turn: the wall could not read and keep all of the turn's refused writes (its log stream ended, or did not show the wall's own check writes before and after the command; it was stopped on the way; it kept its most, 1,000; or a write of its report failed), so some may be missing. The turn's command ran as usual. A turn with no refused write read gets one wall.refused that says only this, with no path."`
}

// Wall is the wall a turn's processes ran in (package wall on the runner).
// It names no path: the record reaches control, which knows a person's
// folder by its reference only. The paths are in the settings the runner
// wrote, which Settings hashes.
type Wall struct {
	Level    string `json:"level" doc:"The wall's level: copy or sandbox, where the turn's processes write only its own copy, its private temp folder, the session's folders, the redirected caches and each agent CLI's state, with the network open (sandbox adds the person's permission rules); or direct, a turn with no wall."`
	Engine   string `json:"engine,omitempty" doc:"What built it: srt (sandbox-runtime). Absent for direct."`
	Settings string `json:"settings,omitempty" doc:"The SHA-256, in hex, of the settings the engine was given. Absent for direct."`
}

// KnownCost is a cost as the record and the API state it: nil, unknown, when
// it is incomplete and nothing in it had a price. An incomplete $0 is not a
// lower bound worth stating: it is a call or a sum whose price no one knows
// (#94), so it reads unknown, never $0. A complete $0 is a real $0.
func KnownCost(usd float64, complete bool) *float64 {
	if !complete && usd == 0 {
		return nil
	}
	return &usd
}

// Join is a machine's request to join, on runner.asked and runner.declined:
// what the pending list shows of it, never its code or its token.
type Join struct {
	ID      string     `json:"id" doc:"The request's id (lgn_...), as GET /api/v0/runners lists it under pending."`
	Name    string     `json:"name" doc:"The name the machine gave. Anyone who reaches control may ask to join, so it is the asker's own text: show it as text."`
	Expires *time.Time `json:"expires,omitempty" doc:"On runner.asked: when the request stops waiting."`
	Reason  string     `json:"reason,omitempty" doc:"On runner.declined: refused, withdrawn or expired."`
}

// On is the on an on.registered or on.removed is about: ids and fixed words.
type On struct {
	ID      string `json:"id" doc:"The on's id, as GET /api/v0/ons lists it."`
	Event   string `json:"event" doc:"What it waits for: turn.completed or command.ended."`
	Watches string `json:"watches,omitempty" doc:"The session whose turns it watches. Absent for an on over one turn or command."`
	Subject string `json:"subject,omitempty" doc:"The one turn or command it waits for. Absent for an on over a session."`
	Report  string `json:"report,omitempty" doc:"When an on over a session delivers: done (once the session has nothing in flight) or every (each turn)."`
	Reason  string `json:"reason,omitempty" doc:"On on.removed: why it ended, fired or withdrawn."`
}

// LeftOut names an event of a turn that is not in the record because of its
// size (record.left_out): never any of its content.
type LeftOut struct {
	Event string `json:"event" doc:"The left-out event's id."`
	Kind  Kind   `json:"kind" doc:"The left-out event's kind."`
	Bytes int64  `json:"bytes" doc:"The left-out event's size, in bytes."`
}

// MaxEventBytes is the largest event control's record takes from a runner,
// in parts. A bigger one is told by a record.left_out in its place. 16 MiB:
// storing one takes control about 14 times its size in memory for a moment
// (measured 2026-12-23 on 60 MB: 0.9 GB), and control may be a laptop.
const MaxEventBytes = 16 << 20

// LeftOutText is the fixed words of a record.left_out for an event of n
// bytes.
func LeftOutText(n int64) string {
	return "An event of this turn is not in the record: it is " + strconv.FormatInt(n, 10) + " bytes, and an event may be at most 16 MiB."
}
