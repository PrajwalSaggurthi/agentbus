package event

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/staysup/agentbus/redact"
	"time"
)

// The text fields Redacted runs the redactor over: each says why or how
// something ended, in words that can be copied from a vendor's body, a Go
// error or an agent's stderr.
var redactedFields = []string{
	"Error", "ErrorTail", "StopReason", "RecoveredReason",
	"Changes.Error", "Applied.Error", "Applied.Conflicts.Why", "Failed.Error", "Removed.Error", "Updated.Error",
	"Previewed.Conflicts.Why", "ToolsHidden.Why",
}

// The text fields left as they are, by why.
var keptFields = map[string][]string{
	// The conversation and the person's files: no guess by shape, only the
	// exact credentials AgentBus handled, which the store hides everywhere.
	"conversation": {"Text", "ToolInput", "ToolOutput", "Added.Text", "Context", "Output",
		"Command.Line", "Command.Output", "Command.Stdout", "Command.Stderr", "Commands",
		"Changes.Files.Diff", "Changes.Files.Content", "Previewed.Files.Diff", "Data", "Title", "OldTitle"},
	// Ids, references, hashes and checkpoints AgentBus or a vendor made.
	"ids": {"ID", "Session", "Exchange", "Turn", "Run", "Owner", "Approval", "Runner", "Hold", "ResumeID",
		"From.ID", "From.Turn", "To", "For.ID", "Message", "Origin.ReplyTo", "Added.Message", "Added.From.Session", "Added.From.Turn",
		"Sessions", "Missing", "JobSession", "JobWorkspace", "FolderRef", "Workspace", "Machine", "AgentID", "AgentHome", "Changeset", "Checkpoint",
		"Folders.FolderRef", "MadeFrom.Workspace", "MadeFrom.Checkpoint", "ReplayFrom", "RecoveredFrom", "ReviewsTurn", "ReviewsWorkspace",
		"RequestHash", "RulesVersion", "Command.ID", "Plan.Account", "Plan.Runner",
		"Snapshot.Turns.Turn", "Snapshot.Turns.Changeset", "Snapshot.Turns.Checkpoint", "Snapshot.AppliedTurn",
		"Snapshot.AppliedTo", "Snapshot.Update.From", "Snapshot.Update.To", "Snapshot.Update.HeadTurn",
		"Snapshot.Update.TheirsCheckpoint", "Snapshot.Update.MergedCheckpoint", "Snapshot.MarkedBy",
		"Snapshot.Left.Hash", "Snapshot.Left.Update", "Snapshot.Changed", "Snapshot.Unrecorded",
		"Changes.From", "Changes.To", "Changes.Files.SHA256", "Changes.Files.SHA256Before",
		"Applied.Turns", "Applied.From", "Applied.To", "Applied.By.Session", "Applied.By.Turn",
		"Applied.Against.Update", "Applied.Against.Markers", "Applied.Against.Left.Hash", "Applied.Against.Left.Update",
		"PutAway.On", "PutAway.Event", "Join.ID", "On.ID", "On.Watches", "On.Subject", "Removed.Event", "Discarded.ResetTo", "Discarded.DroppedTurns",
		"Discarded.By.Session", "Discarded.By.Turn", "Failed.By.Session", "Failed.By.Turn",
		"Updated.From", "Updated.To", "Updated.FoldedTurns", "Updated.HeadTurn", "Updated.TheirsCheckpoint",
		"Updated.MergedCheckpoint", "Updated.By.Session", "Updated.By.Turn", "Updated.Left.Hash", "Updated.Left.Update",
		"Previewed.Turn", "Previewed.Turns", "Origin.Session", "Origin.Turn", "Wall.Settings",
		// A secret's version, random (credentials.Files).
		"SecretVersion",
		// The event a record.left_out stands for, by its id.
		"LeftOut.Event",
		// An API key's id, wherever the record names who acted (0.6.15).
		"KeyID", "From.KeyID", "By.KeyID", "By.Session", "By.Turn", "Applied.By.KeyID", "Discarded.By.KeyID", "Failed.By.KeyID", "Updated.By.KeyID", "Added.From.KeyID"},
	// Names and paths: of a model, a tool, a harness, a folder, a file, a
	// setting, a policy entry, a call (method and path, never its query), a
	// host, and the adapter's unknown shapes (names only, adapter.clean).
	"names": {"Vendor", "Client", "Model", "ToolsOffered", "ToolName", "Rule", "Rules", "Server", "Tools",
		"ToolsHidden.Name", "History.Model", "Call", "Host", "Setting", "Keys", "File", "Harness", "Folder",
		"KeyEnv", "Folders.Name", "Folders.Folder", "Refused.Path", "Refused.Process", "Refused.Operation", "Changes.Files.Path", "Applied.Files", "Applied.Conflicts.Path",
		"Applied.Against.Left.Path", "Snapshot.Left.Path", "Updated.Conflicts", "Updated.Unresolved",
		"Updated.Left.Path", "Updated.Unmergeable", "Previewed.Files.Path", "Previewed.Conflicts.Path",
		"Origin.Agent", "Applied.By.Agent", "Discarded.By.Agent", "Failed.By.Agent", "Removed.Agent", "Updated.By.Agent", "Added.From.Agent", "Unexpected.Where", "Unexpected.Value", "Unexpected.Field",
		"Plan.Subscription", "Plan.Connection", "Plan.Window", "Package.Package",
		// A secret's name, never its value.
		"Secret",
		// An integration's name, a package's (packages.NameShape).
		"Integration",
		// A repository's name, from the turn's own request: matched.
		"Repository",
		// Made by the vendor (a tool call's id) or the caller (an idempotency
		// key): matched, though they look like ids.
		"ToolID", "IdempotencyKey",
		// The name a machine gave when it asked to join: the asker's own
		// text, matched.
		"Join.Name",
		// An API key's name, which the person chose: matched, never its value.
		"KeyName", "From.KeyName", "By.KeyName", "By.Agent", "Applied.By.KeyName", "Discarded.By.KeyName", "Failed.By.KeyName", "Updated.By.KeyName", "Added.From.KeyName"},
	// AgentBus's own fixed words.
	"fixed words": {"Kind", "Outcome", "On.Event", "On.Report", "On.Reason", "Join.Reason", "History.From",
		"From.Kind", "For.Kind",
		"Added.Kind", "Edited", "Access", "Mode", "ModelSource", "Policy", "State", "Continuity", "Unkept", "CommandLimit", "Wall.Level", "Wall.Engine",
		"Changes.Files.Change", "Applied.Result", "Applied.By.Kind", "PutAway.Kept", "ArchiveWhy", "Removed.Why", "Removed.Kept", "Discarded.By.Kind",
		"Failed.Action", "Failed.By.Kind", "Updated.Result", "Updated.By.Kind", "Previewed.Files.Change",
		"Origin.Kind", "Origin.TurnKind", "By.Kind", "Added.From.Kind", "SecretSource",
		// What an integration's call does: tool:read, tool:send or tool:delete.
		"IntegrationKind",
		// The kind of the event a record.left_out stands for: a kind a runner
		// sends (jobs.RunnerKinds).
		"LeftOut.Kind",
		// Permission bits AgentBus writes as four octal digits.
		"Previewed.Files.OldMode", "Previewed.Files.NewMode",
		// Why no diff could be made: fixed wording (workspace.DiffsNoGit).
		"Changes.DiffsWhy", "Previewed.DiffsWhy"},
	// A vendor's own words, copied from its reply or the fixed list of its
	// headers in its harness's registry entry (harness.Plan): matched like
	// names.
	"vendor words": {"Usage.ServiceTier", "Usage.Speed", "Usage.InferenceGeo", "Plan.Status"},
}

// ownGroups are the groups whose fields RecordJSON never matches.
var ownGroups = map[string]bool{"ids": true, "fixed words": true}

// Every text field of an event is either redacted or left with a reason, so
// a new field cannot reach the record unplaced.
func TestEveryTextFieldIsPlaced(t *testing.T) {
	placed := map[string]string{}
	for _, f := range redactedFields {
		placed[f] = "redacted"
	}
	for why, fs := range keptFields {
		for _, f := range fs {
			if was, ok := placed[f]; ok {
				t.Errorf("%s is placed twice: %s and %s", f, was, why)
			}
			placed[f] = why
		}
	}
	all := map[string]bool{}
	for _, f := range textFields(reflect.TypeOf(Event{}), "") {
		all[f] = true
		if _, ok := placed[f]; !ok {
			t.Errorf("text field %s is neither redacted nor kept: place it in event/redact.go and this test", f)
		}
	}
	for f := range placed {
		if !all[f] {
			t.Errorf("%s is placed but is no text field of an event", f)
		}
	}
}

// RecordJSON skips exactly the JSON names of the own fields: an own field's
// name is in OwnKeys, and no other field's is, or it would not be matched.
func TestOwnKeysAreTheOwnFields(t *testing.T) {
	own := map[string]bool{}
	for why, fs := range keptFields {
		for _, f := range fs {
			leaf := jsonLeaf(t, f)
			if ownGroups[why] {
				own[leaf] = true
				if !OwnKeys[leaf] {
					t.Errorf("%s (%s) is AgentBus's own but %q is not in OwnKeys", f, why, leaf)
				}
			}
		}
	}
	for why, fs := range keptFields {
		for _, f := range fs {
			if leaf := jsonLeaf(t, f); !ownGroups[why] && OwnKeys[leaf] {
				t.Errorf("%s (%s) is matched but shares %q with an own field", f, why, leaf)
			}
		}
	}
	for _, f := range redactedFields {
		if leaf := jsonLeaf(t, f); OwnKeys[leaf] {
			t.Errorf("%s says why something ended but %q is in OwnKeys", f, leaf)
		}
	}
	for k := range OwnKeys {
		if !own[k] {
			t.Errorf("OwnKeys holds %q, the name of no own field", k)
		}
	}
}

// jsonLeaf is the JSON name of the field at path, a Go field path of Event.
func jsonLeaf(t *testing.T, path string) string {
	ty := reflect.TypeOf(Event{})
	var name string
	for _, p := range strings.Split(path, ".") {
		for ty.Kind() == reflect.Pointer || (ty.Kind() == reflect.Slice && ty != reflect.TypeOf(json.RawMessage{})) {
			ty = ty.Elem()
		}
		f, ok := ty.FieldByName(p)
		if !ok {
			t.Fatalf("no field %s", path)
		}
		name, _, _ = strings.Cut(f.Tag.Get("json"), ",")
		ty = f.Type
	}
	return name
}

// Redacted hides a key in each field it covers, leaves the conversation as
// it is, and never changes the caller's event.
func TestRedactedHidesKeysInEveryReason(t *testing.T) {
	const key = "sk-ant-api03-FAKEfake0123456789FAKEfake"
	why := "refused: invalid x-api-key " + key
	e := Event{
		Error: why, ErrorTail: why, StopReason: why, RecoveredReason: why,
		Changes:     &TurnChanges{Error: why},
		Applied:     &Applied{Error: why, Conflicts: []RefusedFile{{Path: "a", Why: why}}},
		Failed:      &Failed{Error: why},
		Removed:     &Removed{Error: why},
		Updated:     &Updated{Error: why},
		Previewed:   &Previewed{Conflicts: []RefusedFile{{Path: "a", Why: why}}},
		ToolsHidden: []HiddenTool{{Name: "x", Why: why}},
		Text:        why, ToolOutput: why,
	}
	before, _ := json.Marshal(e)
	r := e.Redacted()
	if after, _ := json.Marshal(e); string(after) != string(before) {
		t.Fatal("Redacted changed the caller's event")
	}
	r.Text, r.ToolOutput = "", ""
	if b, _ := json.Marshal(r); strings.Contains(string(b), "FAKEfake") || strings.Count(string(b), "[hidden]") != len(redactedFields) {
		t.Fatalf("redacted event %s, want each of %d reasons hidden", b, len(redactedFields))
	}
	if got := e.Redacted(); got.Text != why || got.ToolOutput != why {
		t.Fatalf("the conversation changed: %q %q", got.Text, got.ToolOutput)
	}
}

// textFields are the paths of t's fields that can hold text: strings, lists
// of strings and raw JSON, through every struct, pointer and list.
func textFields(t reflect.Type, prefix string) []string {
	var out []string
	raw := reflect.TypeOf(json.RawMessage{})
	for t.Kind() == reflect.Pointer || (t.Kind() == reflect.Slice && t != raw) {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct || t == reflect.TypeOf(time.Time{}) {
		return nil
	}
	for i := range t.NumField() {
		f := t.Field(i)
		p := prefix + f.Name
		ft := f.Type
		for ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft == raw, ft.Kind() == reflect.String,
			ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.String:
			out = append(out, p)
		default:
			out = append(out, textFields(ft, p+".")...)
		}
	}
	return out
}

// r3#12: the JSON-lines sink (cmd/abgateway's) writes what the store would:
// a known value hidden in every field, and a credential's shape in an error.
// Made up.
func TestJSONLinesWritesClean(t *testing.T) {
	const key = "FAKEjsonLines0123456789abcdef"
	redact.Known.Remember(key)
	var out bytes.Buffer
	NewJSONLines(&out).Emit(Event{ID: "e1", Kind: ModelResponded, Text: "you sent " + key,
		Error: "refused sk-ant-api03-FAKEjsonLinesShape0123456789"})
	if s := out.String(); strings.Contains(s, "FAKEjsonLines") || !strings.Contains(s, "[hidden]") {
		t.Fatalf("wrote %s", s)
	}
}

// Codex round 5, #2: a known value that is the start of a longer key does not
// hide the prefix the longer key's shape needs, in an event's error: both are
// matched on the text as it is. Made up.
func TestKnownPrefixOfALongerKey(t *testing.T) {
	redact.Known.Remember("sk-proj-FAKEprefix0123456789")
	e, err := Event{ID: "e1", Kind: ModelResponded, Error: "refused sk-proj-FAKEprefix0123456789FAKEsuffix0123456789 here"}.Clean()
	if err != nil || e.Error != "refused [hidden] here" {
		t.Fatalf("Error = %q, %v", e.Error, err)
	}
}
