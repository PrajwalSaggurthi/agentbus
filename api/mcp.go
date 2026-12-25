package api

// POST /api/v0/mcp: the API as tools, over the Model Context Protocol's
// Streamable HTTP transport, stateless. Each POST carries one JSON-RPC
// message and gets one JSON answer; no session id is issued and no stream is
// held, so nothing outlives the token: a call after the turn's token stopped
// working is refused 401 by ServeHTTP before it gets here.
//
// tools/call is sent back through ServeHTTP as the HTTP request it names, with
// the same Authorization header, Host and client address (tools.go): the
// token check, [agent_api], [limits] and the handler decide it as they decide
// that HTTP call. Nothing here grants anything.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/staysup/agentbus/event"
	"github.com/staysup/agentbus/gateway"
	"github.com/staysup/agentbus/harness"
	"github.com/staysup/agentbus/settings"
	"github.com/staysup/agentbus/toolreg"
)

// mcpVersions are the protocol versions this server speaks, newest first. A
// client asking for another gets the newest, and decides.
var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

// JSON-RPC error codes.
const (
	rpcParse          = -32700
	rpcInvalid        = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
	rpcInternal       = -32603
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// mcpTool is one entry of tools/list.
type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

// textContent is a tool result's one piece of text.
type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []textContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
	// status is the HTTP status of the route a call tool reached, for the
	// record's tool.served only.
	status int
}

// POST /api/v0/mcp
func (a *API) mcp(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "the body could not be read")
		return
	}
	reply := func(id json.RawMessage, result any, e *rpcError) {
		if id == nil {
			id = json.RawMessage("null")
		}
		writeJSON(w, http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: id, Result: result, Error: e})
	}
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] == '[' {
		reply(nil, nil, &rpcError{rpcInvalid, "send one JSON-RPC message per request; batches are not taken"})
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(data, &req); err != nil {
		reply(nil, nil, &rpcError{rpcParse, "the body is not one JSON-RPC message"})
		return
	}
	if req.JSONRPC != "2.0" {
		reply(req.ID, nil, &rpcError{rpcInvalid, "jsonrpc must be 2.0"})
		return
	}
	if len(req.ID) == 0 {
		// A notification, such as notifications/initialized: taken, with
		// no answer, and never run.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if !rpcID(req.ID) {
		// MCP's id is a string or an integer, never null. Anything else is
		// refused before anything runs (found in review: an object id ran
		// a rename).
		reply(nil, nil, &rpcError{rpcInvalid, "id must be a string or an integer"})
		return
	}
	if req.Method == "" {
		// A response to a request this server never sends.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		v := mcpVersions[0]
		if slices.Contains(mcpVersions, p.ProtocolVersion) {
			v = p.ProtocolVersion
		}
		reply(req.ID, map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "agentbus", "version": a.cfg.Build.Version},
			"instructions":    settings.ToolServerInstructions(),
		}, nil)
	case "ping":
		reply(req.ID, map[string]any{}, nil)
	case "tools/list":
		list := a.toolList(r)
		a.toolsListed(r, list)
		reply(req.ID, map[string]any{"tools": list}, nil)
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			reply(req.ID, nil, &rpcError{rpcInvalidParams, "params must be an object with name and arguments"})
			return
		}
		st, ok := a.servedByName(p.Name)
		if !ok {
			res, theirs, err := a.unserved(r, callerOf(r), p.Name, p.Arguments)
			if err != nil {
				res = toolFail("the integration that has this name could not be read; try again")
			}
			if theirs {
				a.toolServed(r, p.Name, res)
				reply(req.ID, res, nil)
				return
			}
			reply(req.ID, nil, &rpcError{rpcInvalidParams, "no such tool; tools/list names them"})
			return
		}
		res := a.callTool(r, st, p.Arguments, string(req.ID))
		a.toolServed(r, st.def.Name, res)
		reply(req.ID, res, nil)
	default:
		reply(req.ID, nil, &rpcError{rpcMethodNotFound, "this server answers initialize, ping, tools/list and tools/call"})
	}
}

// rpcID says id is a JSON string or an integer.
func rpcID(id json.RawMessage) bool {
	var v any
	d := json.NewDecoder(bytes.NewReader(id))
	d.UseNumber()
	if d.Decode(&v) != nil {
		return false
	}
	switch x := v.(type) {
	case string:
		return true
	case json.Number:
		_, err := x.Int64()
		return err == nil
	}
	return false
}

// toolList is the tools r's token sees (caller.lists).
func (a *API) toolList(r *http.Request) []mcpTool {
	c := callerOf(r)
	out := []mcpTool{}
	usable := map[string]bool{} // integrations whose calls can go
	for _, rec := range a.cfg.Integrations.List() {
		usable[rec.Name] = a.integrationNeeds(c, rec) == ""
	}
	for _, st := range a.toolSnap.Load().list {
		title := ""
		if st.def.Run.Kind == toolreg.RunIntegration {
			// STOPGAP until policy on keys: listed to a turn whose rules
			// allow the tool by name (integrations.go).
			if !usable[st.def.Run.Integration] || !a.integrationListed(c, st.def.Name) {
				continue
			}
		} else if st.rt == nil {
			// An app or a call tool has no one route; it is listed when the
			// caller may use the tool server at all, and each call
			// authorizes itself by its route.
			if !listedApp(c) {
				continue
			}
		} else {
			if !c.lists(st.rt) {
				continue
			}
			title = st.rt.summary
		}
		out = append(out, mcpTool{Name: st.def.Name, Title: title, Description: st.def.Description,
			InputSchema: st.def.Inputs, Annotations: st.annot})
	}
	return out
}

// listedApp says an app (a tool with no single route) is in a caller's list.
// Apps are for agents only: a turn token (g.Turn set) whose tool server is on.
// An API key has no turn grant and never sees or runs an
// app; they reach the API directly. (Each app's steps need a turn's folder and
// session, which only a turn token carries.) B16: "tools on" is a gateway rule
// (tool:* not refused), not an [agent_api] switch any more.
func listedApp(c *caller) bool {
	if c.Turn == "" {
		return false
	}
	dec, _ := gateway.DecideTool(c.toolRules(), "tool:*")
	return dec != gateway.Refuse
}

// toolsListed stores the turn's tools.listed at its first tools/list: the
// tools list served it, and the harness's own tools hidden from it
// (harness.Info.Replacements, its whole tools). Only a turn token lists for a turn. Names only.
// A list the store cannot keep is still served: the record misses one event,
// and the service log says so.
func (a *API) toolsListed(r *http.Request, list []mcpTool) {
	g := callerOf(r)
	if g.Turn == "" {
		return
	}
	names := make([]string, 0, len(list))
	for _, t := range list {
		names = append(names, t.Name)
	}
	// A session's next turn that names no agent runs on the session's
	// latest, which its grant leaves empty.
	name := g.Harness
	if name == "" {
		if c, err := a.cfg.Store.Continuation(g.Session); err == nil {
			name = c.Harness
		}
	}
	var hidden []event.HiddenTool
	if h, ok := harness.Get(name); ok {
		for _, r := range h.Info().Replacements {
			if r.Whole() {
				hidden = append(hidden, event.HiddenTool{Name: r.Tool, Why: r.Why})
			}
		}
	}
	e := event.Event{ID: newEventID(), Kind: event.ToolsListed, Time: a.cfg.Now().UTC(), Session: g.Session, Turn: g.Turn,
		Server: harness.ToolServer, Tools: names, ToolsHidden: hidden}
	if _, err := a.cfg.Store.AppendFirst(e); err != nil && a.cfg.Logf != nil {
		a.cfg.Logf("store.error what=%s", e.Kind)
	}
}

// toolServed stores the turn's tool.served for one tool call the tool server
// answered: the tool, whether it answered with an error, and a call tool's
// route status. Only a turn token's calls are a turn's.
func (a *API) toolServed(r *http.Request, name string, res toolResult) {
	g := callerOf(r)
	if g.Turn == "" {
		return
	}
	isErr := res.IsError
	e := event.Event{ID: newEventID(), Kind: event.ToolServed, Time: a.cfg.Now().UTC(), Session: g.Session, Turn: g.Turn,
		ToolName: name, ToolError: &isErr, Status: res.status}
	if _, _, err := a.cfg.Store.Append(e); err != nil && a.cfg.Logf != nil {
		a.cfg.Logf("store.error what=%s", e.Kind)
	}
}

// annotations are MCP's hints for what a tool changes, from the route's HTTP
// method: a GET only reads. readOnly says so. destructiveHint is false for
// every tool: whether a turn may apply is the token's and [agent_api]'s to say,
// and an apply refuses a file the person changed. codex asks for approval
// before a tool marked destructive, and a turn has nobody to ask: it refused
// apply_turn with "MCP tool call requires approval, but approval policy is
// never" (codex-cli 0.164.0, 2026-11-11, the fresh-agent test).
func annotations(readOnly bool) map[string]any {
	return map[string]any{
		"readOnlyHint":    readOnly,
		"destructiveHint": false,
		"idempotentHint":  readOnly,
		"openWorldHint":   false,
	}
}

// callTool sends one tool call through ServeHTTP, as the HTTP request it
// names, and answers what that request answered.
func (a *API) callTool(r *http.Request, st servedTool, args map[string]any, callID string) toolResult {
	if st.def.Run.Kind == toolreg.RunApp {
		// An app is several operations in order: its own runner gates it by
		// name, then runs each step with the caller's token (apps.go). callID is
		// the MCP request id: it tells a retry (same id) from a fresh call.
		return a.runApp(r, st, args, callID)
	}
	if st.def.Run.Kind == toolreg.RunCall {
		// One call the call itself names, gated by its method (callapi.go).
		return a.runCall(r, st, args)
	}
	if st.def.Run.Kind == toolreg.RunIntegration {
		// One tool of an integration's server, with its secret, gated by
		// its name (integrations.go).
		return a.runIntegration(r, st, args)
	}
	fail := func(msg string) toolResult {
		return toolResult{Content: []textContent{{"text", msg}}, IsError: true}
	}
	g := callerOf(r)
	own := g.Session
	method, target, body, why := toolRequestFrom(st.def, args, own)
	if why != "" {
		return fail(why)
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	inner, err := http.NewRequestWithContext(r.Context(), method, target, rd)
	if err != nil {
		return fail("the call could not be made")
	}
	inner.Host, inner.RemoteAddr = r.Host, r.RemoteAddr
	inner.Header.Set("Authorization", r.Header.Get("Authorization"))
	if ua := r.Header.Get("User-Agent"); ua != "" {
		inner.Header.Set("User-Agent", ua)
	}
	if body != nil {
		inner.Header.Set("Content-Type", "application/json")
	}
	// B6: the gate, at the one dispatch point every tool shares, ordered
	// decode -> authorize -> decide -> hold if Ask -> run (toolgate.go). A
	// malformed or unauthorized call is refused at once, never held; an allowed
	// call falls through to run below. Built-in and custom tools pass here alike.
	if ok, result := a.gateToolCall(r, inner, g, st, args); !ok {
		return result
	}
	rec := &toolRecorder{header: http.Header{}}
	// Through the http.Handler, as any request: the route table serves this
	// handler, so a direct call would make the table refer to itself.
	http.Handler(a).ServeHTTP(rec, inner)
	text := strings.TrimSpace(rec.body.String())
	if rec.code >= 400 {
		return fail(toolStatus(rec.code) + ": " + text)
	}
	if text == "" {
		text = toolStatus(rec.code)
	}
	return toolResult{Content: []textContent{{"text", text}}}
}

// toolRecorder keeps the answer of one tool call's request.
type toolRecorder struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (t *toolRecorder) Header() http.Header { return t.header }
func (t *toolRecorder) WriteHeader(code int) {
	if t.code == 0 {
		t.code = code
	}
}
func (t *toolRecorder) Write(b []byte) (int, error) {
	if t.code == 0 {
		t.code = http.StatusOK
	}
	return t.body.Write(b)
}
