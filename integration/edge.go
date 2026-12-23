package integration

// The edge: the one place a call leaves for an integration's service with
// its secret. Every request is built in this package, never copied from a
// turn's: the only headers on it are the integration's fixed ones, the
// transport's own, the few a pass-through takes, each checked, and the
// secret, which credentials.Header puts on a call to the
// endpoint's host only. A redirect is never followed. Reply headers are
// dropped: an MCP answer reaches the turn as the result's text, through
// the redactor; a pass-through's answer gets only a Content-Type of a
// fixed list and AgentBus's own Cache-Control, and its body passes the
// redactor whole, and one it would change is not passed on; a non-2xx
// answer reaches the turn as fixed words with its status, never the
// service's body. A git service's answer is the one passed on unread
// (git.go), and only with git's own type.
//
// The MCP client is the official Go SDK (github.com/modelcontextprotocol/
// go-sdk): each call is one short session, initialize then the call, so
// nothing outlives it.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/redact"
)

// Limits of one call: sizes only. MCP: one size limit. HTTP: a body and an
// answer, each bounded. git has none: its bodies are streamed, never held.
//
// No time limit of the edge's own: product code ends work on time only by
// a limit from a handed-in clock (package clock's rule, 6af4f54), which the
// time-limits design has not built yet. A call ends when the turn's request
// ends: the agent's tool call or git's connection closing, or the turn's
// token revoked.
const (
	MaxMCPAnswer  = 4 << 20
	MaxHTTPBody   = 256 << 20
	MaxHTTPAnswer = 1 << 30
)

// Edge makes the calls. Secrets is control's store; Via, when set, is the
// Sender that carries each keyed request (a test's, trusting its own
// roots), else defaultVia; Version names AgentBus in the User-Agent. A
// request with the secret on it is sent only by the store's Call, through
// a Sender: no round tripper of the edge's holds it.
type Edge struct {
	Secrets credentials.Store
	Via     *credentials.Sender
	Version string
}

// defaultVia sends the integrations' calls: Go's default settings
// (credentials.NewSender), as http.DefaultTransport has them.
var defaultVia = credentials.NewSender(credentials.SenderOptions{})

// Refused is a call refused at the edge, or one that failed, in fixed words
// fit for the agent and the record. It never quotes Go's own error.
type Refused struct {
	Why string
	// NotSent: nothing left for the service.
	NotSent bool
	// Status, on a pass-through answered but not passed on: the status the
	// turn's answer takes, with Why as its words.
	Status int
	// Cut, on a git answer passed on in part: it ended before it was
	// whole, so the turn's connection must end too, never as if it were.
	Cut bool
}

func (e *Refused) Error() string { return e.Why }

// How a call the service did not take ended, in fixed words: one sentence
// each, chosen by the status alone. A 403 is not always about the token
// (GitHub answers one to a rate limit too), so its words leave that open.
const (
	refusedToken   = "the integration's service refused the token (401); set the integration's secret again, with a token the service takes"
	refusedRequest = "the integration's service refused the request (403); the token may not be allowed to do this, or the service may have another reason, such as a rate limit"
	unreachable    = "the integration's service could not be reached: no answer came from it"
	unreadable     = "the integration's service answered in a way AgentBus does not read"
)

// refusedBy is the words of a status that refuses the token or what it may
// do, or "".
func refusedBy(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return refusedToken
	case http.StatusForbidden:
		return refusedRequest
	}
	return ""
}

// Answer is what one MCP tool call answered.
type Answer struct {
	Text    string // the result's text, redacted
	IsError bool   // the tool answered with an error
	Status  int    // the HTTP status of the last answer the service sent
	Bytes   int64  // the bytes the service sent, all requests of the call
}

// secretFor is rec's secret's name and the version rec is bound to, if
// that secret is set: a call with none is refused before any request. The
// version is checked again where the value is read (credentials.Header.
// Version), so a secret set again since rec was read is never sent.
func (e *Edge) secretFor(rec Record) (credentials.Name, string, error) {
	n, st, err := e.secretStatus(rec)
	if err != nil {
		return credentials.Name{}, "", err
	}
	switch {
	case rec.SecretVersion == "":
		return credentials.Name{}, "", &Refused{Why: "the integration is bound to no version of its secret; remove it and add it again", NotSent: true}
	case st.Version != rec.SecretVersion:
		return credentials.Name{}, "", &Refused{Why: "the secret " + n.String() + " " + credentials.NotBound, NotSent: true}
	}
	return n, rec.SecretVersion, nil
}

// secretStatus is rec's secret's name and status, if it is set.
func (e *Edge) secretStatus(rec Record) (credentials.Name, credentials.Status, error) {
	n, err := credentials.ParseName(rec.Secret)
	if err != nil {
		return credentials.Name{}, credentials.Status{}, &Refused{Why: "the integration names no secret it can use", NotSent: true}
	}
	if e.Secrets == nil {
		return credentials.Name{}, credentials.Status{}, &Refused{Why: "this service keeps no secrets: it is not control", NotSent: true}
	}
	st, err := e.Secrets.Status(n)
	switch {
	case err != nil:
		return credentials.Name{}, credentials.Status{}, &Refused{Why: "the secret " + n.String() + " could not be read", NotSent: true}
	case st.Unusable:
		return credentials.Name{}, credentials.Status{}, &Refused{Why: "the secret " + n.String() + " kept on control cannot be used; set it again", NotSent: true}
	case !st.Set:
		return credentials.Name{}, credentials.Status{}, &Refused{Why: "no secret " + n.String() + " is set; the person sets it with PUT /api/v0/secrets/" + n.String(), NotSent: true}
	}
	return n, st, nil
}

// Bind is rec bound to the version of its secret kept now: an add binds
// the record it keeps, and a set of the secret while it is kept binds it
// again. Every call of rec takes that version only (secretFor).
func (e *Edge) Bind(rec Record) (Record, error) {
	_, st, err := e.secretStatus(rec)
	if err != nil {
		return rec, err
	}
	rec.SecretVersion = st.Version
	return rec, nil
}

// errNotSent is the carrier's error for a request that never left: the
// store refused its secret before the round trip (carrier.why says why).
var errNotSent = errors.New("integration: secret refused, nothing sent")

// carrier is the round tripper of one call: each request gets the fixed
// headers and the secret, on the endpoint's host only, and each answer is
// counted and bounded.
type carrier struct {
	edge    *Edge
	own     *credentials.Sender // the form's own Sender; nil: defaultVia
	secret  credentials.Name
	version string // the only version of secret it takes
	host    string
	basic   string
	headers map[string]string
	limit   int64

	mu     sync.Mutex
	sent   bool
	status int
	// answered is the status of the last request, 0 while it has no answer:
	// what refusal words the call's end by. A DELETE is not counted: the MCP
	// client ends a session it could not start with one, after the answer
	// that says why.
	answered int
	bytes    int64
	why      string // a refusal of the secret, in fixed words
}

func (c *carrier) via() *credentials.Sender {
	if c.edge.Via != nil {
		return c.edge.Via
	}
	if c.own != nil {
		return c.own
	}
	return defaultVia
}

func (c *carrier) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	for k, v := range c.headers {
		out.Header.Set(k, v)
	}
	out.Header.Set("User-Agent", "agentbus/"+c.edge.Version)
	counts := r.Method != http.MethodDelete
	if counts {
		c.mu.Lock()
		c.answered = 0
		c.mu.Unlock()
	}
	// The store sends the call (credentials.Call), and says whether it
	// left: an error that wraps credentials.ErrNotSent was refused before
	// the round trip started (the secret missing, unreadable, not the
	// version bound, a token of AgentBus's), so nothing reached the
	// service. Any other error is the round trip's own: maybe sent.
	var resp *http.Response
	if err := c.edge.Secrets.Use(c.secret, credentials.Call{Req: out, Host: c.host, Basic: c.basic, Version: c.version,
		Via: c.via(), Reply: &resp}); err != nil {
		if !errors.Is(err, credentials.ErrNotSent) {
			c.mu.Lock()
			c.sent = true
			c.mu.Unlock()
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			return nil, err
		}
		var m *credentials.Missing
		c.mu.Lock()
		switch {
		case errors.As(err, &m) && m.Why == credentials.NotBound:
			c.why = "the secret " + c.secret.String() + " " + m.Why
		case m != nil:
			c.why = m.Why
		default:
			c.why = "the secret " + c.secret.String() + " could not be used"
		}
		c.mu.Unlock()
		return nil, errNotSent
	}
	c.mu.Lock()
	c.sent = true
	c.mu.Unlock()
	c.mu.Lock()
	c.status = resp.StatusCode
	if counts {
		c.answered = resp.StatusCode
	}
	c.mu.Unlock()
	resp.Body = &counted{rc: resp.Body, c: c}
	return resp, nil
}

// counted counts an answer's bytes against the call's limit.
type counted struct {
	rc io.ReadCloser
	c  *carrier
}

var errTooLarge = errors.New("integration: answer too large")

func (b *counted) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	b.c.mu.Lock()
	b.c.bytes += int64(n)
	over := b.c.limit > 0 && b.c.bytes > b.c.limit
	b.c.mu.Unlock()
	if over {
		return n, errTooLarge
	}
	return n, err
}

func (b *counted) Close() error { return b.rc.Close() }

func (c *carrier) client() *http.Client {
	return &http.Client{Transport: c, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// refusal is the call's end in fixed words, from what the carrier saw.
func (c *carrier) refusal(ctx context.Context, err error) *Refused {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.why != "":
		return &Refused{Why: c.why, NotSent: !c.sent}
	case refusedBy(c.answered) != "":
		return &Refused{Why: refusedBy(c.answered)}
	case errors.Is(err, errTooLarge) || (c.limit > 0 && c.bytes > c.limit):
		return &Refused{Why: "the integration's answer is larger than AgentBus takes (" + strconv.FormatInt(c.limit>>20, 10) + " MiB)"}
	case ctx.Err() != nil:
		return &Refused{Why: "the call was ended before the integration's service answered", NotSent: !c.sent}
	case c.answered == 0:
		return &Refused{Why: unreachable, NotSent: !c.sent}
	}
	return &Refused{Why: unreadable}
}

func (e *Edge) mcpCarrier(rec Record) (*carrier, error) {
	if rec.MCP == nil {
		return nil, &Refused{Why: "the integration has no MCP server", NotSent: true}
	}
	n, version, err := e.secretFor(rec)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rec.MCP.Endpoint)
	if err != nil || u.Host == "" {
		return nil, &Refused{Why: "the integration's endpoint cannot be read", NotSent: true}
	}
	return &carrier{edge: e, secret: n, version: version, host: u.Host, headers: rec.MCP.Headers, limit: MaxMCPAnswer}, nil
}

// session opens one MCP session with rec's server through c.
func (e *Edge) session(ctx context.Context, rec Record, c *carrier) (*mcp.ClientSession, error) {
	client := mcp.NewClient(&mcp.Implementation{Name: "agentbus", Version: e.Version}, nil)
	return client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: rec.MCP.Endpoint, HTTPClient: c.client(), MaxRetries: -1, DisableStandaloneSSE: true,
	}, nil)
}

// ListToolsName is the name discovery is recorded by: MCP's own method.
const ListToolsName = "tools/list"

// Listed is what ListTools read: the record filled, the tools the server
// did not list, those refused, and what the service sent.
type Listed struct {
	Record  Record
	Missing []string // the package names them, the server did not list them
	Refused []string // listed with a credential in their description or schema
	Status  int
	Bytes   int64
}

// ListTools reads the tools rec's server lists, with the secret: each tool
// of rec's that the server lists gets its description and input schema.
//
// A tool whose description or input schema holds a credential AgentBus
// knows (redact.Known: the integration's own secret, its Basic form, every
// token this process handled) is refused, not redacted: it is not kept and
// not served (review P1, 2026-12-21). A schema with a part hidden would no
// longer say what the tool takes (an enum, a default, a pattern), and a
// server that hands the secret back in its tools is not trusted with them.
func (e *Edge) ListTools(ctx context.Context, rec Record) (Listed, error) {
	c, err := e.mcpCarrier(rec)
	if err != nil {
		return Listed{}, err
	}
	sent := func(l Listed) Listed {
		c.mu.Lock()
		defer c.mu.Unlock()
		l.Status, l.Bytes = c.status, c.bytes
		return l
	}
	s, err := e.session(ctx, rec, c)
	if err != nil {
		return sent(Listed{}), c.refusal(ctx, err)
	}
	defer s.Close()
	listed := map[string]*mcp.Tool{}
	for t, err := range s.Tools(ctx, nil) {
		if err != nil {
			return sent(Listed{}), c.refusal(ctx, err)
		}
		listed[t.Name] = t
	}
	out := rec
	m := *rec.MCP
	m.Tools = nil
	var l Listed
	for _, t := range rec.MCP.Tools {
		got, ok := listed[t.Name]
		if !ok {
			l.Missing = append(l.Missing, t.Name)
			m.Tools = append(m.Tools, t)
			continue
		}
		raw, err := json.Marshal(got.InputSchema)
		if err != nil {
			raw = []byte("{}")
		}
		if _, held := redact.Known.HideJSON(raw, nil); held || redact.Known.Hide(got.Description) != got.Description {
			l.Refused = append(l.Refused, t.Name)
			m.Tools = append(m.Tools, t) // kept unlisted: no inputs, not served
			continue
		}
		schema := map[string]any{}
		_ = json.Unmarshal(raw, &schema)
		if schema["type"] != "object" {
			schema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		if _, ok := schema["properties"].(map[string]any); !ok {
			schema["properties"] = map[string]any{}
		}
		t.Description = redact.String(got.Description)
		t.Inputs = schema
		m.Tools = append(m.Tools, t)
	}
	out.MCP = &m
	l.Record = out
	return sent(l), nil
}

// CallTool calls one tool of rec's server, with the secret, and answers
// what it answered. err is a *Refused: the call was refused at the edge or
// failed, and Answer holds what was counted.
func (e *Edge) CallTool(ctx context.Context, rec Record, tool string, args map[string]any) (Answer, error) {
	// The package's checks of the arguments, before anything leaves.
	if why := rec.CheckArgs(tool, args); why != "" {
		return Answer{}, &Refused{Why: why, NotSent: true}
	}
	c, err := e.mcpCarrier(rec)
	if err != nil {
		return Answer{}, err
	}
	answer := func() Answer {
		c.mu.Lock()
		defer c.mu.Unlock()
		return Answer{Status: c.status, Bytes: c.bytes}
	}
	s, err := e.session(ctx, rec, c)
	if err != nil {
		return answer(), c.refusal(ctx, err)
	}
	defer s.Close()
	if args == nil {
		args = map[string]any{}
	}
	res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return answer(), c.refusal(ctx, err)
	}
	a := answer()
	a.IsError = res.IsError
	a.Text = redact.String(resultText(res))
	return a, nil
}

// resultText is a tool result as text: its text parts, then its structured
// content when it has no text. A part of another kind is named, not kept.
func resultText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		switch v := c.(type) {
		case *mcp.TextContent:
			parts = append(parts, v.Text)
		case *mcp.EmbeddedResource:
			if v.Resource != nil && v.Resource.Text != "" {
				parts = append(parts, v.Resource.Text)
			} else {
				parts = append(parts, "[a resource the integration answered is left out]")
			}
		default:
			parts = append(parts, "[a part the integration answered that is not text is left out]")
		}
	}
	if len(parts) == 0 && res.StructuredContent != nil {
		if b, err := json.Marshal(res.StructuredContent); err == nil {
			parts = append(parts, string(b))
		}
	}
	return strings.Join(parts, "\n")
}
