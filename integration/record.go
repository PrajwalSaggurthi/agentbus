// Package integration is the integrations block: another service an agent
// reaches through the tools edge on control, with a secret control adds and
// the turn never holds. An integration is data: a name, the service's MCP
// endpoint and the tools it offers there, each with its kind; optionally
// an HTTP form, paths of a request/response API passed through as they are;
// and optionally a git form, the service's repositories reached with git
// itself (git.go). No code here names a service: GitHub is a package
// (packages, kind integration) that fills this record.
//
// No integration gets an adapter of its own: each form is a pass-through,
// git's too, and a git host is configuration here: an endpoint and a user
// name for its secret. What a push may do there is the host's to say.
//
// Who may use an integration's tools is the policy's to say, never the
// integration's: it holds no list of agents. Until policy on keys lands, the
// turn's rules by tool name decide (<integration>_<tool>), as for every
// AgentBus tool: that is the stopgap (api/integrations.go).
//
// The secret is always integration/<name> in control's secret store
// (credentials.Store). One place adds it to a call (edge.go): a request built
// here, copying no header of the turn's, through credentials.Header, which
// refuses any host but the endpoint's. No header reaches an event, a log or
// a file.
package integration

import (
	"net"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/staysup/agentbus/credentials"
	"github.com/staysup/agentbus/redact"
)

// The kinds of a call, as a package labels each tool and path: what it does
// with the person's authority at the service. A tool the package lists with
// no kind takes KindDelete, the most a call could do.
const (
	KindRead   = "tool:read"
	KindSend   = "tool:send"
	KindDelete = "tool:delete"
)

// Kinds are the kinds, in order.
var Kinds = []string{KindRead, KindSend, KindDelete}

// The auth an HTTP form's endpoint takes.
const (
	AuthBearer = "bearer"
	AuthBasic  = "basic"
)

// Limits.
const (
	MaxTools   = 200
	MaxPaths   = 32
	MaxHeaders = 16
	// MaxName bounds an integration's name, so each tool's name,
	// <name>_<tool>, fits a tool's (toolreg.MaxName).
	MaxName = 32
)

// Record is one integration as control keeps it.
type Record struct {
	Name  string `json:"name" doc:"The integration's name: small letters only, at most 32, such as github. Its tools are named <name>_<tool>, and its secret is integration/<name>."`
	Title string `json:"title,omitempty" doc:"What a person calls it, such as GitHub."`
	// Secret is integration/<name>, always: one owner of the fact.
	Secret string `json:"secret" doc:"The name of the secret control adds to each call, integration/<name>, set with PUT /api/v0/secrets/integration/<name>. Never its value."`
	// SecretVersion is the one version of the secret its calls take
	// (credentials.Header.Version): the version kept when it was added, or
	// set since while it was kept. A request uses the version of the record
	// it started with, so a request of an integration removed and added
	// again never takes the new one's secret to the old one's host.
	SecretVersion string    `json:"secret_version,omitempty" doc:"The version of the secret this integration is bound to: the one kept when it was added, or set since while it was kept. A call takes that version only: one started before the secret changed is refused at the edge, and nothing is sent; call again."`
	MCP           *MCP      `json:"mcp,omitempty" doc:"The service's MCP server, and the tools offered from it."`
	HTTP          *HTTP     `json:"http,omitempty" doc:"Paths of a request/response API passed through as they are. Never git's smart HTTP: that is the git form."`
	Git           *Git      `json:"git,omitempty" doc:"The service's git repositories: a turn's git reaches them through control, which adds the secret and passes the bytes on. What a push may do is the service's to say, by its own rules and the token's rights."`
	From          *From     `json:"from,omitempty" doc:"The package it was made from: its name and version."`
	Added         time.Time `json:"added" doc:"When it was added."`
}

// MCP is an integration's MCP server.
type MCP struct {
	Endpoint string                `json:"endpoint" doc:"The server's Streamable HTTP address: https, or http on loopback."`
	Headers  map[string]string     `json:"headers,omitempty" doc:"Fixed headers sent on each call, such as a server's own switches. Never a credential: control adds the secret."`
	Tools    []ServerTool          `json:"tools" doc:"The tools offered, each with its kind. A tool the server lists that is not here is not offered."`
	Checks   map[string][]ArgCheck `json:"checks,omitempty" doc:"Checks of a tool's arguments, by the tool's name at the server: each call must pass every check of its tool, or it is refused at the edge and nothing is sent."`
}

// ArgCheck is one check of a tool call's arguments, as package data: the
// arguments named in Args, put together, must match one of Match. No code
// here knows a service; GitHub's package says, for create_pull_request,
// that {owner}/{repo} is the configured repository, {head} an agent/*
// branch and {base} one of its bases (review P1, 2026-12-21).
type ArgCheck struct {
	Args  string   `json:"args" doc:"The arguments put together: text with each {name} replaced by the argument of that name, which must be text, such as {owner}/{repo}. A call without one of them, or with one that is not text, is refused."`
	Match []string `json:"match" doc:"The patterns the whole must match one of: * stands for any text with no slash, as in a path, such as agent/*."`
}

// ServerTool is one tool of an integration's server.
type ServerTool struct {
	Name        string         `json:"name" doc:"The tool's name at the server, such as create_pull_request. A turn calls it as <integration>_<name>."`
	Kind        string         `json:"kind" doc:"What it does, from the package: tool:read, tool:send or tool:delete."`
	Description string         `json:"description,omitempty" doc:"The server's description, read when the integration was added."`
	Inputs      map[string]any `json:"inputs,omitempty" doc:"The server's input schema, read when the integration was added. Absent: the server did not list the tool then, and it is not served."`
}

// HTTP is an integration's pass-through form.
type HTTP struct {
	Endpoint string     `json:"endpoint" doc:"The service's base address: https, or http on loopback. A path is passed to <endpoint>/<path>."`
	Auth     string     `json:"auth" doc:"How the secret goes on a call: bearer (Authorization: Bearer) or basic (Authorization: Basic, with user)."`
	User     string     `json:"user,omitempty" doc:"With basic: the user name, such as x-access-token."`
	Paths    []HTTPPath `json:"paths" doc:"The paths passed through, each with its kind. Any other is refused."`
}

// HTTPPath is one path an HTTP form passes through.
type HTTPPath struct {
	Name   string `json:"name" doc:"The name the rules decide it by, as <integration>_<name>, such as git_push."`
	Method string `json:"method" doc:"GET or POST."`
	Match  string `json:"match" doc:"The path under the endpoint, as a pattern: * stands for one part with no slash, such as */*/git-receive-pack."`
	Kind   string `json:"kind" doc:"What it does: tool:read, tool:send or tool:delete."`
}

// Git is an integration's git form: the service's repositories, reached with
// git itself through the edge. A turn reads them as <name>_git_read and
// pushes as <name>_git_push.
type Git struct {
	Endpoint string `json:"endpoint" doc:"Where the service serves git's smart HTTP: https, or http on loopback, such as https://github.com. A repository is <endpoint>/<owner>/<repo>.git."`
	User     string `json:"user" doc:"The user name the secret goes with, as Basic, such as x-access-token."`
}

// The names a git form's calls are decided by: <integration>_git_read for
// a clone, a fetch and the refs list git reads before either and before a
// push, <integration>_git_push for a push.
const (
	GitRead = "git_read"
	GitPush = "git_push"
)

// GitInput is a git form as a create sends it.
type GitInput struct {
	Endpoint string `json:"endpoint" doc:"Where the service serves git's smart HTTP, such as https://github.com."`
	User     string `json:"user" doc:"The user name the secret goes with, as Basic, such as x-access-token."`
}

// From is the package an integration was made from.
type From struct {
	Package string `json:"package" doc:"The package's name."`
	Version int    `json:"version" doc:"Its version."`
}

// Input is the body of an integration's create: what a package's spec
// holds. Tools are by name, each with its kind.
type Input struct {
	Name  string     `json:"name" doc:"The integration's name: small letters only, at most 32, such as github."`
	Title string     `json:"title,omitempty" doc:"What a person calls it."`
	MCP   *MCPInput  `json:"mcp,omitempty" doc:"The service's MCP server and its tools."`
	HTTP  *HTTPInput `json:"http,omitempty" doc:"Paths of a request/response API passed through as they are."`
	Git   *GitInput  `json:"git,omitempty" doc:"The service's git repositories, reached with git itself."`
}

// MCPInput is an MCP form as a create sends it.
type MCPInput struct {
	Endpoint string                `json:"endpoint" doc:"The server's Streamable HTTP address: https, or http on loopback."`
	Headers  map[string]string     `json:"headers,omitempty" doc:"Fixed headers sent on each call. Never a credential."`
	Tools    map[string]string     `json:"tools" doc:"The tools offered, by their name at the server, each with its kind: tool:read, tool:send or tool:delete. An empty kind is tool:delete."`
	Checks   map[string][]ArgCheck `json:"checks,omitempty" doc:"Checks of a tool's arguments, by the tool's name at the server (one of tools): every check of a call's tool must pass, or the call is refused at the edge and nothing is sent."`
}

// HTTPInput is an HTTP form as a create sends it.
type HTTPInput struct {
	Endpoint string     `json:"endpoint" doc:"The service's base address."`
	Auth     string     `json:"auth" doc:"bearer or basic."`
	User     string     `json:"user,omitempty" doc:"With basic: the user name."`
	Paths    []HTTPPath `json:"paths" doc:"The paths passed through."`
}

// Invalid says why an input was refused, naming the field.
type Invalid struct{ Field, Why string }

func (e *Invalid) Error() string {
	if e.Field == "" {
		return e.Why
	}
	return e.Field + ": " + e.Why
}

func bad(field, why string) *Invalid { return &Invalid{Field: field, Why: why} }

var (
	nameShape = regexp.MustCompile(`^[a-z]{1,32}$`)
	// partShape is a tool's or a path's name after <integration>_: the
	// whole must be a tool name, <verb>_<noun> in small letters
	// (toolreg's nameShape).
	partShape   = regexp.MustCompile(`^[a-z]+(_[a-z]+)*$`)
	headerShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)
	userShape   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// refusedHeaders are headers a package may not fix: the credential's, the
// transport's and MCP's own.
var refusedHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "cookie": true, "host": true,
	"content-type": true, "content-length": true, "content-encoding": true, "transfer-encoding": true,
	"connection": true, "accept": true, "user-agent": true, "mcp-session-id": true, "mcp-protocol-version": true,
	"last-event-id": true,
}

// SecretOf is the name of an integration's secret: integration/<name>.
func SecretOf(name string) (credentials.Name, error) {
	return credentials.NameOf("integration", name)
}

// ToolName is the name a turn calls an integration's tool or path by:
// <integration>_<part>.
func ToolName(integration, part string) string { return integration + "_" + part }

// Check checks in and makes the record it describes, with no tool read from
// the server yet. Every refusal names its field.
func Check(in Input) (Record, error) {
	if !nameShape.MatchString(in.Name) {
		return Record{}, bad("name", "must be small letters only, 1 to 32, such as github")
	}
	if len(in.Title) > 100 || strings.ContainsAny(in.Title, "\r\n") {
		return Record{}, bad("title", "must be at most 100 bytes on one line")
	}
	if in.MCP == nil && in.HTTP == nil && in.Git == nil {
		return Record{}, bad("", "an integration has mcp, http, git or more than one")
	}
	sec, err := SecretOf(in.Name)
	if err != nil {
		return Record{}, bad("name", "must be small letters only, 1 to 32, such as github")
	}
	rec := Record{Name: in.Name, Title: in.Title, Secret: sec.String()}
	names := map[string]string{} // a tool's or path's name -> its field
	if m := in.MCP; m != nil {
		if why := checkEndpoint(m.Endpoint); why != "" {
			return Record{}, bad("mcp.endpoint", why)
		}
		if len(m.Headers) > MaxHeaders {
			return Record{}, bad("mcp.headers", "at most "+strconv.Itoa(MaxHeaders)+" headers")
		}
		for _, k := range sortedKeys(m.Headers) {
			field := "mcp.headers." + k
			if !headerShape.MatchString(k) {
				return Record{}, bad(field, "a header's name is letters, digits and -")
			}
			if refusedHeaders[strings.ToLower(k)] || redact.SecretName(k) {
				return Record{}, bad(field, "a package fixes no credential and none of the transport's headers; control adds the secret")
			}
			v := m.Headers[k]
			if len(v) > 4096 || strings.ContainsAny(v, "\r\n\x00") {
				return Record{}, bad(field, "a header's value is one line of at most 4096 bytes")
			}
			if redact.String(v) != v {
				return Record{}, bad(field, "looks like it holds a secret; control adds the secret")
			}
		}
		if len(m.Tools) == 0 {
			return Record{}, bad("mcp.tools", "list the tools offered, each with its kind")
		}
		if len(m.Tools) > MaxTools {
			return Record{}, bad("mcp.tools", "at most "+strconv.Itoa(MaxTools)+" tools")
		}
		out := &MCP{Endpoint: m.Endpoint, Headers: m.Headers}
		for _, t := range sortedKeys(m.Tools) {
			field := "mcp.tools." + t
			if why := checkPart(in.Name, t); why != "" {
				return Record{}, bad(field, why)
			}
			kind := m.Tools[t]
			if kind == "" {
				kind = KindDelete
			}
			if !knownKind(kind) {
				return Record{}, bad(field, "the kind is tool:read, tool:send or tool:delete")
			}
			names[t] = field
			out.Tools = append(out.Tools, ServerTool{Name: t, Kind: kind})
		}
		for _, t := range sortedKeysOf(m.Checks) {
			field := "mcp.checks." + t
			if _, ok := m.Tools[t]; !ok {
				return Record{}, bad(field, "checks a tool of tools only")
			}
			if len(m.Checks[t]) == 0 || len(m.Checks[t]) > MaxChecks {
				return Record{}, bad(field, "list 1 to "+strconv.Itoa(MaxChecks)+" checks")
			}
			for i, c := range m.Checks[t] {
				f := field + "[" + strconv.Itoa(i) + "]"
				if why := checkArgsTemplate(c.Args); why != "" {
					return Record{}, bad(f+".args", why)
				}
				if len(c.Match) == 0 || len(c.Match) > MaxChecks {
					return Record{}, bad(f+".match", "list 1 to "+strconv.Itoa(MaxChecks)+" patterns")
				}
				for j, pat := range c.Match {
					if _, err := path.Match(pat, ""); err != nil || pat == "" || len(pat) > 256 {
						return Record{}, bad(f+".match["+strconv.Itoa(j)+"]", "is a pattern of at most 256 bytes, such as agent/*")
					}
				}
			}
		}
		if len(m.Checks) > 0 {
			out.Checks = m.Checks
		}
		rec.MCP = out
	}
	if h := in.HTTP; h != nil {
		if why := checkEndpoint(h.Endpoint); why != "" {
			return Record{}, bad("http.endpoint", why)
		}
		switch h.Auth {
		case AuthBearer:
			if h.User != "" {
				return Record{}, bad("http.user", "only basic takes a user")
			}
		case AuthBasic:
			if !userShape.MatchString(h.User) {
				return Record{}, bad("http.user", "basic takes a user name of letters, digits, . _ and -, such as x-access-token")
			}
		default:
			return Record{}, bad("http.auth", "must be bearer or basic")
		}
		if len(h.Paths) == 0 || len(h.Paths) > MaxPaths {
			return Record{}, bad("http.paths", "list 1 to "+strconv.Itoa(MaxPaths)+" paths")
		}
		for i, p := range h.Paths {
			field := "http.paths[" + strconv.Itoa(i) + "]"
			if why := checkPart(in.Name, p.Name); why != "" {
				return Record{}, bad(field+".name", why)
			}
			if f, dup := names[p.Name]; dup && !strings.HasPrefix(f, "http.") {
				return Record{}, bad(field+".name", "is also a tool's name; each name is one thing")
			}
			names[p.Name] = field
			if p.Method != "GET" && p.Method != "POST" {
				return Record{}, bad(field+".method", "must be GET or POST")
			}
			if why := checkPattern(p.Match); why != "" {
				return Record{}, bad(field+".match", why)
			}
			if !knownKind(p.Kind) {
				return Record{}, bad(field+".kind", "the kind is tool:read, tool:send or tool:delete")
			}
			if gitPath(p.Match) {
				return Record{}, bad(field+".match", "is git's smart HTTP, which goes through the git form, never passed through")
			}
		}
		rec.HTTP = &HTTP{Endpoint: strings.TrimSuffix(h.Endpoint, "/"), Auth: h.Auth, User: h.User, Paths: h.Paths}
	}
	if g := in.Git; g != nil {
		if why := checkEndpoint(g.Endpoint); why != "" {
			return Record{}, bad("git.endpoint", why)
		}
		if !userShape.MatchString(g.User) {
			return Record{}, bad("git.user", "a user name of letters, digits, . _ and -, such as x-access-token")
		}
		for _, part := range []string{GitRead, GitPush} {
			if f, dup := names[part]; dup {
				return Record{}, bad(f, "is also the git form's name, "+ToolName(in.Name, part)+"; each name is one thing")
			}
		}
		rec.Git = &Git{Endpoint: strings.TrimSuffix(g.Endpoint, "/"), User: g.User}
	}
	return rec, nil
}

// gitPath says a path pattern is git's smart HTTP, which the HTTP form
// never passes: it ends in info/refs or one of git's services, or a part
// names a repository (.git). An answer of git's own type is refused too
// (Pass), whatever the path.
func gitPath(match string) bool {
	parts := strings.Split(match, "/")
	last := parts[len(parts)-1]
	switch {
	case strings.HasPrefix(last, "git-"):
		return true
	case len(parts) >= 2 && parts[len(parts)-2] == "info" && last == "refs":
		return true
	}
	for _, p := range parts {
		if strings.HasSuffix(p, ".git") {
			return true
		}
	}
	return false
}

// MaxChecks bounds a tool's checks, and each check's patterns.
const MaxChecks = 16

// argRef is one {name} of a check's Args.
var argRef = regexp.MustCompile(`\{([a-z][a-z0-9_]{0,63})\}`)

// checkArgsTemplate says what is wrong with a check's Args.
func checkArgsTemplate(t string) string {
	if t == "" || len(t) > 256 || !argRef.MatchString(t) {
		return "names one argument or more as {name}, such as {owner}/{repo}"
	}
	if strings.ContainsAny(argRef.ReplaceAllString(t, ""), "{}") {
		return "a brace only around an argument's name, such as {head}"
	}
	return ""
}

// CheckArgs says why a call of tool, a name at the server, with args is
// refused by its checks, or "". The words name the check, never an
// argument's value: an input reaches no record.
func (r Record) CheckArgs(tool string, args map[string]any) string {
	if r.MCP == nil {
		return ""
	}
	for _, c := range r.MCP.Checks[tool] {
		missing := ""
		whole := argRef.ReplaceAllStringFunc(c.Args, func(ref string) string {
			name := ref[1 : len(ref)-1]
			v, ok := args[name].(string)
			if !ok && missing == "" {
				missing = name
			}
			return v
		})
		if missing != "" {
			return "the integration " + r.Name + " takes " + tool + " only with " + missing + " given as text"
		}
		ok := false
		for _, pat := range c.Match {
			if m, _ := path.Match(pat, whole); m {
				ok = true
				break
			}
		}
		if !ok {
			return "the integration " + r.Name + " takes " + tool + " only with " + c.Args + " one of " + strings.Join(c.Match, ", ") + "; nothing was sent"
		}
	}
	return ""
}

func sortedKeysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkPart says what is wrong with part as a tool's or path's name.
func checkPart(integration, part string) string {
	if !partShape.MatchString(part) {
		return "a name is small letters and _, such as create_pull_request"
	}
	if len(ToolName(integration, part)) > MaxToolName {
		return "the tool's name, <integration>_<name>, is at most 64 bytes"
	}
	return ""
}

// MaxToolName bounds a tool's whole name (toolreg.MaxName).
const MaxToolName = 64

// checkEndpoint says what is wrong with u as an endpoint: https, or http on
// loopback; a host; no user, query or fragment.
func checkEndpoint(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" || p.Opaque != "" {
		return "must be an address such as https://example.com/mcp/, with no user, query or fragment"
	}
	switch p.Scheme {
	case "https":
	case "http":
		if !loopback(p.Hostname()) {
			return "must be https; http is taken on loopback only"
		}
	default:
		return "must be https"
	}
	return ""
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkPattern says what is wrong with a path pattern.
func checkPattern(m string) string {
	if m == "" || strings.HasPrefix(m, "/") || strings.Contains(m, "..") || strings.Contains(m, "//") || strings.ContainsAny(m, "?#\\") {
		return "a path under the endpoint, with no leading /, .., query or fragment, such as */*/info/refs"
	}
	if _, err := path.Match(m, ""); err != nil {
		return "is not a pattern this edge reads"
	}
	return ""
}

func knownKind(k string) bool {
	for _, x := range Kinds {
		if x == k {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PathFor is the path entry of h that takes method on rest, a path under the
// endpoint, or false. rest must be clean: no empty part, no . or ..
func (h *HTTP) PathFor(method, rest string) (HTTPPath, bool) {
	if h == nil || !cleanRest(rest) {
		return HTTPPath{}, false
	}
	for _, p := range h.Paths {
		if p.Method != method {
			continue
		}
		if ok, _ := path.Match(p.Match, rest); ok {
			return p, true
		}
	}
	return HTTPPath{}, false
}

func cleanRest(rest string) bool {
	if rest == "" || strings.ContainsAny(rest, "\\\x00") {
		return false
	}
	for _, part := range strings.Split(rest, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

// ToolNamed is the tool of r's MCP form a turn calls name, or false.
func (r Record) ToolNamed(name string) (ServerTool, bool) {
	if r.MCP == nil {
		return ServerTool{}, false
	}
	for _, t := range r.MCP.Tools {
		if ToolName(r.Name, t.Name) == name {
			return t, true
		}
	}
	return ServerTool{}, false
}

// Names are every name a turn's rules decide r's calls by: its tools' and
// its paths', each <integration>_<part>, deduplicated, in order.
func (r Record) Names() []string {
	var out []string
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if r.MCP != nil {
		for _, t := range r.MCP.Tools {
			add(ToolName(r.Name, t.Name))
		}
	}
	if r.HTTP != nil {
		for _, p := range r.HTTP.Paths {
			add(ToolName(r.Name, p.Name))
		}
	}
	if r.Git != nil {
		add(ToolName(r.Name, GitRead))
		add(ToolName(r.Name, GitPush))
	}
	return out
}
