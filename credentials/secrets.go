package credentials

// The secret store (0.7.1, step 1 of the design in agentbus-notes,
// plans/DESIGN_secret_store.md). A secret is kept under a name and has four
// verbs: set, remove, status and use. There is no read. Use never returns
// the value: it puts it where it is used, a sink, and the sinks are a closed
// set of types in this package. A new place of use is a new sink here.
//
// Control's own store is Files: one file per name in control's data folder,
// plain text, the file 0600 and its folder 0700, as the vendors' own CLIs keep
// theirs (his answer of 2026-12-17: plain files for 0.7.1, encryption later as
// another store behind the same interface). Each set and remove is recorded
// (Files.Record) before it answers, with the name and who, never the value.

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/staysup/agentbus/clock"
	"github.com/staysup/agentbus/tokenshape"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/staysup/agentbus/redact"
)

// Store keeps secrets by name. It has no read: a value goes in through Set
// and out only into a Sink, through Use.
type Store interface {
	// Set keeps v under name, in place of any kept before, if what is kept
	// now is what w expects. The change is recorded before it returns.
	Set(name Name, v Value, w Write) (Status, error)
	// Remove forgets name's secret, if what is kept now is what w expects.
	// None kept is no error, and records nothing.
	Remove(name Name, w Write) error
	// Status says whether name's secret is set, when, by whom, from which
	// source and at which version. Never the value, a part of it or its length.
	Status(name Name) (Status, error)
	// List is the status of every secret kept.
	List() ([]Status, error)
	// Use puts name's secret into the sink, or says in fixed words why not.
	Use(name Name, into Sink) error
}

// Name is a secret's name: a kind and a name, such as model/anthropic,
// login/codex or integration/github. The store depends on nothing the name
// says. Only ParseName makes one.
type Name struct{ kind, name string }

// namePart is each part of a name: small letters, digits, - and _, at most
// 64, starting with a letter or a digit. No dot, so a name is a file's name.
var namePart = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// NamePart is namePart's pattern, for the API's description.
const NamePart = `^[a-z0-9][a-z0-9_-]{0,63}$`

// ErrBadName is a name that is not kind/name of namePart.
var ErrBadName = errors.New("a secret's name is kind/name, such as model/anthropic: each part small letters, digits, - and _, at most 64 characters")

// ParseName is s as a Name: kind/name.
func ParseName(s string) (Name, error) {
	kind, name, ok := strings.Cut(s, "/")
	if !ok {
		return Name{}, ErrBadName
	}
	return NameOf(kind, name)
}

// NameOf is the name kind/name.
func NameOf(kind, name string) (Name, error) {
	if !namePart.MatchString(kind) || !namePart.MatchString(name) {
		return Name{}, ErrBadName
	}
	return Name{kind: kind, name: name}, nil
}

// String is kind/name.
func (n Name) String() string { return n.kind + "/" + n.name }

func (n Name) ok() bool { return namePart.MatchString(n.kind) && namePart.MatchString(n.name) }

// Value is a secret's value. It is made only from input (NewValue) and has
// no way out: it prints, encodes and logs as [secret], and only a sink of
// this package reads it.
type Value struct{ s string }

// Hidden is what a Value shows in place of itself.
const Hidden = "[secret]"

// ErrBadValue is a value that cannot be one. Its text never quotes the value.
var ErrBadValue = errors.New("the value must be one line of 16 to 512 characters with no spaces, not only digits, and not only small letters and . _ : / -")

// NewValue is b as pasted, with the spaces and line ends around it removed:
// one line of at most MaxKeyLen characters, no space or control character,
// and one the redactor remembers (redact.Rememberable), so it is hidden
// wherever it is written: a short or plain value would not be.
func NewValue(b []byte) (Value, error) {
	s, err := CleanKey(string(b))
	if err != nil || !redact.Rememberable(s) {
		return Value{}, ErrBadValue
	}
	return Value{s: s}, nil
}

// String is Hidden, never the value.
func (Value) String() string { return Hidden }

// CarriesAgentBusToken says the value, as it is kept, carries a token
// AgentBus minted in any form AgentBus reads (tokenshape.Carries).
func (v Value) CarriesAgentBusToken() bool { return tokenshape.Carries(v.s) }

// GoString is Hidden, for %#v.
func (Value) GoString() string { return Hidden }

// Format writes Hidden for every verb, %x and %q too.
func (Value) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(Hidden)) }

// MarshalJSON is "[secret]".
func (Value) MarshalJSON() ([]byte, error) { return json.Marshal(Hidden) }

// MarshalText is [secret].
func (Value) MarshalText() ([]byte, error) { return []byte(Hidden), nil }

// LogValue is [secret], for log/slog.
func (Value) LogValue() slog.Value { return slog.StringValue(Hidden) }

// Status is what may be shown of a secret. Never its value, a part of it,
// or its length.
type Status struct {
	Name Name
	// Set: a value is kept.
	Set bool
	// Unusable: a file is kept under the name but cannot be read as a
	// secret; set it again.
	Unusable bool
	SetAt    time.Time
	// SetBy is who set it, as the caller gave it (Write.By): opaque here.
	SetBy json.RawMessage
	// Source is which source keeps it: SourceControl.
	Source string
	// Version changes with every set. A write names it (Expect).
	Version string
}

// SourceControl is control's own store, Files.
const SourceControl = "control"

// Write is who makes a change, and what they expect to find.
type Write struct {
	// By is who, as the record names them, in JSON. Kept beside the
	// secret and recorded with the change, never read here.
	By     json.RawMessage
	Expect Expect
}

// Expect is what a write expects to find kept: anything (Any), nothing
// (None), or one version. Every write names one.
type Expect struct {
	Any     bool
	None    bool
	Version string
}

func (e Expect) ok() bool {
	n := 0
	for _, b := range []bool{e.Any, e.None, e.Version != ""} {
		if b {
			n++
		}
	}
	return n == 1
}

// ErrNoExpect is a write that names no version it read.
var ErrNoExpect = errors.New("a write names the version it read, or that it expects none")

// ErrChanged is a write whose expected version is not the one kept.
var ErrChanged = errors.New("the secret changed since the version named was read")

// NotBound is why a call bound to one version of a secret (Header.Version)
// is refused when another is kept.
const NotBound = "the secret was set again or removed since this call was bound to it, so it was not sent"

// ErrNotSent is wrapped by every error Use returns before its call's round
// trip starts: a bad name, a secret missing, unreadable or not the version
// bound, a value that carries an AgentBus token, a call it refuses. Nothing
// left for the host. An error of the round trip itself never wraps it, so
// errors.Is(err, ErrNotSent) is the caller's one way to know the request
// never left.
var ErrNotSent = errors.New("the call was not sent")

// notSent is err, refused before a call's round trip: errors.Is and
// errors.As see err and ErrNotSent both.
func notSent(err error) error { return &notSentError{err} }

type notSentError struct{ err error }

func (e *notSentError) Error() string   { return e.err.Error() }
func (e *notSentError) Unwrap() []error { return []error{e.err, ErrNotSent} }

// ErrNotRecorded is a change whose record could not be written: it was
// undone.
var ErrNotRecorded = errors.New("the change could not be recorded, so it was not made")

// ErrNotUndone is a change whose record could not be written, and which
// could not be undone either: what is kept is not known to the record.
var ErrNotUndone = errors.New("the change could not be recorded, and could not be undone: list the secrets to see what is kept, and set or remove it again")

// Change is one set or remove, as it is recorded: names, never a value.
type Change struct {
	Kind    string // ChangeSet or ChangeRemoved
	Name    Name
	Source  string
	Version string // the version a set made; "" on a remove
	By      json.RawMessage
	Time    time.Time
}

// The kinds of a Change.
const (
	ChangeSet     = "set"
	ChangeRemoved = "removed"
)

// Sink is where Use puts a value. The set is closed: only this package's
// types are sinks, and Use reads only those it knows.
type Sink interface{ sink() }

// Call sends one outgoing call with a secret on it, if the call goes to
// Host, and hands back the reply. It is sealed: the value goes on a copy of
// Req that only this package makes, Via (a Sender, which only this package
// builds) sends that copy once, and the reply names Req, never the copy. No
// code of the caller's is handed the copy: not a RoundTripper, not a proxy
// function. So the caller never holds a request with the value on it
// (Codex P1 of step 2, 2026-12-21: a caller's RoundTripper as Via could keep
// the copy). A RoundTripper follows no redirect, so the value reaches Host
// only. The entry (Host and Header) comes from whoever needs the secret, such
// as a harness's APIKey: a secret goes only to the host it was given for.
// (Codex P1 of step 1, 2026-12-18: a sink that set the header on the
// caller's own request let the caller read it back.)
type Call struct {
	Req *http.Request
	// Host is the one host it may go to, as the URL names it: api.anthropic.com,
	// or 127.0.0.1:8080 with a port.
	Host string
	// Header is the header that carries it, such as X-Api-Key. Empty:
	// Authorization, as Bearer <value>.
	Header string
	// Basic, when set, is the user name of HTTP Basic auth: the secret goes
	// as Authorization: Basic base64(<Basic>:<value>), as git's own HTTP
	// endpoints take a token (GitHub: x-access-token). Header must be empty.
	Basic string
	// Version, when set, is the one version of the secret the call may
	// take (Status.Version): one set since, or none kept, is refused, in
	// the same read that takes the value. A caller bound to the secret it
	// read (an integration, bound when it was added) never sends another
	// that took its name since.
	Version string
	// Via sends the call: one hop, no redirect.
	Via *Sender
	// Reply gets the vendor's reply, when Via gave one.
	Reply **http.Response
}

func (Call) sink() {}

// valueless is a context with its parent's deadline, cancellation and
// cause, and none of its values: no ClientTrace, nothing else a caller put
// there, reaches a call that carries a secret.
type valueless struct{ parent context.Context }

func (c valueless) Deadline() (time.Time, bool) { return c.parent.Deadline() }
func (c valueless) Done() <-chan struct{}       { return c.parent.Done() }
func (c valueless) Err() error                  { return c.parent.Err() }
func (valueless) Value(any) any                 { return nil }

// Sender sends a Call's copy: an http.Transport of this package's own, made
// by NewSender. It has no method, so nothing outside this package sends
// through it or sees what it sends.
type Sender struct {
	t   *http.Transport
	own bool // SenderOptions.OwnConn
}

// A Sender's limits and pooling: Go's own, from http.DefaultTransport and
// its dialer in net/http/transport.go of Go 1.27.5. Constants, so nothing
// outside this package changes them. A reply's header and an
// expect-continue have no limit here: the route's limit and the relay's
// inbound request bound those, through the call's context.
const (
	senderDialTimeout         = 30 * time.Second
	senderDialKeepAlive       = 30 * time.Second
	senderMaxIdleConns        = 100
	senderIdleConnTimeout     = 90 * time.Second
	senderTLSHandshakeTimeout = 10 * time.Second
)

// handshakeLimit is a Sender's TLS handshake limit: senderTLSHandshakeTimeout,
// shorter only in a test.
var handshakeLimit = senderTLSHandshakeTimeout

// SenderOptions is all a caller chooses of a Sender, and it is data only:
// no dialer, transport, hook or TLS config, nothing that runs code. So no
// code of the caller's is handed a keyed call, its connection or its bytes
// (Codex P1, step 2, third round on the sender: a caller's dialer got the
// keyed headers in plain text). TestSenderOptionsCarryNoCode holds it.
type SenderOptions struct {
	// RootsPEM, when set, are the only roots a Sender trusts, as PEM
	// certificates, such as a test server's. Empty: the system's roots.
	// Set but holding no certificate: it trusts none.
	RootsPEM []byte
	// DisableCompression asks the vendor for no compressed reply, so it
	// reaches the agent as the vendor sent it.
	DisableCompression bool
	// OwnConn gives each call a connection of its own, HTTP/1.1 and closed
	// after it: a call whose side stopped reading then holds up no other, as
	// it can on an HTTP/2 connection they share. Once that connection has
	// closed, the call's body is closed too (ownConn).
	OwnConn bool
}

// NewSender is a Sender of this package's own transport, built field by
// field: Go's dialer and TLS, and HTTP/2 unless o says not, with the limits
// above, and o.
func NewSender(o SenderOptions) *Sender {
	dialer := &net.Dialer{Timeout: senderDialTimeout, KeepAlive: senderDialKeepAlive}
	t := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        senderMaxIdleConns,
		IdleConnTimeout:     senderIdleConnTimeout,
		TLSHandshakeTimeout: handshakeLimit,
		DisableCompression:  o.DisableCompression,
	}
	if o.OwnConn {
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &ownConn{Conn: c, gone: make(chan struct{})}, nil
		}
		t.DisableKeepAlives = true
		t.ForceAttemptHTTP2 = false
		t.Protocols = new(http.Protocols)
		t.Protocols.SetHTTP1(true)
	}
	if len(o.RootsPEM) > 0 {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(o.RootsPEM)
		t.TLSClientConfig = &tls.Config{RootCAs: roots}
	}
	return &Sender{t: t, own: o.OwnConn}
}

// ownConn is the connection of one call of an OwnConn Sender. net/http
// closes it when the vendor's side ends it, but tells the caller only after
// its own read of the call's body returned (transport.go, mapRoundTripError,
// Go 1.27.5). A body whose source waits would hold the call for as long, so
// the body is closed as the connection is, which ends that read.
type ownConn struct {
	net.Conn
	once sync.Once
	gone chan struct{} // closed as the connection is
}

func (c *ownConn) Close() error {
	c.once.Do(func() { close(c.gone) })
	return c.Conn.Close()
}

// closesBody is r, whose body is closed once the connection it is given has
// closed. The trace is this package's own, on a context with none of the
// caller's values (valueless), and is handed the connection only.
func closesBody(r *http.Request) *http.Request {
	if r.Body == nil || r.Body == http.NoBody {
		return r
	}
	body := r.Body
	return r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		conn := i.Conn
		if t, ok := conn.(*tls.Conn); ok {
			conn = t.NetConn()
		}
		if c, ok := conn.(*ownConn); ok {
			go func() {
				<-c.gone
				_ = body.Close()
			}()
		}
	}}))
}

// Home puts a login into a turn's agent home at its start: links in Dir,
// or variables appended to Env. Tool is the harness's name; the source that
// fills it reads that harness's registry entry. Only a runner's source
// fills it; control's store hands no login to a home.
type Home struct {
	Dir  string
	Env  *[]string
	Tool string
}

func (Home) sink() {}

// Files is control's own store: one file per name in Dir, written whole by
// rename, the file 0600 and Dir 0700. Plain text.
type Files struct {
	Dir string
	// Record stores a change in the record. A change whose record cannot
	// be written is undone. Nil: the store refuses every change.
	Record func(Change) error
	Now    func() time.Time // nil: clock.Now
	// Logf writes a line to the service log: names, never a value. Nil:
	// none.
	Logf func(format string, args ...any)
	// pause, set by a test, runs at a named step of a change (step).
	pause func(step string)

	// mu: one change at a time, with its record; a read waits for a change
	// to be recorded or undone, so nothing sees or uses one that fails.
	mu sync.RWMutex
}

var _ Store = (*Files)(nil)

// kept is one secret's file.
type kept struct {
	Value   string          `json:"value"`
	SetAt   time.Time       `json:"set_at"`
	SetBy   json.RawMessage `json:"set_by,omitempty"`
	Version string          `json:"version"`
}

func (f *Files) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return clock.Now()
}

// file is name's file.
func (f *Files) file(n Name) string { return filepath.Join(f.Dir, n.kind+"."+n.name+".json") }

// read is name's kept secret, its file's bytes and whether one is kept.
// A file that is not a regular one, or is larger than maxKept, is unusable
// and is never opened: a pipe would block every change.
func (f *Files) read(n Name) (kept, []byte, bool, error) {
	fi, err := os.Lstat(f.file(n))
	if errors.Is(err, os.ErrNotExist) {
		return kept{}, nil, false, nil
	}
	if err != nil {
		return kept{}, nil, false, errors.New("credentials: the secret could not be read")
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxKept {
		return kept{}, nil, true, errUnusable
	}
	b, err := os.ReadFile(f.file(n))
	if err != nil {
		return kept{}, nil, false, errors.New("credentials: the secret could not be read")
	}
	var k kept
	if json.Unmarshal(b, &k) != nil || k.Value == "" {
		return kept{}, b, true, errUnusable
	}
	known(k.Value)
	return k, b, true, nil
}

// maxKept bounds a secret's file: a value of MaxKeyLen, escaped, with its
// time, who and version.
const maxKept = 64 << 10

// errUnusable is a file kept under a name that cannot be read as a secret.
var errUnusable = errors.New("credentials: the secret's file cannot be used; set it again")

func statusOf(n Name, k kept) Status {
	return Status{Name: n, Set: true, SetAt: k.SetAt, SetBy: k.SetBy, Source: SourceControl, Version: k.Version}
}

// check says whether what is kept is what e expects.
func check(e Expect, has bool, version string) error {
	switch {
	case e.Any:
		return nil
	case e.None:
		if has {
			return ErrChanged
		}
		return nil
	case !has || version != e.Version:
		return ErrChanged
	}
	return nil
}

// Set keeps v under name.
func (f *Files) Set(n Name, v Value, w Write) (Status, error) {
	if !n.ok() {
		return Status{}, ErrBadName
	}
	if v.s == "" {
		return Status{}, ErrBadValue
	}
	if !w.Expect.ok() {
		return Status{}, ErrNoExpect
	}
	if f.Record == nil {
		return Status{}, ErrNotRecorded
	}
	known(v.s)
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = f.tidy(false)
	old, _, has, err := f.read(n)
	if err != nil && !errors.Is(err, errUnusable) {
		return Status{}, err
	}
	if err := check(w.Expect, has, old.Version); err != nil {
		return Status{}, err
	}
	version, err := newVersion()
	if err != nil {
		return Status{}, errors.New("credentials: the secret could not be kept")
	}
	k := kept{Value: v.s, SetAt: f.now().UTC(), SetBy: w.By, Version: version}
	b, err := json.Marshal(k)
	if err != nil {
		return Status{}, errors.New("credentials: the secret could not be kept")
	}
	// The new value is written beside the old one and installs it by one
	// rename, so the old file stays in place until the new one replaces it.
	// The old file is linked aside first, without opening it, for an undo.
	tmp, err := f.temp(b)
	if err != nil {
		return Status{}, err
	}
	aside := ""
	if has {
		if aside, err = f.linkAside(n); err != nil {
			_ = os.Remove(tmp)
			return Status{}, errors.New("credentials: the secret could not be kept")
		}
	}
	f.step("install")
	if os.Rename(tmp, f.file(n)) != nil {
		_ = os.Remove(tmp)
		f.drop(aside)
		return Status{}, errors.New("credentials: the secret could not be kept")
	}
	if f.Record(Change{Kind: ChangeSet, Name: n, Source: SourceControl, Version: version, By: w.By, Time: k.SetAt}) != nil {
		if f.undo(n, aside) != nil {
			return Status{}, ErrNotUndone
		}
		return Status{}, ErrNotRecorded
	}
	// An aside file that cannot be removed now is removed by the next
	// change or start (tidy).
	f.drop(aside)
	return statusOf(n, k), nil
}

// Remove forgets name's secret.
func (f *Files) Remove(n Name, w Write) error {
	if !n.ok() {
		return ErrBadName
	}
	if !w.Expect.ok() || w.Expect.None {
		return ErrNoExpect
	}
	if f.Record == nil {
		return ErrNotRecorded
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = f.tidy(false)
	old, _, has, err := f.read(n)
	if err != nil && !errors.Is(err, errUnusable) {
		return err
	}
	if !has {
		if w.Expect.Version != "" {
			return ErrChanged
		}
		return nil
	}
	if err := check(w.Expect, has, old.Version); err != nil {
		return err
	}
	aside, err := f.moveAside(n)
	if err != nil {
		return errors.New("credentials: the secret could not be removed")
	}
	f.step("record")
	if f.Record(Change{Kind: ChangeRemoved, Name: n, Source: SourceControl, By: w.By, Time: f.now().UTC()}) != nil {
		if f.undo(n, aside) != nil {
			return ErrNotUndone
		}
		return ErrNotRecorded
	}
	// Recorded: the file aside may go. Marked first, so a start that finds
	// it knows the remove was recorded.
	removed := filepath.Join(f.Dir, removedPrefix+strings.TrimPrefix(filepath.Base(aside), removingPrefix))
	if os.Rename(aside, removed) != nil {
		return ErrNotCleanedKept
	}
	f.step("drop")
	if f.drop(removed) != nil {
		return ErrNotCleaned
	}
	return nil
}

// The prefixes of the files a change makes in Dir besides a secret's own.
// None is a secret's name (List skips them).
//   - asidePrefix: a set's link to the old file, for an undo. The name still
//     holds a value, so tidy deletes it.
//   - tempPrefix: a set's new value before it is installed. Tidy deletes it.
//   - removingPrefix: a remove's old file, moved aside before its record.
//     Its name is the secret's, then a tag. A remove stopped here was never
//     recorded, and this is the secret's only copy: tidy keeps it and says
//     so, never deletes it (keep data, his ruling 2026-12-18).
//   - removedPrefix: the same file once the remove is recorded. Tidy
//     deletes it.
const (
	asidePrefix    = ".aside-"
	tempPrefix     = ".tmp-"
	removingPrefix = ".removing-"
	removedPrefix  = ".removed-"
)

// asideName is a new name for a file set aside.
func (f *Files) asideName() (string, error) {
	tag, err := newVersion()
	if err != nil {
		return "", err
	}
	return filepath.Join(f.Dir, asidePrefix+tag), nil
}

// linkAside links name's file, whatever it is, to a new aside name, without
// opening it: the file stays in place under its own name too.
func (f *Files) linkAside(n Name) (string, error) {
	aside, err := f.asideName()
	if err != nil {
		return "", err
	}
	if err := os.Link(f.file(n), aside); err != nil {
		return "", err
	}
	return aside, nil
}

// moveAside renames name's file, whatever it is, to
// .removing-<kind>.<name>.<tag>, without opening it: the remove itself,
// which undo renames back.
func (f *Files) moveAside(n Name) (string, error) {
	tag, err := newVersion()
	if err != nil {
		return "", err
	}
	aside := filepath.Join(f.Dir, removingPrefix+n.kind+"."+n.name+"."+tag)
	if err := os.Rename(f.file(n), aside); err != nil {
		return "", err
	}
	return aside, nil
}

// undo puts name's file back as it was before a change whose record could
// not be written: the file set aside, by one rename over whatever is there,
// or no file when there was none.
func (f *Files) undo(n Name, aside string) error {
	if aside != "" {
		return os.Rename(aside, f.file(n))
	}
	if err := os.Remove(f.file(n)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// drop removes a file set aside, once its change is recorded.
func (f *Files) drop(aside string) error {
	if aside == "" {
		return nil
	}
	if err := os.Remove(aside); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ErrNotCleaned is a remove that is made and recorded, but whose old file,
// set aside, could not be removed yet.
var ErrNotCleaned = errors.New("the secret was removed and the remove recorded, but its old file could not be deleted from the secrets folder yet; the next change or start of AgentBus tries again")

// ErrNotCleanedKept is a remove that is made and recorded, but whose old
// file, set aside, could not even be marked as recorded: AgentBus keeps it.
var ErrNotCleanedKept = errors.New("the secret was removed and the remove recorded, but its old file stays in the secrets folder as .removing-<kind>.<name>.<tag>; delete that file to clear it")

// ClearKept says what a person does to clear a copy Tidy keeps.
const ClearKept = "delete the file .removing-<kind>.<name>.<tag> in the secrets folder to clear it"

// ErrNotTidied is a tidy that could not remove every file a change left.
var ErrNotTidied = errors.New("credentials: a file a change left in the secrets folder could not be deleted")

// Tidy removes what changes left in Dir: a set's links and new values never
// installed, and the old files of recorded removes, from a change whose
// cleanup failed or that a stop cut short. Each change runs it first;
// control runs it at start. The old file of a remove that a stop cut short
// before its record is kept, never deleted: it is the secret's only copy.
// Each such secret is logged (Logf), by name and store, at every Tidy.
func (f *Files) Tidy() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tidy(true)
}

// tidy is Tidy, with f.mu held; log says whether to log a kept copy.
func (f *Files) tidy(log bool) error {
	entries, err := os.ReadDir(f.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return ErrNotTidied
	}
	var failed bool
	for _, e := range entries {
		if rest, ok := strings.CutPrefix(e.Name(), removingPrefix); ok {
			if log && f.Logf != nil {
				name := "unknown"
				if i := strings.LastIndex(rest, "."); i > 0 {
					if kind, nm, ok := strings.Cut(rest[:i], "."); ok {
						if n, err := NameOf(kind, nm); err == nil {
							name = n.String()
						}
					}
				}
				f.Logf("secret.kept name=%s store=%s: a remove did not finish, so its old file is kept; GET /api/v0/secrets shows what is set; "+ClearKept, name, SourceControl)
			}
			continue
		}
		if !strings.HasPrefix(e.Name(), asidePrefix) && !strings.HasPrefix(e.Name(), tempPrefix) && !strings.HasPrefix(e.Name(), removedPrefix) {
			continue
		}
		if err := os.Remove(filepath.Join(f.Dir, e.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = true
		}
	}
	if failed {
		return ErrNotTidied
	}
	return nil
}

// step is a test's pause at a named step of a change; nil outside tests.
func (f *Files) step(name string) {
	if f.pause != nil {
		f.pause(name)
	}
}

// Status says whether name's secret is set.
func (f *Files) Status(n Name) (Status, error) {
	if !n.ok() {
		return Status{}, ErrBadName
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.status(n)
}

// status is Status, with f.mu held.
func (f *Files) status(n Name) (Status, error) {
	k, _, has, err := f.read(n)
	switch {
	case errors.Is(err, errUnusable):
		return Status{Name: n, Unusable: true, Source: SourceControl}, nil
	case err != nil:
		return Status{}, err
	case !has:
		return Status{Name: n}, nil
	}
	return statusOf(n, k), nil
}

// List is the status of every secret kept, by name. A file in Dir whose
// name is no secret's is left out.
func (f *Files) List() ([]Status, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	entries, err := os.ReadDir(f.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Status{}, nil
	}
	if err != nil {
		return nil, errors.New("credentials: the secrets could not be listed")
	}
	out := []Status{}
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		kind, name, ok := strings.Cut(base, ".")
		if !ok {
			continue
		}
		n, err := NameOf(kind, name)
		if err != nil {
			continue
		}
		s, err := f.status(n)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name.String() < out[j].Name.String() })
	return out, nil
}

// Use puts name's secret into the sink: a Call only. Its error is a
// *Missing, in fixed words, or Via's own error, which quotes no header.
// Every error returned before the round trip starts wraps ErrNotSent; an
// error of the round trip itself never does.
func (f *Files) Use(n Name, into Sink) error {
	if !n.ok() {
		return notSent(ErrBadName)
	}
	var c Call
	switch s := into.(type) {
	case Call:
		c = s
	case Home:
		return notSent(&Missing{Why: "control's store puts a secret on a call only, never into a home"})
	default:
		return notSent(&Missing{Why: "control's store puts a secret on a call only"})
	}
	if why := c.refused(); why != "" {
		return notSent(&Missing{Why: why})
	}
	f.mu.RLock()
	k, _, has, err := f.read(n)
	f.mu.RUnlock()
	switch {
	case errors.Is(err, errUnusable):
		return notSent(&Missing{Why: "the secret " + n.String() + " kept on control cannot be used; set it again"})
	case err != nil:
		return notSent(err)
	case !has:
		return notSent(&Missing{Why: "no secret " + n.String() + " is set; set it with PUT /api/v0/secrets/" + n.String()})
	case c.Version != "" && k.Version != c.Version:
		return notSent(&Missing{Why: NotBound})
	}
	return c.send(k.Value)
}

// refused says why c's call may not get a secret, or "".
func (c Call) refused() string {
	if c.Req == nil || c.Req.URL == nil || c.Host == "" || c.Via == nil || c.Reply == nil {
		return "a secret goes on a call to a named host only"
	}
	if c.Basic != "" && (c.Header != "" || strings.ContainsAny(c.Basic, ":\r\n")) {
		return "a secret goes as Basic auth with a user name of one line and no colon, in Authorization only"
	}
	if !strings.EqualFold(c.Req.URL.Host, c.Host) || (c.Req.Host != "" && !strings.EqualFold(c.Req.Host, c.Host)) {
		return "this secret may not go to that host"
	}
	return ""
}

// ErrAgentBusToken is why a secret that holds a token AgentBus minted was
// sent nowhere: fixed words, never the value.
const ErrAgentBusToken = "the secret holds a token of AgentBus, not the vendor's key, and AgentBus never sends one to a vendor; set the vendor's key again"

// send sends a copy of c's call with v on it, in place of the stand-in,
// which is in one of the headers a credential takes, and hands back the
// reply, which names c.Req. The copy's context is c.Req's deadline and
// cancellation only, never its values: net/http hands each header written
// to a ClientTrace a context carries (httptrace.WroteHeaderField), which
// would give the caller the value (Codex P1, step 2 re-look, 2026-12-21).
func (c Call) send(v string) error {
	out := c.Req.Clone(valueless{c.Req.Context()})
	if out.Header == nil {
		out.Header = http.Header{}
	}
	out.Header.Del("X-Api-Key")
	out.Header.Del("X-Goog-Api-Key")
	out.Header.Del("Authorization")
	name, sent := c.Header, v
	switch {
	case c.Basic != "":
		basic := base64.StdEncoding.EncodeToString([]byte(c.Basic + ":" + v))
		// The encoded form is hidden wherever it is written, as the value is.
		known(basic)
		name, sent = "Authorization", "Basic "+basic
	case name == "":
		name, sent = "Authorization", "Bearer "+v
	}
	// The one place a value goes on a call: the header as it would be sent
	// carries no token AgentBus minted in any form AgentBus reads
	// (tokenshape.Carries, the gateway guard's own answer), or nothing is
	// sent (CodeRabbit on PR #632; Codex, 2026-12-22: a prefix check alone
	// missed a token in another field or under Basic).
	if tokenshape.Carries(sent) {
		return notSent(&Missing{Why: ErrAgentBusToken})
	}
	out.Header.Set(name, sent)
	if c.Via.own {
		out = closesBody(out)
	}
	resp, err := c.Via.t.RoundTrip(out)
	if resp != nil {
		resp.Request = c.Req
	}
	*c.Reply = resp
	return err
}

// newVersion is a new random version: 16 hex digits, nothing of the value.
func newVersion() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// temp writes b to a new file of Dir, readable by its owner only, whole
// and synced, and names it. Dir is made 0700, and closed to others when it
// was not.
func (f *Files) temp(b []byte) (string, error) {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return "", errors.New("credentials: the secrets folder could not be made")
	}
	if err := os.Chmod(f.Dir, 0o700); err != nil {
		return "", errors.New("credentials: the secrets folder could not be closed to others")
	}
	t, err := os.CreateTemp(f.Dir, tempPrefix+"*")
	if err != nil {
		return "", errors.New("credentials: the secret could not be kept")
	}
	tmp := t.Name()
	_, werr := t.Write(b)
	serr := t.Sync()
	cerr := t.Close()
	if werr != nil || serr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return "", errors.New("credentials: the secret could not be kept")
	}
	return tmp, nil
}
