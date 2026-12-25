package packages

// What a package needs, as its file declares it: the secret its service takes
// (an integration's), what a runner's machine must have, and the policy lines
// its role needs (an agent's), which go on the key of an agent made from it.
// Each need but policy says how a person meets it, in the package's own words:
// no code here or in control knows a package by its name. AgentBus installs
// none of them, and an unmet one stops no add. Whether one is met is control's
// to say (api/needs.go).

import (
	"strconv"
	"strings"

	"github.com/staysup/agentbus/policy"
)

// MaxHow bounds a need's how, in bytes.
const MaxHow = 1024

// Needs is what a package needs to do its job.
type Needs struct {
	Secret *SecretNeed  `json:"secret,omitempty" doc:"For an integration whose service takes a secret, always: how to get it. The secret is integration/<package>. Absent: the service takes none."`
	Runner []RunnerNeed `json:"runner,omitempty" doc:"What a runner's machine must have. AgentBus never installs it."`
	Policy *policy.Spec `json:"policy,omitempty" doc:"For an agent: the lines the role needs, in the shape a key's policy has: allow and forbid. An agent made from the package gets them on its own key, unless the create sends policy. They only take away: the key that makes the agent must hold each allow line. Absent: the agent keeps every line of the key that makes it."`
}

// SecretNeed is the secret an integration's service takes.
type SecretNeed struct {
	How string `json:"how" doc:"How a person gets the secret, such as which token to make, with which rights, and where. Plain text, at most 1024 bytes."`
}

// RunnerNeed is one thing a runner's machine must have.
type RunnerNeed struct {
	Name string `json:"name" doc:"What it is: a harness, as a runner reports it, such as codex, or another name, such as browseros, which no runner can report yet."`
	How  string `json:"how" doc:"How a person installs it. Plain text, at most 1024 bytes."`
}

// Lines are the lines the key of an agent made from p gets, a copy. A package
// that lists none narrows nothing.
func (p Package) Lines() policy.Spec {
	if p.Needs == nil || p.Needs.Policy == nil {
		return policy.Spec{}
	}
	return p.Needs.Policy.Clone()
}

// HowOnRunner is how a person installs name on a runner's machine, in p's own
// words, or "" when p does not list it.
func (p Package) HowOnRunner(name string) string {
	if p.Needs != nil {
		for _, n := range p.Needs.Runner {
			if n.Name == name {
				return n.How
			}
		}
	}
	return ""
}

// needsOf reads m's needs, of a package of kind. An empty one is refused: it
// reads as "needs nothing", and would leave an agent every line of its maker.
func needsOf(m map[string]any, kind string) (*Needs, *Refusal) {
	v, present := m["needs"]
	if !present {
		return nil, nil
	}
	if kind != KindAgent && kind != KindIntegration {
		return nil, refuse("needs", "only an agent or an integration package has needs")
	}
	fields, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("needs", "must be an object with secret, runner or policy")
	}
	var n Needs
	var r *Refusal
	for _, k := range sortedKeys(fields) {
		switch {
		case k == "policy" && kind == KindAgent:
			n.Policy, r = policyNeed(fields[k])
		case k == "policy":
			r = refuse("needs.policy", "only an agent package has policy lines")
		case k == "secret" && kind == KindIntegration:
			n.Secret, r = secretNeed(fields[k])
		case k == "secret":
			r = refuse("needs.secret", "only an integration package needs a secret")
		case k == "runner":
			n.Runner, r = runnerNeeds(fields[k])
		default:
			r = refuse("needs."+k, "is not supported; needs has secret, runner and policy")
		}
		if r != nil {
			return nil, r
		}
	}
	if len(fields) == 0 {
		return nil, refuse("needs", "holds nothing; leave it out")
	}
	return &n, nil
}

// policyNeed reads needs.policy by the check a sent policy gets
// (policy.SpecOf).
func policyNeed(v any) (*policy.Spec, *Refusal) {
	tree, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("needs.policy", "must be an object with allow and forbid")
	}
	if r := noInputs(tree, "needs.policy"); r != nil {
		return nil, r
	}
	s, bad := policy.SpecOf(tree)
	if bad != nil {
		return nil, refuse(join("needs.policy", bad.Field), "%s", bad.Why)
	}
	if s.Allow == nil && len(s.Forbid) == 0 {
		return nil, refuse("needs.policy", "takes nothing away; leave it out, and the agent keeps every line of the key that makes it")
	}
	return &s, nil
}

func secretNeed(v any) (*SecretNeed, *Refusal) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, refuse("needs.secret", "must be an object with how")
	}
	for _, k := range sortedKeys(m) {
		if k != "how" {
			return nil, refuse("needs.secret."+k, "is not supported; a secret need has how only, and the secret is integration/<package>")
		}
	}
	how, r := howOf(m, "needs.secret")
	if r != nil {
		return nil, r
	}
	return &SecretNeed{How: how}, nil
}

func runnerNeeds(v any) ([]RunnerNeed, *Refusal) {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil, refuse("needs.runner", "must be a list of objects with name and how")
	}
	var out []RunnerNeed
	seen := map[string]bool{}
	for i, e := range list {
		field := "needs.runner[" + strconv.Itoa(i) + "]"
		m, ok := e.(map[string]any)
		if !ok {
			return nil, refuse(field, "must be an object with name and how")
		}
		for _, k := range sortedKeys(m) {
			if k != "name" && k != "how" {
				return nil, refuse(field+"."+k, "is not supported; a runner need has name and how")
			}
		}
		name, _ := m["name"].(string)
		if !NameShape.MatchString(name) {
			return nil, refuse(field+".name", "is required: a lowercase letter, then up to 63 lowercase letters, digits and underscores")
		}
		if seen[name] {
			return nil, refuse(field+".name", "%s is listed twice", name)
		}
		seen[name] = true
		how, r := howOf(m, field)
		if r != nil {
			return nil, r
		}
		out = append(out, RunnerNeed{Name: name, How: how})
	}
	return out, nil
}

// howOf is m's how, the text of the need at field: a person reads it as it is.
func howOf(m map[string]any, field string) (string, *Refusal) {
	field += ".how"
	s, ok := m["how"].(string)
	if s = strings.TrimSpace(s); !ok || s == "" {
		return "", refuse(field, "is required: how a person gets it, in plain text")
	}
	if len(s) > MaxHow {
		return "", refuse(field, "must be at most %d bytes", MaxHow)
	}
	if r := noInputs(s, field); r != nil {
		return "", r
	}
	return s, nil
}

// noInputs refuses an expression anywhere in v: a role's lines are the
// package's, never filled by the caller, who sends policy to choose others.
func noInputs(v any, field string) *Refusal {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(v) {
			if r := noInputs(v[k], field+"."+k); r != nil {
				return r
			}
		}
	case []any:
		for i, e := range v {
			if r := noInputs(e, field+"["+strconv.Itoa(i)+"]"); r != nil {
				return r
			}
		}
	case string:
		if strings.Contains(v, "$inputs") || strings.Contains(v, "${") {
			return refuse(field, "takes no input: what a package needs is its own to say")
		}
	}
	return nil
}

// Warnings says what of p's lines matches nothing now, a policy's
// (PolicyWarnings) or an agent's under needs. It looks up no object.
func Warnings(p Package) []string {
	out := PolicyWarnings(p)
	for _, w := range p.Lines().Warnings(nil) {
		out = append(out, "needs.policy."+w)
	}
	return out
}
