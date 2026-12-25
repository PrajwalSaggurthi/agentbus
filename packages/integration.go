package packages

// The integration kind: a spec is integration.Input. A package fixes where its
// integration's calls go: it takes no inputs, so another address is another
// package. It names no secret and no credential: the secret is
// integration/<name>, which the person sets in control's store once the
// integration is added (api/integrations.go). The integration has the package's
// name.

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/staysup/agentbus/integration"
)

// checkIntegration checks an integration package's spec, with integration's own
// check.
func checkIntegration(p Package) *Refusal {
	if p.Inputs != nil {
		return refuse("inputs", "an integration package takes none: it fixes where its calls go, and a service at another address is another package")
	}
	if r := walkInputs(p.Spec, "spec", nil, nil); r != nil {
		return r
	}
	rec, r := integrationOf(p)
	if r != nil {
		return r
	}
	// One name for the package, its integration and its secret.
	if rec.Name != p.Package {
		return refuse("spec.name", "must be the package's name, %s: its integration has that name, and its secret is integration/%s", p.Package, p.Package)
	}
	switch declared := p.Needs != nil && p.Needs.Secret != nil; {
	case rec.Secret != "" && !declared:
		return refuse("needs.secret", "is required: the service takes a secret, and how says how a person gets it")
	case rec.Secret == "" && declared:
		return refuse("needs.secret", "the service takes no secret (spec.mcp.auth none)")
	}
	return nil
}

// Integration is the integration the package name makes, bound to no secret and
// with no tool read, or false for no such package. It is where every address an
// integration's calls go to comes from. Each call makes a new one.
func (s *Set) Integration(name string) (integration.Record, bool) {
	p, ok := s.Get(KindIntegration, name)
	if !ok {
		return integration.Record{}, false
	}
	rec, r := integrationOf(p)
	return rec, r == nil // Load has checked it
}

// walkInputs refuses a string of v that holds $inputs but is not one whole
// expression naming an input, and marks each input used.
func walkInputs(v any, field string, in *Inputs, used map[string]bool) *Refusal {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(v) {
			if r := walkInputs(v[k], field+"."+k, in, used); r != nil {
				return r
			}
		}
	case []any:
		for i, e := range v {
			if r := walkInputs(e, field+"["+strconv.Itoa(i)+"]", in, used); r != nil {
				return r
			}
		}
	case string:
		name, r := inputOf(v, field, in)
		if r != nil {
			return r
		}
		if name != "" {
			used[name] = true
		}
	}
	return nil
}

// fillTree is v with each whole $inputs.<name> string replaced by its value
// in vals; one with no value is left out of its object (an optional input
// with no default). filled, when set, notes each field an input gave.
func fillTree(v any, vals map[string]string, filled map[string]string) any {
	return fill(v, "spec", vals, filled)
}

func fill(v any, field string, vals map[string]string, filled map[string]string) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range v {
			if s, ok := e.(string); ok {
				if m := exprShape.FindStringSubmatch(s); m != nil {
					val, has := vals[m[1]]
					if !has {
						continue
					}
					out[k] = val
					if filled != nil {
						filled[strings.TrimPrefix(field+"."+k, "spec.")] = m[1]
					}
					continue
				}
			}
			out[k] = fill(e, field+"."+k, vals, filled)
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for i, e := range v {
			out = append(out, fill(e, field+"["+strconv.Itoa(i)+"]", vals, filled))
		}
		return out
	case string:
		if m := exprShape.FindStringSubmatch(v); m != nil {
			return vals[m[1]]
		}
	}
	return v
}

// integrationOf reads p's spec as the integration it makes, and checks it.
func integrationOf(p Package) (integration.Record, *Refusal) {
	b, err := json.Marshal(p.Spec)
	if err != nil {
		return integration.Record{}, refuse("spec", "cannot be read as an integration")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var in integration.Input
	if err := dec.Decode(&in); err != nil {
		return integration.Record{}, refuse("spec", "is not an integration's fields (name, title, mcp, http, git): each with its own fields, mcp.tools a map of tool to kind")
	}
	rec, err := integration.Check(in)
	var bad *integration.Invalid
	if errors.As(err, &bad) {
		field := "spec"
		if bad.Field != "" {
			field += "." + bad.Field
		}
		return integration.Record{}, refuse(field, "%s", bad.Why)
	}
	if err != nil {
		return integration.Record{}, refuse("spec", "is not an integration")
	}
	rec.From = &integration.From{Package: p.Package, Version: p.Version}
	return rec, nil
}

// inputValues are the caller's inputs, checked against p's, with the
// defaults of those it left out.
func inputValues(p Package, with map[string]json.RawMessage) (map[string]string, *Refusal) {
	vals := map[string]string{}
	names := make([]string, 0, len(with))
	for name := range with {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := with[name]
		field := "with." + name
		if p.Inputs == nil {
			return nil, refuse(field, "package %s takes no inputs", p.Package)
		}
		i, ok := p.Inputs.Properties[name]
		if !ok {
			return nil, refuse(field, "is not an input of package %s (%s)", p.Package, inputNames(p.Inputs))
		}
		var sp *string
		if json.Unmarshal(raw, &sp) != nil || sp == nil {
			return nil, refuse(field, "must be a string")
		}
		if i.Enum != nil && !contains(i.Enum, *sp) {
			return nil, refuse(field, "must be one of %s", strings.Join(i.Enum, ", "))
		}
		vals[name] = *sp
	}
	if p.Inputs != nil {
		for _, name := range p.Inputs.Required {
			if _, given := vals[name]; !given && p.Inputs.Properties[name].Default == nil {
				return nil, refuse("with."+name, "is required by package %s", p.Package)
			}
		}
		for name, i := range p.Inputs.Properties {
			if _, given := vals[name]; !given && i.Default != nil {
				vals[name] = *i.Default
			}
		}
	}
	return vals, nil
}
