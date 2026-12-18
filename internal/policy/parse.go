package policy

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/9uiLe/verlock/internal/reason"
	"gopkg.in/yaml.v3"
)

const maxPolicyBytes = 1 << 20

var (
	idRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	intRE = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// parse decodes policy YAML. Duplicate keys, anchors, unknown fields, and
// unknown adapters are rejected. Check identity is profile/id and must be
// unique across the whole file. Callers outside this package use Parse,
// which returns a VerifiedPolicy.
func parse(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, reason.E(reason.PolicyInvalid, "policy is empty")
	}
	if len(data) > maxPolicyBytes {
		return nil, reason.E(reason.PolicyInvalid, "policy exceeds 1MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, reason.Ef(reason.PolicyInvalid, "yaml: %v", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, reason.E(reason.PolicyInvalid, "multiple YAML documents are not allowed")
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, reason.E(reason.PolicyInvalid, "policy must be a YAML document")
	}
	root := doc.Content[0]
	if err := rejectAnchors(root); err != nil {
		return nil, reason.E(reason.PolicyInvalid, err.Error())
	}
	fields, _, err := mapping(root)
	if err != nil {
		return nil, reason.E(reason.PolicyInvalid, err.Error())
	}
	if err := unknown(fields, "policy", "version", "failOnEmptyMatch", "sensitivePaths", "profiles"); err != nil {
		return nil, reason.E(reason.PolicyInvalid, err.Error())
	}
	versionNode, ok := fields["version"]
	if !ok {
		return nil, reason.E(reason.PolicyInvalid, "missing version")
	}
	version, err := scalarInt(versionNode, 1, 1)
	if err != nil || version != 1 {
		return nil, reason.E(reason.PolicyInvalid, "version must be integer 1")
	}
	failEmpty := true
	if n, ok := fields["failOnEmptyMatch"]; ok {
		failEmpty, err = scalarBool(n)
		if err != nil {
			return nil, reason.E(reason.PolicyInvalid, "failOnEmptyMatch must be true or false")
		}
	}
	sensitive := append([]string{}, DefaultSensitivePaths...)
	if n, ok := fields["sensitivePaths"]; ok {
		list, err := stringList(n)
		if err != nil {
			return nil, reason.Ef(reason.PolicyInvalid, "sensitivePaths: %v", err)
		}
		seen := make(map[string]struct{}, len(list))
		for _, g := range list {
			if err := ValidateGlob(g); err != nil {
				return nil, reason.Ef(reason.PolicyInvalid, "sensitivePaths: %v", err)
			}
			if _, dup := seen[g]; dup {
				return nil, reason.Ef(reason.PolicyInvalid, "duplicate sensitive path %q", g)
			}
			seen[g] = struct{}{}
		}
		sensitive = list
	}
	profNode, ok := fields["profiles"]
	if !ok {
		return nil, reason.E(reason.PolicyInvalid, "missing profiles")
	}
	profiles, byID, err := parseProfiles(profNode)
	if err != nil {
		return nil, err
	}
	return &Policy{
		Version:          version,
		FailOnEmptyMatch: failEmpty,
		SensitivePaths:   sensitive,
		Profiles:         profiles,
		byID:             byID,
	}, nil
}

func parseProfiles(n *yaml.Node) ([]Profile, map[string]Check, error) {
	fields, order, err := mapping(n)
	if err != nil {
		return nil, nil, reason.Ef(reason.PolicyInvalid, "profiles: %v", err)
	}
	if len(order) == 0 || len(order) > 64 {
		return nil, nil, reason.E(reason.PolicyInvalid, "profiles must contain 1 to 64 entries")
	}
	byID := make(map[string]Check)
	out := make([]Profile, 0, len(order))
	for _, name := range order {
		if !idRE.MatchString(name) {
			return nil, nil, reason.Ef(reason.PolicyInvalid, "profile name %q must match %s", name, idRE.String())
		}
		prof, err := parseProfile(name, fields[name])
		if err != nil {
			return nil, nil, err
		}
		for _, c := range prof.Checks {
			if _, dup := byID[c.QualifiedID]; dup {
				return nil, nil, reason.Ef(reason.PolicyInvalid, "duplicate check id %s", c.QualifiedID)
			}
			byID[c.QualifiedID] = c
		}
		out = append(out, prof)
	}
	return out, byID, nil
}

func parseProfile(name string, n *yaml.Node) (Profile, error) {
	fields, _, err := mapping(n)
	if err != nil {
		return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s: %v", name, err)
	}
	if err := unknown(fields, "profile "+name, "paths", "checks"); err != nil {
		return Profile{}, reason.E(reason.PolicyInvalid, err.Error())
	}
	pathNode, ok := fields["paths"]
	if !ok {
		return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s: missing paths", name)
	}
	paths, err := stringList(pathNode)
	if err != nil {
		return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s paths: %v", name, err)
	}
	if len(paths) == 0 || len(paths) > 64 {
		return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s: paths must contain 1 to 64 globs", name)
	}
	for _, g := range paths {
		if err := ValidateGlob(g); err != nil {
			return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s: %v", name, err)
		}
	}
	checkNode, ok := fields["checks"]
	if !ok {
		return Profile{}, reason.Ef(reason.PolicyInvalid, "profile %s: missing checks", name)
	}
	checks, err := parseChecks(name, checkNode)
	if err != nil {
		return Profile{}, err
	}
	return Profile{Name: name, Paths: paths, Checks: checks}, nil
}

func parseChecks(profile string, n *yaml.Node) ([]Check, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, reason.Ef(reason.PolicyInvalid, "profile %s: checks must be a list", profile)
	}
	if len(n.Content) == 0 || len(n.Content) > 32 {
		return nil, reason.Ef(reason.PolicyInvalid, "profile %s: checks must contain 1 to 32 entries", profile)
	}
	seen := make(map[string]struct{})
	out := make([]Check, 0, len(n.Content))
	for _, item := range n.Content {
		c, err := parseCheck(profile, item)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[c.ID]; dup {
			return nil, reason.Ef(reason.PolicyInvalid, "duplicate check id %s", c.QualifiedID)
		}
		seen[c.ID] = struct{}{}
		out = append(out, c)
	}
	return out, nil
}

func parseCheck(profile string, n *yaml.Node) (Check, error) {
	fields, _, err := mapping(n)
	if err != nil {
		return Check{}, reason.Ef(reason.PolicyInvalid, "profile %s check: %v", profile, err)
	}
	if err := unknown(fields, "check", "id", "adapter", "command", "timeoutSeconds", "report", "require"); err != nil {
		return Check{}, reason.E(reason.PolicyInvalid, err.Error())
	}
	idNode, ok := fields["id"]
	if !ok {
		return Check{}, reason.Ef(reason.PolicyInvalid, "profile %s: check is missing id", profile)
	}
	id, err := scalarString(idNode)
	if err != nil || !idRE.MatchString(id) {
		return Check{}, reason.Ef(reason.PolicyInvalid, "profile %s: check id must match %s", profile, idRE.String())
	}
	adNode, ok := fields["adapter"]
	if !ok {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: missing adapter", profile, id)
	}
	adapter, err := scalarString(adNode)
	if err != nil {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: adapter must be a string", profile, id)
	}
	switch adapter {
	case AdapterJUnit, AdapterRuff, AdapterExit:
	default:
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: unknown adapter %q", profile, id, adapter)
	}
	cmdNode, ok := fields["command"]
	if !ok {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: missing command", profile, id)
	}
	command, err := stringList(cmdNode)
	if err != nil {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s command: %v", profile, id, err)
	}
	commandString, err := CanonicalCommand(command)
	if err != nil {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, errMsg(err))
	}
	toNode, ok := fields["timeoutSeconds"]
	if !ok {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: missing timeoutSeconds", profile, id)
	}
	timeout, err := scalarInt(toNode, 1, 86400)
	if err != nil {
		return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: timeoutSeconds must be an integer from 1 to 86400", profile, id)
	}
	reportPath := ""
	if rn, ok := fields["report"]; ok {
		reportPath, err = scalarString(rn)
		if err != nil {
			return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: report must be a string", profile, id)
		}
		if err := validateRel(reportPath); err != nil {
			return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: report path is illegal", profile, id)
		}
	}
	switch adapter {
	case AdapterJUnit, AdapterRuff:
		if reportPath == "" {
			return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: report is required", profile, id)
		}
	case AdapterExit:
		if _, ok := fields["report"]; ok {
			return Check{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: exit-code/v1 does not take a report", profile, id)
		}
	}
	req := Require{ExitCode: 0}
	if adapter == AdapterRuff {
		req.MaxViolations = 0
	}
	if rn, ok := fields["require"]; ok {
		parsed, err := parseRequire(profile, id, adapter, rn)
		if err != nil {
			return Check{}, err
		}
		req = parsed
	} else if adapter == AdapterJUnit {
		req = Require{ExitCode: 0, MinExecuted: 0, MaxFailed: 0, MaxErrors: 0}
	}
	return Check{
		ID:             id,
		QualifiedID:    profile + "/" + id,
		Adapter:        adapter,
		Command:        command,
		CommandString:  commandString,
		TimeoutSeconds: timeout,
		Report:         reportPath,
		Require:        req,
	}, nil
}

func parseRequire(profile, id, adapter string, n *yaml.Node) (Require, error) {
	fields, _, err := mapping(n)
	if err != nil {
		return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s require: %v", profile, id, err)
	}
	var allowed []string
	switch adapter {
	case AdapterJUnit:
		allowed = []string{"exitCode", "minExecuted", "maxFailed", "maxErrors", "maxSkipped"}
	case AdapterRuff:
		allowed = []string{"exitCode", "maxViolations"}
	default:
		allowed = []string{"exitCode"}
	}
	if err := unknown(fields, "require", allowed...); err != nil {
		return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, err)
	}
	req := Require{ExitCode: 0}
	if node, ok := fields["exitCode"]; ok {
		v, err := scalarInt(node, 0, 255)
		if err != nil {
			return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: exitCode must be an integer from 0 to 255", profile, id)
		}
		req.ExitCode = v
	}
	switch adapter {
	case AdapterJUnit:
		req.MinExecuted, err = optionalCount(fields, "minExecuted", 0)
		if err != nil {
			return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, err)
		}
		req.MaxFailed, err = optionalCount(fields, "maxFailed", 0)
		if err != nil {
			return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, err)
		}
		req.MaxErrors, err = optionalCount(fields, "maxErrors", 0)
		if err != nil {
			return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, err)
		}
		if node, ok := fields["maxSkipped"]; ok {
			v, err := scalarInt(node, 0, 1_000_000)
			if err != nil {
				return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: maxSkipped must be an integer from 0 to 1000000", profile, id)
			}
			req.MaxSkipped = &v
		}
	case AdapterRuff:
		req.MaxViolations, err = optionalCount(fields, "maxViolations", 0)
		if err != nil {
			return Require{}, reason.Ef(reason.PolicyInvalid, "check %s/%s: %v", profile, id, err)
		}
	}
	return req, nil
}

func optionalCount(fields map[string]*yaml.Node, key string, def int) (int, error) {
	node, ok := fields[key]
	if !ok {
		return def, nil
	}
	return scalarInt(node, 0, 1_000_000)
}

func mapping(n *yaml.Node) (map[string]*yaml.Node, []string, error) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil, fmt.Errorf("expected a mapping")
	}
	if len(n.Content)%2 != 0 {
		return nil, nil, fmt.Errorf("invalid mapping")
	}
	out := make(map[string]*yaml.Node, len(n.Content)/2)
	order := make([]string, 0, len(n.Content)/2)
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		v := n.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
			return nil, nil, fmt.Errorf("line %d: mapping keys must be strings", k.Line)
		}
		if k.Value == "<<" {
			return nil, nil, fmt.Errorf("line %d: YAML merge keys are not allowed", k.Line)
		}
		if _, dup := out[k.Value]; dup {
			return nil, nil, fmt.Errorf("line %d: duplicate key %q", k.Line, k.Value)
		}
		out[k.Value] = v
		order = append(order, k.Value)
	}
	return out, order, nil
}

func unknown(fields map[string]*yaml.Node, where string, allowed ...string) error {
	allow := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		allow[k] = struct{}{}
	}
	var bad []string
	for k := range fields {
		if _, ok := allow[k]; !ok {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("%s: unknown field %s", where, strings.Join(bad, ", "))
}

func stringList(n *yaml.Node) ([]string, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("expected a list")
	}
	out := make([]string, 0, len(n.Content))
	for _, c := range n.Content {
		s, err := scalarString(c)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func scalarString(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", fmt.Errorf("line %d: expected a string (quote values that look like booleans or numbers)", n.Line)
	}
	if strings.Contains(n.Value, "\x00") {
		return "", fmt.Errorf("line %d: string contains NUL", n.Line)
	}
	return n.Value, nil
}

func scalarBool(n *yaml.Node) (bool, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" || (n.Value != "true" && n.Value != "false") {
		return false, fmt.Errorf("expected true or false")
	}
	return n.Value == "true", nil
}

func scalarInt(n *yaml.Node, min, max int) (int, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" || !intRE.MatchString(n.Value) {
		return 0, fmt.Errorf("expected a canonical integer")
	}
	v, err := strconv.Atoi(n.Value)
	if err != nil || v < min || v > max {
		return 0, fmt.Errorf("out of range")
	}
	return v, nil
}

func rejectAnchors(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("line %d: YAML anchors and aliases are not allowed", n.Line)
	}
	for _, c := range n.Content {
		if err := rejectAnchors(c); err != nil {
			return err
		}
	}
	return nil
}

func errMsg(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func errDuplicate(id string) error {
	return reason.Ef(reason.PolicyInvalid, "duplicate check id %s", id)
}

func errEmptyMatch() error {
	return reason.E(reason.EmptyProfileMatch, "no profile matched the changed files")
}

func errUnknownAdapter(name string) error {
	return reason.Ef(reason.PolicyInvalid, "unknown adapter %q", name)
}
