// Package wflint checks Verlock workflow files for the pinning and
// injection rules the repository requires. It does not execute the workflows.
package wflint

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	pinnedUses = regexp.MustCompile(`^(actions/checkout|actions/setup-go|cachix/install-nix-action|9uiLe/verlock/\.github/workflows/verify-reusable\.yml)@[0-9a-f]{40}$`)
	events     = map[string]struct{}{
		"pull_request":      {},
		"push":              {},
		"workflow_dispatch": {},
		"workflow_call":     {},
	}
	permKeys = map[string]struct{}{
		"contents":      {},
		"pull-requests": {},
	}
)

// Problem is one workflow rule violation.
type Problem struct {
	File    string
	Line    int
	Message string
}

func (p Problem) String() string {
	return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Message)
}

// CheckFile parses one workflow and returns every violation.
func CheckFile(name string, data []byte) []Problem {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return []Problem{{File: name, Message: "YAML did not parse: " + err.Error()}}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return []Problem{{File: name, Message: "workflow YAML must be one document"}}
	}
	root := mappingChild(&doc)
	if root == nil {
		return []Problem{{File: name, Message: "workflow YAML must be a mapping"}}
	}
	var problems []Problem
	if !hasContentsRead(root) {
		problems = append(problems, Problem{File: name, Line: root.Line, Message: "workflow permissions must set contents: read"})
	}
	problems = append(problems, walk(name, root, false, false)...)
	return problems
}

// CheckDir checks .github/workflows and examples/workflows under root.
func CheckDir(root string) ([]Problem, error) {
	var problems []Problem
	for _, rel := range []string{filepath.Join(".github", "workflows"), filepath.Join("examples", "workflows")} {
		dir := filepath.Join(root, rel)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
				continue
			}
			path := filepath.Join(dir, name)
			body, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			problems = append(problems, CheckFile(path, body)...)
		}
	}
	return problems, nil
}

func walk(file string, n *yaml.Node, inJob, inStep bool) []Problem {
	if n == nil {
		return nil
	}
	var problems []Problem
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			problems = append(problems, walk(file, c, inJob, inStep)...)
		}
	case yaml.MappingNode:
		problems = append(problems, checkMapping(file, n, inJob, inStep)...)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			val := n.Content[i+1]
			switch key.Value {
			case "jobs":
				for j := 0; j < len(val.Content); j += 2 {
					problems = append(problems, walk(file, val.Content[j+1], true, false)...)
				}
			case "steps":
				problems = append(problems, walk(file, val, true, true)...)
			case "with", "permissions", "on", "outputs", "env", "defaults":
				problems = append(problems, walk(file, val, inJob, false)...)
			default:
				problems = append(problems, walk(file, val, inJob, inStep)...)
			}
		}
	}
	return problems
}

func checkMapping(file string, n *yaml.Node, inJob, inStep bool) []Problem {
	var problems []Problem
	uses, with, run, perms, on := pair(n, "uses"), pair(n, "with"), pair(n, "run"), pair(n, "permissions"), pair(n, "on")
	if on != nil && !inJob {
		problems = append(problems, checkOn(file, on)...)
	}
	if perms != nil {
		problems = append(problems, checkPerms(file, perms, inJob)...)
	}
	if inStep && run != nil && run.Kind == yaml.ScalarNode && strings.Contains(run.Value, "${{") {
		problems = append(problems, Problem{File: file, Line: run.Line, Message: "run: must not interpolate ${{ }}; pass GitHub context through env"})
	}
	if uses != nil && uses.Kind == yaml.ScalarNode {
		if !pinnedUses.MatchString(uses.Value) {
			problems = append(problems, Problem{File: file, Line: uses.Line, Message: "uses must be an allowlisted action pinned to a 40-character SHA"})
		}
		if strings.HasPrefix(uses.Value, "actions/checkout@") {
			problems = append(problems, checkCheckout(file, uses, with)...)
		}
	}
	return problems
}

func checkOn(file string, n *yaml.Node) []Problem {
	switch n.Kind {
	case yaml.ScalarNode:
		if _, ok := events[n.Value]; !ok {
			return []Problem{{File: file, Line: n.Line, Message: "event " + n.Value + " is not allowed"}}
		}
	case yaml.SequenceNode:
		var problems []Problem
		for _, c := range n.Content {
			if _, ok := events[c.Value]; !ok {
				problems = append(problems, Problem{File: file, Line: c.Line, Message: "event " + c.Value + " is not allowed"})
			}
		}
		return problems
	case yaml.MappingNode:
		var problems []Problem
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i].Value
			if _, ok := events[key]; !ok {
				problems = append(problems, Problem{File: file, Line: n.Content[i].Line, Message: "event " + key + " is not allowed"})
			}
		}
		return problems
	}
	return nil
}

func checkPerms(file string, n *yaml.Node, inJob bool) []Problem {
	if n.Kind != yaml.MappingNode {
		return []Problem{{File: file, Line: n.Line, Message: "permissions must be an explicit mapping"}}
	}
	var problems []Problem
	sawContents := false
	for i := 0; i < len(n.Content); i += 2 {
		key := n.Content[i]
		val := n.Content[i+1]
		if _, ok := permKeys[key.Value]; !ok {
			problems = append(problems, Problem{File: file, Line: key.Line, Message: "permission " + key.Value + " is broader than contents and pull-requests read"})
			continue
		}
		if val.Value != "read" {
			problems = append(problems, Problem{File: file, Line: val.Line, Message: key.Value + " must be read"})
		}
		if key.Value == "contents" && val.Value == "read" {
			sawContents = true
		}
	}
	if inJob && !sawContents {
		problems = append(problems, Problem{File: file, Line: n.Line, Message: "job permissions replace workflow permissions and must set contents: read"})
	}
	return problems
}

func checkCheckout(file string, uses, with *yaml.Node) []Problem {
	var problems []Problem
	if with == nil || with.Kind != yaml.MappingNode {
		return []Problem{{File: file, Line: uses.Line, Message: "actions/checkout must set persist-credentials: false"}}
	}
	persist := pair(with, "persist-credentials")
	if persist == nil || persist.Tag != "!!bool" || persist.Value != "false" {
		problems = append(problems, Problem{File: file, Line: uses.Line, Message: "actions/checkout must set persist-credentials: false"})
	}
	repo := pair(with, "repository")
	if repo != nil {
		if repo.Kind != yaml.ScalarNode || strings.Contains(repo.Value, "${{") || repo.Value != "9uiLe/verlock" {
			problems = append(problems, Problem{File: file, Line: repo.Line, Message: "checkout repository must be the literal 9uiLe/verlock"})
		}
	}
	ref := pair(with, "ref")
	if ref != nil && strings.Contains(ref.Value, "${{") && ref.Value != "${{ job.workflow_sha }}" {
		problems = append(problems, Problem{File: file, Line: ref.Line, Message: "checkout ref expression must be ${{ job.workflow_sha }}"})
	}
	if ref != nil && (strings.Contains(ref.Value, "github.sha") || strings.Contains(ref.Value, "github.event")) {
		problems = append(problems, Problem{File: file, Line: ref.Line, Message: "checkout ref must not follow the triggering commit"})
	}
	return problems
}

func hasContentsRead(root *yaml.Node) bool {
	perms := pair(root, "permissions")
	if perms == nil || perms.Kind != yaml.MappingNode {
		return false
	}
	contents := pair(perms, "contents")
	return contents != nil && contents.Value == "read"
}

func pair(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func mappingChild(doc *yaml.Node) *yaml.Node {
	if doc.Kind == yaml.DocumentNode && len(doc.Content) == 1 {
		return doc.Content[0]
	}
	if doc.Kind == yaml.MappingNode {
		return doc
	}
	return nil
}
