package policy

import (
	"os"
	"strings"
	"testing"
)

const sample = `
version: 1
profiles:
  python:
    paths: ["**/*.py", "/pyproject.toml"]
    checks:
      - id: unit
        adapter: junit-xml/v1
        command: ["pytest", "-q"]
        timeoutSeconds: 60
        report: reports/junit.xml
        require:
          minExecuted: 1
          maxFailed: 0
          maxErrors: 0
          maxSkipped: 0
      - id: lint
        adapter: ruff-json/v1
        command: ["ruff", "check", "."]
        timeoutSeconds: 30
        report: reports/ruff.json
        require:
          maxViolations: 0
  web:
    paths: ["web/**"]
    checks:
      - id: build
        adapter: exit-code/v1
        command: ["npm", "run", "build"]
        timeoutSeconds: 60
        require:
          exitCode: 0
`

func TestParseResolveAndDigest(t *testing.T) {
	p := mustParse(t, sample)
	if !p.FailOnEmptyMatch {
		t.Fatal("default failOnEmptyMatch")
	}
	if len(p.SensitivePaths) != len(DefaultSensitivePaths) {
		t.Fatalf("defaults %v", p.SensitivePaths)
	}
	web, err := p.Resolve([]string{"web/app.py"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(web.Profiles, ",") != "python,web" {
		t.Fatalf("profiles %v", web.Profiles)
	}
	if ids(web.Checks) != "python/unit,python/lint,web/build" {
		t.Fatalf("checks %s", ids(web.Checks))
	}
	only, err := p.Resolve([]string{"src/a.py"})
	if err != nil || ids(only.Checks) != "python/unit,python/lint" {
		t.Fatalf("python only: %+v %v", only.Checks, err)
	}
	root, err := p.Resolve([]string{"pyproject.toml"})
	if err != nil || ids(root.Checks) != "python/unit,python/lint" {
		t.Fatal(err, ids(root.Checks))
	}
	if _, err := p.Resolve([]string{"pkg/pyproject.toml"}); err == nil {
		t.Fatal("anchored /pyproject.toml matched a nested path")
	}
	if _, err := p.Resolve([]string{"README.md"}); err == nil || !strings.Contains(err.Error(), "empty-profile-match") {
		t.Fatalf("empty match: %v", err)
	}
	d1, err := p.Digest()
	if err != nil || !strings.HasPrefix(d1, "sha256:") || len(d1) != len("sha256:")+64 {
		t.Fatal(d1, err)
	}
	p2 := mustParse(t, sample)
	d2, _ := p2.Digest()
	if d1 != d2 {
		t.Fatal("digest unstable")
	}
	omitted := mustParse(t, strings.Replace(sample, "version: 1\n", "version: 1\nfailOnEmptyMatch: true\n", 1))
	// Inserting failOnEmptyMatch true must not change the digest when it is the default.
	// sensitivePaths are still the defaults either way.
	od, _ := omitted.Digest()
	if od != d1 {
		t.Fatalf("explicit default changed digest\n%s\n%s", d1, od)
	}
	changed := strings.Replace(sample, `["pytest", "-q"]`, `["pytest", "-q", "--tb=no"]`, 1)
	cd, _ := mustParse(t, changed).Digest()
	if cd == d1 {
		t.Fatal("command change did not change digest")
	}
	canon, _ := p.Canonical()
	if !strings.Contains(string(canon), `"commandString":"pytest -q"`) {
		t.Fatalf("canonical %s", canon)
	}
	if strings.Contains(string(canon), `\u0026`) {
		t.Fatal("html escaped")
	}
}

func TestStrictPolicy(t *testing.T) {
	cases := []string{
		strings.Replace(sample, "version: 1", "version: 1\nversion: 1", 1),
		strings.Replace(sample, "version: 1", "version: 1\nimage: nope", 1),
		strings.Replace(sample, "junit-xml/v1", "pytest-junit/v1", 1),
		strings.Replace(sample, "id: unit", "id: unit\n        id: other", 1),
		"version: 1\nprofiles:\n  python: &a\n    paths: ['**']\n    checks: []\n",
		sample + "\n---\nversion: 1\n",
	}
	for _, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Fatalf("accepted invalid policy:\n%s", c)
		}
	}
}

func TestGlobsAndSensitive(t *testing.T) {
	p := mustParse(t, "version: 1\nprofiles:\n  go:\n    paths: ['**/*.go']\n    checks:\n      - id: test\n        adapter: exit-code/v1\n        command: ['go', 'test', './...']\n        timeoutSeconds: 10\n")
	matches, err := p.SensitiveMatches([]string{
		".github/workflows/ci.yml",
		"App/project.pbxproj",
		"android/gradlew",
		"build.gradle.kts",
		"ios/App.xcscheme",
		"Plans/App.xctestplan",
		"Package.swift",
		".verlock/policy.yaml",
		"src/Main.swift",
		"sub/.github/workflows/ci.yml",
		"flake.nix",
		"flake.lock",
		"nix/flake.lock",
		"flake.nix.bak",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range matches {
		got[m.Path] = true
	}
	for _, path := range []string{
		".github/workflows/ci.yml", "App/project.pbxproj", "android/gradlew",
		"build.gradle.kts", "ios/App.xcscheme", "Plans/App.xctestplan",
		"Package.swift", ".verlock/policy.yaml", "flake.nix", "flake.lock",
		"nix/flake.lock",
	} {
		if !got[path] {
			t.Errorf("missing sensitive match %s", path)
		}
	}
	if got["src/Main.swift"] || got["sub/.github/workflows/ci.yml"] || got["flake.nix.bak"] {
		t.Fatalf("unexpected matches %v", matches)
	}
	ok, err := Match("*.gradle*", "settings.gradle")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	ok, err = Match("web/**", "web")
	if err != nil || !ok {
		t.Fatal("web/** should match web")
	}
	ok, _ = Match("web/**", "src/web/a.ts")
	if ok {
		t.Fatal("web/** matched nested web")
	}
}

func TestChangedFiles(t *testing.T) {
	text := []byte("# comment\n\nM\tsrc/a.py\nD\told.py\nR100\told_name.py\tnew_name.py\npkg/{a => b}/c.py\n\"qu oted.go\"\n")
	got, err := ParseChangedFiles(text)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"src/a.py", "old.py", "old_name.py", "new_name.py", "pkg/a/c.py", "pkg/b/c.py", "qu oted.go"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %v", got)
	}
	z := []byte("M\x00src/a.py\x00R090\x00old.py\x00new.py\x00")
	got, err = ParseChangedFiles(z)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "src/a.py|old.py|new.py" {
		t.Fatalf("z got %v", got)
	}
	if _, err := ParseChangedFiles([]byte("../etc/passwd\n")); err == nil {
		t.Fatal("accepted traversal")
	}
	p := mustParse(t, sample)
	res, err := p.Resolve([]string{"old_name.py", "new_name.py"})
	if err != nil || ids(res.Checks) != "python/unit,python/lint" {
		t.Fatal(err, res)
	}
}

func TestExamplePolicy(t *testing.T) {
	b, err := os.ReadFile("../../examples/policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Resolve([]string{"web/app.py", "requirements-dev.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if ids(res.Checks) != "python/unit,python/lint,web/build" {
		t.Fatalf("%s", ids(res.Checks))
	}
	hits, err := p.SensitiveMatches([]string{"flake.nix", "flake.lock", "src/Main.swift"})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, hit := range hits {
		seen[hit.Path] = true
	}
	if !seen["flake.nix"] || !seen["flake.lock"] || seen["src/Main.swift"] {
		t.Fatalf("example sensitive paths: %+v", hits)
	}
	if _, err := p.Canonical(); err != nil {
		t.Fatal(err)
	}
}

func TestCommandQuoting(t *testing.T) {
	got, err := CanonicalCommand([]string{"echo", "hello world", "it's"})
	if err != nil {
		t.Fatal(err)
	}
	if got != "echo 'hello world' 'it'\\''s'" {
		t.Fatalf("%s", got)
	}
}

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	if p.p == nil {
		t.Fatal("parse did not issue a policy")
	}
	return p.p
}

func ids(checks []Check) string {
	out := make([]string, len(checks))
	for i, c := range checks {
		out[i] = c.QualifiedID
	}
	return strings.Join(out, ",")
}
