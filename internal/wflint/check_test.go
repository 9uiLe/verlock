package wflint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectsInjectionUnpinnedCheckoutAndPrivilegedEvents(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "injection",
			yaml: "" +
				"name: bad\n" +
				"on: pull_request\n" +
				"permissions:\n  contents: read\n" +
				"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n" +
				"      - run: echo ${{ github.event.pull_request.title }}\n",
			want: "must not interpolate",
		},
		{
			name: "tag pin",
			yaml: "" +
				"name: bad\n" +
				"on: [push]\n" +
				"permissions:\n  contents: read\n" +
				"jobs:\n  t:\n    steps:\n" +
				"      - uses: actions/checkout@v4\n" +
				"        with:\n          persist-credentials: false\n",
			want: "40-character SHA",
		},
		{
			name: "credentials",
			yaml: "" +
				"name: bad\n" +
				"on:\n  pull_request:\n" +
				"permissions:\n  contents: read\n" +
				"jobs:\n  t:\n    steps:\n" +
				"      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
			want: "persist-credentials",
		},
		{
			name: "privileged event",
			yaml: "" +
				"name: bad\n" +
				"on:\n  pull_request_target:\n" +
				"permissions:\n  contents: read\n" +
				"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
			want: "not allowed",
		},
		{
			name: "write permission",
			yaml: "" +
				"name: bad\n" +
				"on: workflow_dispatch\n" +
				"permissions:\n  contents: write\n" +
				"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
			want: "must be read",
		},
		{
			name: "checkout follows the event sha",
			yaml: "" +
				"name: bad\n" +
				"on: workflow_call\n" +
				"permissions:\n  contents: read\n" +
				"jobs:\n  t:\n    steps:\n" +
				"      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n" +
				"        with:\n          persist-credentials: false\n          ref: ${{ github.sha }}\n",
			want: "job.workflow_sha",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := CheckFile("bad.yml", []byte(tc.yaml))
			if len(problems) == 0 {
				t.Fatal("accepted")
			}
			var joined string
			for _, p := range problems {
				joined += p.Message + "\n"
			}
			if !strings.Contains(joined, tc.want) {
				t.Fatal(joined)
			}
		})
	}
}

func TestRepositoryWorkflows(t *testing.T) {
	root := moduleRoot(t)
	problems, err := CheckDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		for _, p := range problems {
			t.Error(p)
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
