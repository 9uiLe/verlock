package github

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContentsUsesRefQueryAndRejectsEscape(t *testing.T) {
	const body = "version: 1\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ref") != "main" {
			http.Error(w, "wrong ref", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"type":"file","encoding":"base64","size":` + itoa(len(body)) + `,"sha":"dddddddddddddddddddddddddddddddddddddddd","content":"` + base64.StdEncoding.EncodeToString([]byte(body)) + `"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	got, sha, err := c.Contents(context.Background(), "acme/widget", ".verlock/policy.yaml", "main")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body || sha != "dddddddddddddddddddddddddddddddddddddddd" {
		t.Fatalf("%q %s", got, sha)
	}
	if _, _, err := c.Contents(context.Background(), "acme/widget", "../policy.yaml", "main"); err == nil {
		t.Fatal("accepted a path escape")
	}
	if _, _, err := c.Contents(context.Background(), "acme/widget", ".verlock/policy.yaml", "refs/heads/../main"); err == nil {
		t.Fatal("accepted a ref escape")
	}
}

func TestResolveVerlockRefRejectsHeadsAndTags(t *testing.T) {
	const commit = "cccccccccccccccccccccccccccccccccccccccc"
	var gotPath string
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget/git/ref/", func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		if !strings.HasSuffix(r.URL.Path, "/verlock/pr-4") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"ref":"refs/verlock/pr-4","object":{"type":"commit","sha":"` + commit + `"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	sha, err := c.ResolveVerlockRef(context.Background(), "acme/widget", "refs/verlock/pr-4")
	if err != nil {
		t.Fatal(err)
	}
	if sha != commit || gotPath != "/repos/acme/widget/git/ref/verlock/pr-4" {
		t.Fatalf("sha %s path %s", sha, gotPath)
	}
	for _, ref := range []string{"refs/heads/main", "refs/pull/4/head", "refs/tags/v1", "refs/verlock/../pr-4", "main"} {
		if _, err := c.ResolveVerlockRef(context.Background(), "acme/widget", ref); err == nil {
			t.Fatalf("accepted %s", ref)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
