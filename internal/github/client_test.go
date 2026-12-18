package github

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPullFilesIncludeRenameAndRejectEscape(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"default_branch":"main"}`))
	})
	mux.HandleFunc("/repos/acme/widget/pulls/4", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"number":4,"head":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"base":{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}`))
	})
	mux.HandleFunc("/repos/acme/widget/pulls/4/files", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"filename":"src/new.py","status":"renamed","previous_filename":"src/old.py"}]`))
	})
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		const body = "version: 1\nprofiles:\n  app:\n    paths: [\"**/*.py\"]\n    checks:\n      - id: unit\n        adapter: exit-code/v1\n        command: [\"true\"]\n        timeoutSeconds: 5\n"
		fmt.Fprintf(w, `{"type":"file","encoding":"base64","size":%d,"sha":"dddddddddddddddddddddddddddddddddddddddd","content":"%s"}`, len(body), base64.StdEncoding.EncodeToString([]byte(body)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	src, err := (&Client{BaseURL: srv.URL}).PullSource(context.Background(), "acme/widget", 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(src.Changed) != 2 || src.Changed[0] != "src/new.py" || src.Changed[1] != "src/old.py" {
		t.Fatalf("%v", src.Changed)
	}
	if src.PolicyBlobSHA != "dddddddddddddddddddddddddddddddddddddddd" {
		t.Fatal(src.PolicyBlobSHA)
	}
}

func TestSHASourceUsesDefaultBranchCompare(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const base = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/acme/widget/commits/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/"+sha) {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"sha":"%s"}`, sha)
	})
	mux.HandleFunc("/repos/acme/widget/compare/", func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "main..."+sha) {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"base_commit":{"sha":"%s"},"files":[{"filename":"src/a.py","status":"modified"}]}`, base)
	})
	mux.HandleFunc("/repos/acme/widget/contents/.verlock/policy.yaml", func(w http.ResponseWriter, r *http.Request) {
		const body = "version: 1\nprofiles:\n  app:\n    paths: [\"**/*.py\"]\n    checks:\n      - id: unit\n        adapter: exit-code/v1\n        command: [\"true\"]\n        timeoutSeconds: 5\n"
		fmt.Fprintf(w, `{"type":"file","encoding":"base64","size":%d,"sha":"dddddddddddddddddddddddddddddddddddddddd","content":"%s"}`, len(body), base64.StdEncoding.EncodeToString([]byte(body)))
	})
	mux.HandleFunc("/repos/acme/widget", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"default_branch":"main"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	src, err := (&Client{BaseURL: srv.URL, HTTP: srv.Client()}).SHASource(context.Background(), "acme/widget", sha)
	if err != nil {
		t.Fatal(err)
	}
	if src.HeadSHA != sha || src.BaseSHA != base || len(src.Changed) != 1 || src.Changed[0] != "src/a.py" {
		t.Fatalf("%+v", src)
	}
}

func TestRejectsEscapingChangedPath(t *testing.T) {
	_, err := pathsFromFiles([]ghFile{{Filename: "../x"}})
	if err == nil {
		t.Fatal("accepted ../x")
	}
}
