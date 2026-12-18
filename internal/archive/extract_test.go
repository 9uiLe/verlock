package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractStripsWrapperAndKeepsExecutable(t *testing.T) {
	body := pack(t,
		ent{"acme-widget-abcd/", tar.TypeDir, "", nil, 0755},
		ent{"acme-widget-abcd/bin/check", tar.TypeReg, "", []byte("#!/bin/sh\necho ok\n"), 0755},
		ent{"acme-widget-abcd/src/a.py", tar.TypeReg, "", []byte("print(1)\n"), 0644},
	)
	dest := t.TempDir()
	if err := Extract(bytes.NewReader(body), dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "src", "a.py"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "print(1)\n" {
		t.Fatalf("%q", got)
	}
	st, err := os.Stat(filepath.Join(dest, "bin", "check"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&0111 == 0 {
		t.Fatalf("mode %v", st.Mode())
	}
	if _, err := os.Stat(filepath.Join(dest, "acme-widget-abcd")); !os.IsNotExist(err) {
		t.Fatal("wrapper directory was kept")
	}
}

func TestExtractRejectsTraversalSymlinkAndSpecial(t *testing.T) {
	cases := []struct {
		name string
		ents []ent
	}{
		{"absolute", []ent{{"/etc/passwd", tar.TypeReg, "", []byte("x"), 0644}}},
		{"dotdot", []ent{{"repo/../../etc/passwd", tar.TypeReg, "", []byte("x"), 0644}}},
		{"symlink out", []ent{
			{"repo/link", tar.TypeSymlink, "/etc/passwd", nil, 0777},
		}},
		{"symlink relative escape", []ent{
			{"repo/sub/link", tar.TypeSymlink, "../../outside", nil, 0777},
		}},
		{"fifo", []ent{{"repo/pipe", tar.TypeFifo, "", nil, 0644}}},
		{"hardlink", []ent{{"repo/h", tar.TypeLink, "repo/a", nil, 0644}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dest := t.TempDir()
			err := Extract(bytes.NewReader(pack(t, tc.ents...)), dest)
			if err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestExtractAllowsSymlinkInsideRoot(t *testing.T) {
	body := pack(t,
		ent{"repo/src/a.py", tar.TypeReg, "", []byte("x"), 0644},
		ent{"repo/sub/link", tar.TypeSymlink, "../src/a.py", nil, 0777},
	)
	dest := t.TempDir()
	if err := Extract(bytes.NewReader(body), dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.Readlink(filepath.Join(dest, "sub", "link"))
	if err != nil {
		t.Fatal(err)
	}
	if got != "../src/a.py" {
		t.Fatalf("target %s", got)
	}
}

type ent struct {
	name     string
	typeflag byte
	link     string
	body     []byte
	mode     int64
}

func pack(t *testing.T, ents ...ent) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range ents {
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Typeflag: e.typeflag,
			Linkname: e.link,
			Size:     int64(len(e.body)),
		}
		if e.typeflag == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
