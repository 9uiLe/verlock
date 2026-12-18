// Package archive extracts a GitHub repository tarball without following
// a path out of the destination directory.
package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// MaxCompressed is the largest gzip stream that will be read.
	MaxCompressed = 256 << 20
	// MaxUncompressed is the largest total of regular-file bytes.
	MaxUncompressed = 1 << 30
	// MaxFile is the largest single regular file.
	MaxFile = 64 << 20
	// MaxFiles is the largest number of entries.
	MaxFiles = 100_000
)

// Extract writes a gzip-compressed tar into dest. dest must already exist.
// Absolute paths, path traversal, escaping symlinks, hard links, and special
// files are rejected. On error, dest may contain a partial tree; callers
// should use a directory they can discard.
func Extract(r io.Reader, dest string) error {
	root, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	st, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("destination is not a real directory")
	}
	counted := &countReader{r: r, max: MaxCompressed}
	gz, err := gzip.NewReader(counted)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var (
		files       int
		total       int64
		prefix      string
		prefixKnown bool
	)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		files++
		if files > MaxFiles {
			return errors.New("archive has too many entries")
		}
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		rel, pfx, skip, err := entryPath(hdr.Name, hdr.Typeflag, prefix, prefixKnown)
		if err != nil {
			return err
		}
		if !prefixKnown {
			prefix = pfx
			prefixKnown = true
		}
		if skip {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeReg, tar.TypeRegA:
			if err := mkdirUnder(root, path.Dir(rel)); err != nil {
				return err
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirUnder(root, rel); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > MaxFile {
				return fmt.Errorf("file %s exceeds the size limit", rel)
			}
			if total > MaxUncompressed-hdr.Size {
				return errors.New("archive exceeds the uncompressed size limit")
			}
			n, err := writeFile(root, rel, io.LimitReader(tr, hdr.Size), hdr.Mode)
			if err != nil {
				return err
			}
			if n != hdr.Size {
				return fmt.Errorf("file %s was shorter than the tar header", rel)
			}
			total += n
		case tar.TypeSymlink:
			if err := writeLink(root, rel, hdr.Linkname); err != nil {
				return err
			}
		default:
			return fmt.Errorf("archive entry %s has unsupported type %q", rel, hdr.Typeflag)
		}
	}
}

func entryPath(name string, typeflag byte, prefix string, prefixKnown bool) (rel, pfx string, skip bool, err error) {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, `\`) || strings.Contains(name, "\n") {
		return "", "", false, errors.New("archive path is illegal")
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../") {
		return "", "", false, errors.New("archive path escapes the destination")
	}
	clean := path.Clean(strings.TrimPrefix(name, "./"))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", "", false, errors.New("archive path escapes the destination")
	}
	if !prefixKnown {
		if i := strings.IndexByte(clean, '/'); i >= 0 {
			pfx = clean[:i]
		} else if typeflag == tar.TypeDir {
			// GitHub's tarball starts with one wrapper directory.
			pfx = clean
			if !safeSeg(pfx) {
				return "", "", false, errors.New("archive wrapper directory is illegal")
			}
			return "", pfx, true, nil
		}
		if pfx != "" && !safeSeg(pfx) {
			return "", "", false, errors.New("archive wrapper directory is illegal")
		}
		prefix = pfx
	}
	if prefix != "" {
		if clean == prefix {
			return "", prefix, true, nil
		}
		lead := prefix + "/"
		if !strings.HasPrefix(clean, lead) {
			return "", "", false, errors.New("archive entries do not share one top-level directory")
		}
		clean = strings.TrimPrefix(clean, lead)
	}
	if clean == "." || clean == "" {
		return "", prefix, true, nil
	}
	if !safeRel(clean) {
		return "", "", false, errors.New("archive path escapes the destination")
	}
	return clean, prefix, false, nil
}

func safeSeg(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 255 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func safeRel(rel string) bool {
	if len(rel) > 4096 {
		return false
	}
	segs := strings.Split(rel, "/")
	if len(segs) > 64 {
		return false
	}
	for _, s := range segs {
		if !safeSeg(s) {
			return false
		}
	}
	return true
}

func mkdirUnder(root, rel string) error {
	if rel == "" || rel == "." {
		return nil
	}
	cur := root
	for _, seg := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, seg)
		if err := os.Mkdir(cur, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
		if err := ensureDir(cur); err != nil {
			return err
		}
	}
	return nil
}

func ensureDir(path string) error {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%s is not a real directory", path)
	}
	syscall.Close(fd)
	return nil
}

func writeFile(root, rel string, r io.Reader, mode int64) (int64, error) {
	if err := mkdirUnder(root, path.Dir(rel)); err != nil {
		return 0, err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	perm := os.FileMode(0644)
	if mode&0111 != 0 {
		perm = 0755
	}
	fd, err := syscall.Open(full, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, uint32(perm))
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), full)
	n, copyErr := io.Copy(f, r)
	closeErr := f.Close()
	if copyErr != nil {
		return n, copyErr
	}
	return n, closeErr
}

func writeLink(root, rel, target string) error {
	if target == "" || strings.ContainsRune(target, 0) || strings.Contains(target, `\`) || strings.HasPrefix(target, "/") {
		return fmt.Errorf("symlink %s has an illegal target", rel)
	}
	resolved := path.Clean(path.Join(path.Dir(rel), target))
	if !safeRel(resolved) {
		return fmt.Errorf("symlink %s escapes the destination", rel)
	}
	if err := mkdirUnder(root, path.Dir(rel)); err != nil {
		return err
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	if _, err := os.Lstat(full); err == nil {
		return fmt.Errorf("symlink %s already exists", rel)
	}
	return os.Symlink(target, full)
}

type countReader struct {
	r   io.Reader
	n   int64
	max int64
}

func (c *countReader) Read(p []byte) (int, error) {
	if c.n >= c.max {
		return 0, errors.New("archive exceeds the compressed size limit")
	}
	remain := c.max - c.n
	if int64(len(p)) > remain {
		p = p[:remain]
	}
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n >= c.max && err == nil {
		return n, errors.New("archive exceeds the compressed size limit")
	}
	return n, err
}
