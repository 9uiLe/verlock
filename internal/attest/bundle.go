package attest

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/9uiLe/verlock/internal/dsse"
)

// artifactNameRE matches checks/<profile>/<id>/(report|stdout|stderr).
var artifactNameRE = regexp.MustCompile(`^checks/[a-z][a-z0-9-]{0,62}/[a-z][a-z0-9-]{0,62}/(report|stdout|stderr)$`)

// WriteBundle writes attestation.json and the artifact map under dir.
func WriteBundle(dir string, env dsse.Envelope, files map[string][]byte) error {
	artRoot := filepath.Join(dir, "artifacts")
	if err := os.MkdirAll(artRoot, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(filepath.Join(dir, "attestation.json"), raw, 0o644); err != nil {
		return err
	}
	for name, body := range files {
		dest, err := artifactPath(dir, name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, body, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func artifactPath(bundleDir, name string) (string, error) {
	if !artifactNameRE.MatchString(name) {
		return "", errors.New("artifact name is not canonical")
	}
	root := filepath.Join(bundleDir, "artifacts")
	full := filepath.Join(root, filepath.FromSlash(name))
	rel, err := filepath.Rel(root, full)
	if err != nil || !filepath.IsLocal(rel) {
		return "", errors.New("artifact path escapes the bundle")
	}
	return full, nil
}

func readRegular(path string, max int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > max {
		return nil, errors.New("too large")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}

func readLimited(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > max {
		return nil, errors.New("too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("too large")
	}
	return b, nil
}
