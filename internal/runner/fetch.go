package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/9uiLe/verlock/internal/archive"
	"github.com/9uiLe/verlock/internal/github"
)

func fetchSource(ctx context.Context, client *github.Client, repo string, pr int, sha, work string) (FetchedSourceProof, error) {
	var src github.Source
	var err error
	if pr > 0 {
		src, err = client.PullSource(ctx, repo, pr)
	} else {
		src, err = client.SHASource(ctx, repo, sha)
	}
	if err != nil {
		return FetchedSourceProof{}, err
	}
	body, err := client.OpenTarball(ctx, repo, src.HeadSHA)
	if err != nil {
		return FetchedSourceProof{}, err
	}
	defer body.Close()
	root := filepath.Join(work, "src")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return FetchedSourceProof{}, err
	}
	if err := archive.Extract(body, root); err != nil {
		return FetchedSourceProof{}, fmt.Errorf("extract: %w", err)
	}
	return Accept(FetchInput{
		Repo:       repo,
		PR:         pr,
		Head:       src.HeadSHA,
		Base:       src.BaseSHA,
		Changed:    src.Changed,
		PolicyYAML: src.Policy,
		BlobSHA:    src.PolicyBlobSHA,
		Root:       root,
	})
}

func newWorkDir(home string) (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(home, "work", hex.EncodeToString(buf[:]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, sub := range []string{"home", "gradle", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func prepareHome(home string) error {
	if home == "" {
		return errors.New("verlock home is empty")
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return err
	}
	return os.MkdirAll(filepath.Join(home, "keys"), 0o700)
}
