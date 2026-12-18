package github

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"

	"github.com/9uiLe/verlock/internal/commitsha"
)

const maxContentBytes = 1 << 20

var (
	verlockRefRE = regexp.MustCompile(`^refs/verlock/[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$`)
	refSegRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$`)
)

// ValidVerlockRef reports whether ref is a dedicated attestation ref.
// Publish uses the same shape. Heads, tags, and pull refs are rejected.
func ValidVerlockRef(ref string) bool {
	if !verlockRefRE.MatchString(ref) {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.HasSuffix(ref, ".lock") || strings.Contains(ref, "@") {
		return false
	}
	return true
}

// Contents reads one file from ref through the contents API.
// ref is the Git ref GitHub should read, typically the default branch name.
// The pull request head is not a valid choice for policy or trust files.
func (c *Client) Contents(ctx context.Context, repo, filePath, ref string) ([]byte, string, error) {
	owner, name, err := ParseRepo(repo)
	if err != nil {
		return nil, "", err
	}
	return c.contents(ctx, owner, name, filePath, ref)
}

func (c *Client) contents(ctx context.Context, owner, name, filePath, ref string) ([]byte, string, error) {
	parts, err := contentPath(filePath)
	if err != nil {
		return nil, "", err
	}
	if !refRE.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(ref, "//") {
		return nil, "", errors.New("content ref is invalid")
	}
	segs := append([]string{"repos", owner, name, "contents"}, parts...)
	var body struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Size     int    `json:"size"`
		SHA      string `json:"sha"`
		Content  string `json:"content"`
	}
	q := url.Values{"ref": {ref}}
	if err := c.getJSON(ctx, join(segs...), q, &body); err != nil {
		return nil, "", err
	}
	if body.Type != "file" || body.Encoding != "base64" {
		return nil, "", errors.New("GitHub content response is not a base64 file")
	}
	if !blobRE.MatchString(body.SHA) {
		return nil, "", errors.New("GitHub content blob SHA is invalid")
	}
	if body.Size < 0 || body.Size > maxContentBytes {
		return nil, "", errors.New("GitHub content response has an invalid size")
	}
	raw := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			return -1
		}
		return r
	}, body.Content)
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, "", errors.New("GitHub content is not standard base64")
	}
	if len(decoded) != body.Size {
		return nil, "", errors.New("GitHub content length does not match the size field")
	}
	return decoded, body.SHA, nil
}

func contentPath(p string) ([]string, error) {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, `\`) || strings.Contains(p, "..") {
		return nil, errors.New("content path is invalid")
	}
	parts := strings.Split(p, "/")
	if len(parts) == 0 || len(parts) > 32 {
		return nil, errors.New("content path is invalid")
	}
	for _, s := range parts {
		if s == "" || s == "." || s == ".." {
			return nil, errors.New("content path is invalid")
		}
	}
	return parts, nil
}

// ResolveVerlockRef returns the commit object named by a refs/verlock/... ref.
// The ref is not checked out and no hook is run. A tag object is rejected.
func (c *Client) ResolveVerlockRef(ctx context.Context, repo, ref string) (string, error) {
	owner, name, err := ParseRepo(repo)
	if err != nil {
		return "", err
	}
	if !ValidVerlockRef(ref) {
		return "", errors.New("bundle ref must look like refs/verlock/pr-1")
	}
	parts := strings.Split(strings.TrimPrefix(ref, "refs/"), "/")
	for _, p := range parts {
		if !refSegRE.MatchString(p) {
			return "", errors.New("bundle ref must look like refs/verlock/pr-1")
		}
	}
	path := join("repos", owner, name, "git", "ref") + "/" + strings.Join(parts, "/")
	var body struct {
		Ref    string `json:"ref"`
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if err := c.getJSON(ctx, path, nil, &body); err != nil {
		return "", err
	}
	if body.Ref != ref || body.Object.Type != "commit" || !commitsha.Valid(body.Object.SHA) {
		return "", errors.New("GitHub ref is not a verlock commit")
	}
	return body.Object.SHA, nil
}
