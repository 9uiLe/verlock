// Package github fetches pull request metadata, the default-branch policy,
// and a commit tarball from the GitHub API. It does not read a local git checkout.
package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/9uiLe/verlock/internal/commitsha"
	"github.com/9uiLe/verlock/internal/policy"
)

const (
	defaultAPI     = "https://api.github.com"
	maxJSONBytes   = 8 << 20
	maxFilePages   = 30
	compareFileCap = 300
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	blobRE = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
	refRE  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,256}$`)
)

// Client talks to one GitHub API origin. Token may be empty for a public repository.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// Source is untrusted API data. The runner turns it into a proof after checks.
type Source struct {
	Owner         string
	Name          string
	HeadSHA       string
	BaseSHA       string
	Changed       []string
	Policy        []byte
	PolicyBlobSHA string
	DefaultBranch string
}

// ParseRepo splits owner/name.
func ParseRepo(repo string) (owner, name string, err error) {
	if !repoRE.MatchString(repo) || strings.Contains(repo, "..") {
		return "", "", errors.New("repo must be owner/name")
	}
	owner, name, _ = strings.Cut(repo, "/")
	return owner, name, nil
}

// PullSource loads a pull request, its changed paths, and the default-branch policy.
func (c *Client) PullSource(ctx context.Context, repo string, pr int) (Source, error) {
	owner, name, err := ParseRepo(repo)
	if err != nil {
		return Source{}, err
	}
	if pr < 1 || pr > 1_000_000_000 {
		return Source{}, errors.New("pull request number is invalid")
	}
	var src Source
	src.Owner, src.Name = owner, name
	if err := c.defaultBranch(ctx, &src); err != nil {
		return Source{}, err
	}
	var pull struct {
		Number int `json:"number"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
		} `json:"base"`
	}
	if err := c.getJSON(ctx, join("repos", owner, name, "pulls", strconv.Itoa(pr)), nil, &pull); err != nil {
		return Source{}, err
	}
	if pull.Number != pr || !commitsha.Valid(pull.Head.SHA) || !commitsha.Valid(pull.Base.SHA) {
		return Source{}, errors.New("pull request response did not include full SHAs")
	}
	src.HeadSHA = pull.Head.SHA
	src.BaseSHA = pull.Base.SHA
	files, err := c.pullFiles(ctx, owner, name, pr)
	if err != nil {
		return Source{}, err
	}
	src.Changed, err = pathsFromFiles(files)
	if err != nil {
		return Source{}, err
	}
	if err := c.policy(ctx, &src); err != nil {
		return Source{}, err
	}
	return src, nil
}

// SHASource loads a commit compared with the default branch, plus that branch's policy.
func (c *Client) SHASource(ctx context.Context, repo, sha string) (Source, error) {
	owner, name, err := ParseRepo(repo)
	if err != nil {
		return Source{}, err
	}
	if !commitsha.Valid(sha) {
		return Source{}, errors.New("sha must be 40 or 64 lowercase hex characters")
	}
	var src Source
	src.Owner, src.Name = owner, name
	src.HeadSHA = sha
	if err := c.defaultBranch(ctx, &src); err != nil {
		return Source{}, err
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := c.getJSON(ctx, join("repos", owner, name, "commits", sha), nil, &commit); err != nil {
		return Source{}, err
	}
	if commit.SHA != sha {
		return Source{}, errors.New("GitHub did not confirm the full commit SHA")
	}
	var cmp struct {
		BaseCommit struct {
			SHA string `json:"sha"`
		} `json:"base_commit"`
		Files []ghFile `json:"files"`
	}
	path := join("repos", owner, name, "compare", src.DefaultBranch+"..."+sha)
	if err := c.getJSON(ctx, path, nil, &cmp); err != nil {
		return Source{}, err
	}
	if !commitsha.Valid(cmp.BaseCommit.SHA) {
		return Source{}, errors.New("compare response did not include the base SHA")
	}
	if len(cmp.Files) >= compareFileCap {
		return Source{}, errors.New("GitHub compare file list reached 300 files and may be truncated; open a pull request instead")
	}
	src.BaseSHA = cmp.BaseCommit.SHA
	src.Changed, err = pathsFromFiles(cmp.Files)
	if err != nil {
		return Source{}, err
	}
	if err := c.policy(ctx, &src); err != nil {
		return Source{}, err
	}
	return src, nil
}

// OpenTarball returns the gzip-compressed commit archive. The caller closes it.
func (c *Client) OpenTarball(ctx context.Context, repo, sha string) (io.ReadCloser, error) {
	owner, name, err := ParseRepo(repo)
	if err != nil {
		return nil, err
	}
	if !commitsha.Valid(sha) {
		return nil, errors.New("sha must be 40 or 64 lowercase hex characters")
	}
	resp, err := c.do(ctx, http.MethodGet, join("repos", owner, name, "tarball", sha), nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		return nil, statusError("tarball", resp)
	}
	return resp.Body, nil
}

func (c *Client) defaultBranch(ctx context.Context, src *Source) error {
	var repo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.getJSON(ctx, join("repos", src.Owner, src.Name), nil, &repo); err != nil {
		return err
	}
	if !refRE.MatchString(repo.DefaultBranch) || strings.Contains(repo.DefaultBranch, "..") {
		return errors.New("default branch name is invalid")
	}
	src.DefaultBranch = repo.DefaultBranch
	return nil
}

func (c *Client) policy(ctx context.Context, src *Source) error {
	q := url.Values{"ref": {src.DefaultBranch}}
	var body struct {
		Type     string `json:"type"`
		Encoding string `json:"encoding"`
		Size     int    `json:"size"`
		SHA      string `json:"sha"`
		Content  string `json:"content"`
	}
	path := join("repos", src.Owner, src.Name, "contents", ".verlock", "policy.yaml")
	if err := c.getJSON(ctx, path, q, &body); err != nil {
		return err
	}
	if body.Type != "file" || body.Encoding != "base64" {
		return errors.New("policy response is not a base64 file")
	}
	if !blobRE.MatchString(body.SHA) {
		return errors.New("policy blob SHA is invalid")
	}
	if body.Size < 0 || body.Size > 1<<20 {
		return errors.New("policy response has an invalid size")
	}
	raw := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			return -1
		}
		return r
	}, body.Content)
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return errors.New("policy content is not standard base64")
	}
	if len(decoded) != body.Size {
		return errors.New("policy content length does not match the GitHub size field")
	}
	src.Policy = decoded
	src.PolicyBlobSHA = body.SHA
	return nil
}

type ghFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"`
}

func (c *Client) pullFiles(ctx context.Context, owner, name string, pr int) ([]ghFile, error) {
	var all []ghFile
	q := url.Values{"per_page": {"100"}, "page": {"1"}}
	path := join("repos", owner, name, "pulls", strconv.Itoa(pr), "files")
	for page := 1; page <= maxFilePages; page++ {
		q.Set("page", strconv.Itoa(page))
		var batch []ghFile
		header, err := c.getJSONHeader(ctx, path, q, &batch)
		if err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < 100 || !hasNext(header) {
			return all, nil
		}
	}
	return nil, errors.New("pull request file list did not finish within the page limit")
}

func pathsFromFiles(files []ghFile) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	add := func(p string) error {
		if p == "" {
			return nil
		}
		if err := policy.ValidRepoPath(p); err != nil {
			return fmt.Errorf("changed path %q is illegal", clip(p))
		}
		if _, ok := seen[p]; ok {
			return nil
		}
		seen[p] = struct{}{}
		out = append(out, p)
		return nil
	}
	for _, f := range files {
		if err := add(f.Filename); err != nil {
			return nil, err
		}
		if f.PreviousFilename != "" {
			if err := add(f.PreviousFilename); err != nil {
				return nil, err
			}
		}
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, dest any) error {
	_, err := c.getJSONHeader(ctx, path, query, dest)
	return err
}

func (c *Client) getJSONHeader(ctx context.Context, path string, query url.Values, dest any) (http.Header, error) {
	resp, err := c.do(ctx, http.MethodGet, path, query)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJSONBytes {
		return nil, errors.New("GitHub JSON response exceeds 8MiB")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub %s returned %d: %s", path, resp.StatusCode, clip(string(body)))
	}
	if err := json.Unmarshal(body, dest); err != nil {
		return nil, fmt.Errorf("GitHub %s returned JSON that could not be read", path)
	}
	return resp.Header, nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values) (*http.Response, error) {
	base := c.BaseURL
	if base == "" {
		base = defaultAPI
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return nil, errors.New("GitHub API base URL is invalid")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("GitHub API base URL is invalid")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
	u.RawQuery = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "verlock")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("GitHub request failed: %w", err)
	}
	return resp, nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

func statusError(what string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("GitHub %s returned %d: %s", what, resp.StatusCode, clip(string(body)))
}

func hasNext(h http.Header) bool {
	for _, part := range strings.Split(h.Get("Link"), ",") {
		if strings.Contains(part, `rel="next"`) {
			return true
		}
	}
	return false
}

func join(parts ...string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = url.PathEscape(p)
	}
	return strings.Join(out, "/")
}

func clip(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 180 {
		return s[:180]
	}
	return s
}
