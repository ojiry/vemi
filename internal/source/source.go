// Package source builds bounded, read-only snapshots for static review.
package source

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxFiles    = 400
	maxFile     = 512 * 1024
	maxTotal    = 8 * 1024 * 1024
	maxChanges  = 100
	maxTree     = 800
	maxResponse = 8 * 1024 * 1024
)

var ErrNoPR = errors.New("no eligible pull request")
var accountRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)
var shaRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var componentRE = regexp.MustCompile(`^[A-Za-z0-9_.+@() -]{1,100}$`)

type Change struct {
	ID     int    `json:"id"`
	Path   string `json:"path"`
	Before bool   `json:"before"`
	Head   bool   `json:"head"`
}
type Snapshot struct {
	Changes []Change          `json:"changes"`
	Head    map[string]string `json:"head"`
	Before  map[string]string `json:"before"`
}
type PullRequest struct {
	Number int
	Base   string
	Head   string
}

func safePath(name string) bool {
	if name == "" || len(name) > 240 || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
		return false
	}
	for _, p := range strings.Split(name, "/") {
		if !componentRE.MatchString(p) || strings.EqualFold(p, ".") || strings.EqualFold(p, "..") || strings.EqualFold(p, ".git") || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
	}
	return true
}

func (s Snapshot) Validate() error {
	if len(s.Changes) == 0 || len(s.Changes) > maxChanges {
		return errors.New("change count outside limits")
	}
	if len(s.Head) > maxFiles || len(s.Before) > maxChanges {
		return errors.New("snapshot file count outside limits")
	}
	total := 0
	check := func(m map[string]string) error {
		for p, body := range m {
			if !safePath(p) {
				return errors.New("unsafe snapshot path")
			}
			if !utf8.ValidString(body) {
				return errors.New("snapshot is not UTF-8")
			}
			if len(body) > maxFile {
				return errors.New("snapshot file too large")
			}
			total += len(body)
		}
		return nil
	}
	if err := check(s.Head); err != nil {
		return err
	}
	if err := check(s.Before); err != nil {
		return err
	}
	if total > maxTotal {
		return errors.New("snapshot too large")
	}
	casePaths := map[string]string{}
	for _, files := range []map[string]string{s.Head, s.Before} {
		for p := range files {
			lower := strings.ToLower(p)
			if prev, ok := casePaths[lower]; ok && prev != p {
				return errors.New("ambiguous case-insensitive path")
			}
			casePaths[lower] = p
		}
	}
	seen, paths := map[string]bool{}, map[string]bool{}
	for i, c := range s.Changes {
		if c.ID != i+1 || !safePath(c.Path) || seen[strings.ToLower(c.Path)] {
			return errors.New("invalid change manifest")
		}
		seen[strings.ToLower(c.Path)] = true
		paths[c.Path] = true
		if c.Before != has(s.Before, c.Path) || c.Head != has(s.Head, c.Path) || (!c.Before && !c.Head) {
			return errors.New("change flags do not match snapshot")
		}
	}
	for p := range s.Before {
		if !paths[p] {
			return errors.New("unlisted before file")
		}
	}
	return nil
}
func has(m map[string]string, k string) bool { _, ok := m[k]; return ok }

func LoadFixture(dir string) (Snapshot, error) {
	var s Snapshot
	b, err := readRegular(filepath.Join(dir, "changes.json"), 256*1024)
	if err != nil {
		return s, errors.New("cannot read fixture manifest")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&s.Changes); err != nil {
		return s, errors.New("invalid fixture manifest")
	}
	if err = dec.Decode(new(any)); err != io.EOF {
		return s, errors.New("invalid fixture manifest")
	}
	s.Head, err = loadTree(filepath.Join(dir, "head"))
	if err != nil {
		return s, err
	}
	s.Before, err = loadTree(filepath.Join(dir, "before"))
	if err != nil {
		return s, err
	}
	return s, s.Validate()
}
func readRegular(path string, limit int) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("fixture contains non-regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(b) > limit {
		return nil, errors.New("fixture file exceeds size limit")
	}
	return b, nil
}
func loadTree(root string) (map[string]string, error) {
	out := map[string]string{}
	fi, err := os.Lstat(root)
	if err != nil {
		return out, errors.New("missing fixture tree")
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return out, errors.New("invalid fixture tree")
	}
	entries, total := 0, 0
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if p == root {
			return nil
		}
		entries++
		if entries > maxTree {
			return errors.New("too many fixture entries")
		}
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("fixture symlink rejected")
		}
		if d.IsDir() {
			if !safePath(rel) {
				return errors.New("unsafe fixture path")
			}
			return nil
		}
		if !d.Type().IsRegular() || !safePath(rel) {
			return errors.New("unsafe fixture file")
		}
		limit := maxFile
		if remaining := maxTotal - total; remaining < limit {
			limit = remaining
		}
		b, e := readRegular(p, limit)
		if e != nil || !utf8.Valid(b) {
			return errors.New("invalid fixture file")
		}
		total += len(b)
		out[rel] = string(b)
		if len(out) > maxFiles {
			return errors.New("too many fixture files")
		}
		return nil
	})
	if err != nil {
		return nil, errors.New("invalid fixture tree")
	}
	return out, nil
}

type GitHub struct {
	Client  *http.Client
	Token   string
	BaseURL string
}
type ghClient struct {
	http              *http.Client
	token, base, repo string
}

func (g GitHub) Fetch(ctx context.Context, repo, reviewer, branch string, number int) (Snapshot, *PullRequest, error) {
	var empty Snapshot
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !accountRE.MatchString(owner) || len(name) < 1 || len(name) > 100 || !regexp.MustCompile(`^[A-Za-z0-9_.-]+$`).MatchString(name) || !accountRE.MatchString(reviewer) || branch == "" || len(branch) > 100 || number < 0 {
		return empty, nil, errors.New("invalid GitHub request")
	}
	base := g.BaseURL
	if base == "" {
		base = "https://api.github.com"
	}
	u, e := url.Parse(base)
	if e != nil || u.Scheme != "https" || u.Host == "" {
		return empty, nil, errors.New("invalid GitHub API endpoint")
	}
	var h *http.Client
	if g.Client == nil {
		h = &http.Client{Timeout: 25 * time.Second}
	} else {
		clone := *g.Client
		h = &clone
	}
	if h.Timeout <= 0 {
		h.Timeout = 25 * time.Second
	}
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	api := ghClient{http: h, token: g.Token, base: strings.TrimRight(base, "/"), repo: "/repos/" + repo}
	if g.Token != "" {
		var me struct {
			Login string `json:"login"`
		}
		if e = api.get(ctx, "/user", &me); e != nil || !strings.EqualFold(me.Login, reviewer) {
			return empty, nil, errors.New("GitHub identity check failed")
		}
	}
	var meta struct {
		Private    bool   `json:"private"`
		Visibility string `json:"visibility"`
	}
	if e = api.get(ctx, api.repo, &meta); e != nil || meta.Private || meta.Visibility != "public" {
		return empty, nil, errors.New("repository is not public")
	}
	var candidates []int
	if number > 0 {
		candidates = []int{number}
	} else {
		for page := 1; page <= 10; page++ {
			var list []struct {
				Number int `json:"number"`
			}
			path := fmt.Sprintf("%s/pulls?state=open&per_page=100&page=%d", api.repo, page)
			if e = api.get(ctx, path, &list); e != nil {
				return empty, nil, e
			}
			if len(list) > 100 {
				return empty, nil, errors.New("invalid pull request page")
			}
			for _, p := range list {
				candidates = append(candidates, p.Number)
			}
			if len(list) < 100 {
				break
			}
			if page == 10 {
				return empty, nil, errors.New("pull request limit reached")
			}
		}
	}
	for _, n := range candidates {
		s, pr, er := api.fetchPR(ctx, reviewer, branch, n)
		if er == nil {
			return s, pr, nil
		}
		if errors.Is(er, ErrNoPR) {
			continue
		}
		return empty, nil, er
	}
	return empty, nil, ErrNoPR
}
func (a ghClient) get(ctx context.Context, path string, out any) error {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return errors.New("invalid GitHub request path")
	}
	u := a.base + path
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if e != nil {
		return errors.New("GitHub request failed")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "vemi-review")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	resp, e := a.http.Do(req)
	if e != nil {
		return errors.New("GitHub request failed")
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if e != nil || len(b) > maxResponse {
		return errors.New("GitHub response too large")
	}
	if resp.StatusCode != 200 {
		return errors.New("GitHub request failed")
	}
	if e = json.Unmarshal(b, out); e != nil {
		return errors.New("invalid GitHub response")
	}
	return nil
}
func (a ghClient) fetchPR(ctx context.Context, reviewer, branch string, n int) (Snapshot, *PullRequest, error) {
	var z Snapshot
	var p struct {
		Number int    `json:"number"`
		State  string `json:"state"`
		Draft  bool   `json:"draft"`
		User   struct {
			Login string `json:"login"`
		} `json:"user"`
		Base struct {
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
			Repo *struct {
				Private    bool   `json:"private"`
				Visibility string `json:"visibility"`
				FullName   string `json:"full_name"`
				ID         int64  `json:"id"`
			} `json:"repo"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Repo *struct {
				Private    bool   `json:"private"`
				Visibility string `json:"visibility"`
				ID         int64  `json:"id"`
			} `json:"repo"`
		} `json:"head"`
	}
	if n <= 0 {
		return z, nil, errors.New("invalid pull request number")
	}
	if e := a.get(ctx, fmt.Sprintf("%s/pulls/%d", a.repo, n), &p); e != nil {
		return z, nil, e
	}
	if p.Number != n || p.State != "open" || p.Draft || p.Base.Repo == nil || p.Head.Repo == nil || p.Base.Repo.Private || p.Base.Repo.Visibility != "public" || p.Head.Repo.Private || p.Head.Repo.Visibility != "public" || !strings.EqualFold(p.Base.Repo.FullName, strings.TrimPrefix(a.repo, "/repos/")) || p.Base.Ref != branch || strings.EqualFold(p.User.Login, reviewer) {
		return z, nil, ErrNoPR
	}
	if !shaRE.MatchString(p.Base.SHA) || !shaRE.MatchString(p.Head.SHA) {
		return z, nil, errors.New("invalid commit identity")
	}
	var req struct {
		Users []struct {
			Login string `json:"login"`
		} `json:"users"`
	}
	if e := a.get(ctx, fmt.Sprintf("%s/pulls/%d/requested_reviewers", a.repo, n), &req); e != nil {
		return z, nil, e
	}
	assigned := false
	for _, u := range req.Users {
		if strings.EqualFold(u.Login, reviewer) {
			assigned = true
		}
	}
	if !assigned {
		return z, nil, ErrNoPR
	}
	for page := 1; page <= 10; page++ {
		var reviews []struct {
			User *struct {
				Login string `json:"login"`
			} `json:"user"`
			State  string `json:"state"`
			Commit string `json:"commit_id"`
		}
		if e := a.get(ctx, fmt.Sprintf("%s/pulls/%d/reviews?per_page=100&page=%d", a.repo, n, page), &reviews); e != nil {
			return z, nil, e
		}
		if len(reviews) > 100 {
			return z, nil, errors.New("invalid review page")
		}
		for _, r := range reviews {
			if r.User != nil && strings.EqualFold(r.User.Login, reviewer) && (r.State == "PENDING" || r.Commit == p.Head.SHA) {
				return z, nil, ErrNoPR
			}
		}
		if len(reviews) < 100 {
			break
		}
		if page == 10 {
			return z, nil, errors.New("review limit reached")
		}
	}
	var compare struct {
		Merge struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	if e := a.get(ctx, fmt.Sprintf("%s/compare/%s...%s?per_page=1", a.repo, p.Base.SHA, p.Head.SHA), &compare); e != nil {
		return z, nil, e
	}
	if !shaRE.MatchString(compare.Merge.SHA) {
		return z, nil, errors.New("invalid merge base")
	}
	before, e := a.tree(ctx, compare.Merge.SHA)
	if e != nil {
		return z, nil, e
	}
	after, e := a.tree(ctx, p.Head.SHA)
	if e != nil {
		return z, nil, e
	}
	keys := map[string]bool{}
	for k := range before {
		keys[k] = true
	}
	for k := range after {
		keys[k] = true
	}
	names := make([]string, 0)
	for k := range keys {
		b, bok := before[k]
		h, hok := after[k]
		if !bok || !hok || b.sha != h.sha || b.mode != h.mode {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	if len(names) == 0 || len(names) > maxChanges {
		return z, nil, errors.New("change count outside limits")
	}
	s := Snapshot{Head: map[string]string{}, Before: map[string]string{}}
	cache := map[string]string{}
	for k, v := range after {
		body, er := a.blob(ctx, v, cache)
		if er != nil {
			return z, nil, er
		}
		s.Head[k] = body
	}
	for i, k := range names {
		_, bok := before[k]
		_, hok := after[k]
		s.Changes = append(s.Changes, Change{ID: i + 1, Path: k, Before: bok, Head: hok})
		if bok {
			body, er := a.blob(ctx, before[k], cache)
			if er != nil {
				return z, nil, er
			}
			s.Before[k] = body
		}
	}
	if e = s.Validate(); e != nil {
		return z, nil, e
	}
	return s, &PullRequest{Number: p.Number, Base: p.Base.SHA, Head: p.Head.SHA}, nil
}

type blobItem struct {
	sha, mode string
	size      int
}

func (a ghClient) tree(ctx context.Context, commit string) (map[string]blobItem, error) {
	var out map[string]blobItem
	var tr struct {
		Truncated *bool `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int    `json:"size"`
		} `json:"tree"`
	}
	if e := a.get(ctx, a.repo+"/git/trees/"+commit+"?recursive=1", &tr); e != nil {
		return nil, e
	}
	if tr.Truncated == nil || *tr.Truncated || tr.Tree == nil || len(tr.Tree) > maxTree {
		return nil, errors.New("tree limit reached")
	}
	out = map[string]blobItem{}
	seen := map[string]bool{}
	total := 0
	for _, x := range tr.Tree {
		if !safePath(x.Path) || seen[strings.ToLower(x.Path)] {
			return nil, errors.New("unsafe or ambiguous repository path")
		}
		seen[strings.ToLower(x.Path)] = true
		if x.Type == "tree" && x.Mode == "040000" {
			continue
		}
		if x.Type != "blob" || (x.Mode != "100644" && x.Mode != "100755") || x.Size < 0 || x.Size > maxFile || !shaRE.MatchString(x.SHA) {
			return nil, errors.New("unsupported Git object")
		}
		out[x.Path] = blobItem{sha: x.SHA, mode: x.Mode, size: x.Size}
		total += x.Size
	}
	if len(out) > maxFiles || total > maxTotal {
		return nil, errors.New("snapshot limit reached")
	}
	return out, nil
}
func (a ghClient) blob(ctx context.Context, item blobItem, cache map[string]string) (string, error) {
	if v, ok := cache[item.sha]; ok {
		return v, nil
	}
	var b struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if e := a.get(ctx, a.repo+"/git/blobs/"+item.sha, &b); e != nil {
		return "", e
	}
	if b.Encoding != "base64" {
		return "", errors.New("unsupported blob encoding")
	}
	raw, e := base64.StdEncoding.DecodeString(strings.ReplaceAll(b.Content, "\n", ""))
	if e != nil || len(raw) != item.size || !utf8.Valid(raw) {
		return "", errors.New("invalid Git blob")
	}
	sum := sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(raw))), raw...))
	if hex.EncodeToString(sum[:]) != item.sha {
		return "", errors.New("Git blob mismatch")
	}
	v := string(raw)
	cache[item.sha] = v
	return v, nil
}
