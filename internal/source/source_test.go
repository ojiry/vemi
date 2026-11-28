package source

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func blobSHA(s string) string {
	h := sha1.Sum(append([]byte(fmt.Sprintf("blob %d\x00", len(s))), []byte(s)...))
	return hex.EncodeToString(h[:])
}

func TestLoadFixtureValidAndRejectsUnsafePaths(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"head", "before"} {
		if err := os.Mkdir(filepath.Join(d, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(d, "head", "a.txt"), []byte("new\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "before", "a.txt"), []byte("old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.Marshal([]Change{{ID: 1, Path: "a.txt", Before: true, Head: true}})
	if err := os.WriteFile(filepath.Join(d, "changes.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadFixture(d)
	if err != nil || s.Head["a.txt"] != "new\n" {
		t.Fatalf("valid fixture rejected: %v", err)
	}
	for _, badManifest := range []string{
		`[{"id":1,"path":"a.txt","before":true,"head":true,"extra":"x"}]`,
		`[{"id":1,"path":"a.txt","before":true,"head":true}] {}`,
	} {
		_ = os.WriteFile(filepath.Join(d, "changes.json"), []byte(badManifest), 0600)
		if _, err = LoadFixture(d); err == nil {
			t.Fatalf("invalid manifest accepted: %s", badManifest)
		}
	}
	bad, _ := json.Marshal([]Change{{ID: 1, Path: ".git/config", Before: true, Head: true}})
	_ = os.WriteFile(filepath.Join(d, "changes.json"), bad, 0600)
	if _, err = LoadFixture(d); err == nil {
		t.Fatal("unsafe manifest path accepted")
	}
	_ = os.Remove(filepath.Join(d, "head", "a.txt"))
	if err = os.Symlink("/etc/passwd", filepath.Join(d, "head", "link")); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadFixture(d); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestLoadTreeEnforcesBoundsDuringWalk(t *testing.T) {
	d := t.TempDir()
	head := filepath.Join(d, "head")
	if err := os.Mkdir(head, 0700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i <= maxTree; i++ {
		if err := os.Mkdir(filepath.Join(head, fmt.Sprintf("d%d", i)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadTree(head); err == nil {
		t.Fatal("too many fixture entries accepted")
	}
	for _, p := range []string{head} {
		_ = os.RemoveAll(p)
	}
	if err := os.Mkdir(head, 0700); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, maxFile)
	for i := 0; i < maxTotal/maxFile+1; i++ {
		if err := os.WriteFile(filepath.Join(head, fmt.Sprintf("f%d.txt", i)), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadTree(head); err == nil {
		t.Fatal("fixture tree exceeding byte limit accepted")
	}
}

func TestValidateRejectsInvalidShapeAndUTF8(t *testing.T) {
	for _, s := range []Snapshot{
		{Changes: []Change{{ID: 2, Path: "a", Head: true}}, Head: map[string]string{"a": "x"}, Before: map[string]string{}},
		{Changes: []Change{{ID: 1, Path: "a", Head: true}}, Head: map[string]string{"a": "\xff"}, Before: map[string]string{}},
		{Changes: []Change{{ID: 1, Path: "A", Head: true}, {ID: 2, Path: "a", Head: true}}, Head: map[string]string{"A": "x", "a": "y"}, Before: map[string]string{}},
	} {
		if s.Validate() == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}

func TestReadRegularRejectsOversizedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "too-large")
	if err := os.WriteFile(p, []byte("1234"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readRegular(p, 3); err == nil {
		t.Fatal("oversized regular file accepted")
	}
}

func TestFetchExplicitPRGETOnly(t *testing.T) {
	old, newBody := "old\n", "new\n"
	oldSHA, newSHA, merge := blobSHA(old), blobSHA(newBody), strings.Repeat("c", 40)
	var methods []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if r.Method != "GET" {
			t.Errorf("unexpected method %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/acme/project":
			fmt.Fprint(w, `{"private":false,"visibility":"public"}`)
		case "/repos/acme/project/pulls/7":
			fmt.Fprint(w, `{"number":7,"state":"open","draft":false,"user":{"login":"author"},"base":{"ref":"main","sha":"`+strings.Repeat("a", 40)+`","repo":{"private":false,"visibility":"public","full_name":"acme/project","id":1}},"head":{"sha":"`+strings.Repeat("b", 40)+`","repo":{"private":false,"visibility":"public","id":2}}}`)
		case "/repos/acme/project/pulls/7/requested_reviewers":
			fmt.Fprint(w, `{"users":[{"login":"reviewer"}]}`)
		case "/repos/acme/project/pulls/7/reviews":
			fmt.Fprint(w, `[]`)
		case "/repos/acme/project/compare/" + strings.Repeat("a", 40) + "..." + strings.Repeat("b", 40):
			fmt.Fprintf(w, `{"merge_base_commit":{"sha":%q}}`, merge)
		case "/repos/acme/project/git/trees/" + merge:
			fmt.Fprintf(w, `{"truncated":false,"tree":[{"path":"a.txt","mode":"100644","type":"blob","sha":%q,"size":%d}]}`, oldSHA, len(old))
		case "/repos/acme/project/git/trees/" + strings.Repeat("b", 40):
			fmt.Fprintf(w, `{"truncated":false,"tree":[{"path":"a.txt","mode":"100644","type":"blob","sha":%q,"size":%d}]}`, newSHA, len(newBody))
		case "/repos/acme/project/git/blobs/" + oldSHA:
			fmt.Fprintf(w, `{"encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(old)))
		case "/repos/acme/project/git/blobs/" + newSHA:
			fmt.Fprintf(w, `{"encoding":"base64","content":%q}`, base64.StdEncoding.EncodeToString([]byte(newBody)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	s, pr, err := (GitHub{Client: srv.Client(), BaseURL: srv.URL}).Fetch(context.Background(), "acme/project", "reviewer", "main", 7)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Number != 7 || s.Head["a.txt"] != newBody || s.Before["a.txt"] != old || len(s.Changes) != 1 {
		t.Fatalf("unexpected snapshot: %#v %#v", pr, s)
	}
	if len(methods) == 0 {
		t.Fatal("no API calls made")
	}
	for _, m := range methods {
		if m != "GET" {
			t.Fatalf("non-GET request: %s", m)
		}
	}
}

func TestFetchRejectsRedirectAndBlobHashMismatch(t *testing.T) {
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid", http.StatusFound)
	}))
	defer redirect.Close()
	_, _, err := (GitHub{Client: redirect.Client(), BaseURL: redirect.URL}).Fetch(context.Background(), "acme/project", "reviewer", "main", 1)
	if err == nil {
		t.Fatal("redirect response accepted")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"encoding":"base64","content":"eA=="}`) }))
	defer server.Close()
	a := ghClient{http: server.Client(), base: server.URL, repo: "/repos/acme/project"}
	if _, err = a.blob(context.Background(), blobItem{sha: strings.Repeat("a", 40), size: 1}, map[string]string{}); err == nil {
		t.Fatal("mismatched blob accepted")
	}
}

func TestTreeRequiresExplicitCompleteResponse(t *testing.T) {
	for _, body := range []string{`{"tree":[]}`, `{"truncated":true,"tree":[]}`, `{"truncated":false}`} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
		a := ghClient{http: srv.Client(), base: srv.URL, repo: "/repos/acme/project"}
		if _, err := a.tree(context.Background(), strings.Repeat("a", 40)); err == nil {
			t.Errorf("incomplete tree response accepted: %s", body)
		}
		srv.Close()
	}
}
