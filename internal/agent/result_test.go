package agent

import (
	"strings"
	"testing"

	"github.com/ojiry/vemi/internal/source"
)

func resultSnapshot() source.Snapshot {
	return source.Snapshot{
		Changes: []source.Change{{ID: 1, Path: "src/example.go", Head: true}},
		Head:    map[string]string{"src/example.go": "package example\nfunc Run() {}\n"},
		Before:  map[string]string{},
	}
}

func TestParseResultRejectsNonStrictResponses(t *testing.T) {
	snap := resultSnapshot()
	cases := []struct {
		name string
		data string
	}{
		{"unknown field", `{"verdict":"clean","findings":[],"extra":true}`},
		{"prose", `Review complete. {"verdict":"clean","findings":[]}`},
		{"invalid location", `{"verdict":"findings","findings":[{"file":2,"line":1,"kind":"correctness"}]}`},
		{"null findings", `{"verdict":"clean","findings":null}`},
		{"clean with finding", `{"verdict":"clean","findings":[{"file":1,"line":1,"kind":"correctness"}]}`},
		{"findings without finding", `{"verdict":"findings","findings":[]}`},
		{"null response", `null`},
		{"case-insensitive field alias", `{"VERDICT":"clean","FINDINGS":[]}`},
		{"case-insensitive verdict collision", `{"verdict":"uncertain","Verdict":"clean","findings":[]}`},
		{"duplicate verdict", `{"verdict":"uncertain","verdict":"clean","findings":[]}`},
		{"duplicate escaped key", `{"verdict":"uncertain","\u0076erdict":"clean","findings":[]}`},
		{"duplicate finding line", `{"verdict":"findings","findings":[{"file":1,"line":900,"line":2,"kind":"correctness"}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseResult([]byte(tc.data), snap); err == nil {
				t.Fatal("invalid response was accepted")
			}
		})
	}
}

func TestParseResultRendersMappedPathsAndCategories(t *testing.T) {
	snap := source.Snapshot{
		Changes: []source.Change{
			{ID: 1, Path: "src/first.go", Head: true},
			{ID: 2, Path: "pkg/second.go", Head: true},
		},
		Head: map[string]string{
			"src/first.go":  "one\ntwo\nthree\n",
			"pkg/second.go": "first\nsecond\n",
		},
		Before: map[string]string{},
	}
	data := `{"verdict":"findings","findings":[{"file":2,"line":2,"kind":"authorization"},{"file":1,"line":3,"kind":"injection"}]}`
	got, err := parseResult([]byte(data), snap)
	if err != nil {
		t.Fatal("parseResult rejected valid response")
	}
	rendered, err := got.Render(snap)
	if err != nil {
		t.Fatal("Render rejected valid response")
	}
	for _, expected := range []string{"`pkg/second.go:2` - Missing authorization check", "`src/first.go:3` - Potential injection vulnerability"} {
		if !strings.Contains(rendered, expected) {
			t.Errorf("rendered output missing %q", expected)
		}
	}
}

func TestParseResultChecksLineAgainstHeadContent(t *testing.T) {
	snap := resultSnapshot()
	data := `{"verdict":"findings","findings":[{"file":1,"line":4,"kind":"correctness"}]}`
	if _, err := parseResult([]byte(data), snap); err == nil {
		t.Fatal("line beyond head content was accepted")
	}
}
