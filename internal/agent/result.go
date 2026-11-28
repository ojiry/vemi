// Package agent requests bounded semantic review through native CLIs or fixed APIs.
package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/ojiry/vemi/internal/source"
)

const outputLimit = 256 * 1024

var kinds = map[string]string{
	"injection":     "Potential injection vulnerability",
	"credential":    "Sensitive data handling",
	"authorization": "Missing authorization check",
	"correctness":   "Incorrect behavior",
	"regression":    "Behavior regression",
}

type Finding struct {
	File int    `json:"file"`
	Line int    `json:"line"`
	Kind string `json:"kind"`
}

type Result struct {
	Verdict  string    `json:"verdict"`
	Findings []Finding `json:"findings"`
}

const schema = `{"type":"object","additionalProperties":false,"required":["verdict","findings"],"properties":{"verdict":{"type":"string","enum":["clean","findings","uncertain"]},"findings":{"type":"array","maxItems":8,"items":{"type":"object","additionalProperties":false,"required":["file","line","kind"],"properties":{"file":{"type":"integer","minimum":1},"line":{"type":"integer","minimum":1},"kind":{"type":"string","enum":["injection","credential","authorization","correctness","regression"]}}}}}}`

func decodeStrict(data []byte, out any, lowercaseKeys bool) error {
	keys := json.NewDecoder(bytes.NewReader(data))
	keys.UseNumber()
	if err := checkJSONKeys(keys, 0, lowercaseKeys); err != nil {
		return errors.New("ambiguous or malformed structured agent output")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return errors.New("invalid structured agent output")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing agent output")
	}
	return nil
}

// checkJSONKeys rejects ambiguous objects before decoding into typed review fields.
func checkJSONKeys(d *json.Decoder, depth int, lowercaseKeys bool) error {
	if depth > 8 {
		return errors.New("structured output nesting exceeds limit")
	}
	value, err := d.Token()
	if err != nil {
		return err
	}
	delim, container := value.(json.Delim)
	if !container {
		return nil
	}
	if delim != '{' && delim != '[' {
		return errors.New("unexpected JSON delimiter")
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || lowercaseKeys && name != strings.ToLower(name) || seen[strings.ToLower(name)] {
				return errors.New("duplicate or noncanonical JSON object key")
			}
			seen[strings.ToLower(name)] = true
		}
		if err := checkJSONKeys(d, depth+1, lowercaseKeys); err != nil {
			return err
		}
	}
	closing, err := d.Token()
	if err != nil || delim == '{' && closing != json.Delim('}') || delim == '[' && closing != json.Delim(']') {
		return errors.New("invalid JSON container")
	}
	return nil
}

func parseResult(data []byte, snap source.Snapshot) (Result, error) {
	var result Result
	if len(data) > outputLimit {
		return result, errors.New("agent output exceeds limit")
	}
	if err := decodeStrict(data, &result, true); err != nil {
		return result, err
	}
	if err := result.Validate(snap); err != nil {
		return Result{}, err
	}
	return result, nil
}

func (r Result) Validate(s source.Snapshot) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if (r.Verdict != "clean" && r.Verdict != "findings" && r.Verdict != "uncertain") || r.Findings == nil || len(r.Findings) > 8 || ((r.Verdict == "findings") != (len(r.Findings) > 0)) {
		return errors.New("invalid review verdict or findings")
	}
	for _, f := range r.Findings {
		if f.File < 1 || f.File > len(s.Changes) || f.Line < 1 || kinds[f.Kind] == "" {
			return errors.New("invalid finding")
		}
		change := s.Changes[f.File-1]
		content, exists := s.Head[change.Path]
		lines := strings.Count(content, "\n")
		if content != "" && !strings.HasSuffix(content, "\n") {
			lines++
		}
		if !exists || f.Line > lines {
			return errors.New("invalid finding location")
		}
	}
	return nil
}

func (r Result) Render(s source.Snapshot) (string, error) {
	if err := r.Validate(s); err != nil {
		return "", err
	}
	switch r.Verdict {
	case "clean":
		return "VEMI found no issues in its static review.", nil
	case "uncertain":
		return "VEMI could not reach a conclusion. Manual review is required.", nil
	}
	entries := map[string]bool{}
	for _, f := range r.Findings {
		entries[fmt.Sprintf("- `%s:%d` - %s", s.Changes[f.File-1].Path, f.Line, kinds[f.Kind])] = true
	}
	lines := make([]string, 0, len(entries))
	for entry := range entries {
		lines = append(lines, entry)
	}
	sort.Strings(lines)
	return "VEMI identified the following locations for manual review.\n\n" + strings.Join(lines, "\n"), nil
}

func normalize(r Result) Result {
	seen := map[Finding]bool{}
	findings := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !seen[f] {
			findings = append(findings, f)
			seen[f] = true
		}
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Kind < b.Kind
	})
	r.Findings = findings
	return r
}
