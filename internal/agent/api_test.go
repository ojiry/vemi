package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ojiry/vemi/internal/source"
)

func fakeOpenAI(t *testing.T, result string, calls *int) *http.Client {
	t.Helper()
	return &http.Client{Transport: openAIRoundTripFunc(func(*http.Request) (*http.Response, error) {
		*calls++
		data, _ := json.Marshal(map[string]any{"status": "completed", "output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]string{"type": "output_text", "text": result}}}}, "usage": map[string]int{"input_tokens": 100, "output_tokens": 20, "total_tokens": 120}})
		return openAIJSONResponse(200, string(data)), nil
	})}
}
func TestRunDeduplicatesAndAccountsOneInference(t *testing.T) {
	calls := 0
	cfg := Config{Transport: "api", Name: "codex", Model: "gpt-test", APIKey: "fictional", HTTPClient: fakeOpenAI(t, `{"verdict":"findings","findings":[{"file":1,"line":2,"kind":"regression"},{"file":1,"line":2,"kind":"regression"}]}`, &calls)}
	report, err := Run(context.Background(), cfg, resultSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || report.Requests != 1 || len(report.Result.Findings) != 1 || report.Usage.TotalTokens != 120 || !report.Complete {
		t.Fatal("deterministic result/usage handling failed")
	}
}
func TestRunMissingKeyDoesNotRequestInference(t *testing.T) {
	calls := 0
	cfg := Config{Transport: "api", Name: "codex", Model: "gpt-test", HTTPClient: fakeOpenAI(t, `{}`, &calls)}
	if _, err := Run(context.Background(), cfg, resultSnapshot()); err == nil || calls != 0 {
		t.Fatal("missing credentials caused an inference call")
	}
}
func TestRunNeverAcceptsCleanWhenEvidenceIsOmitted(t *testing.T) {
	s := resultSnapshot()
	s.Changes = append(s.Changes, source.Change{ID: 2, Path: "huge.txt", Before: true, Head: true})
	s.Head["huge.txt"] = strings.Repeat(strings.Repeat("x", 180)+"\n", 2000)
	s.Before["huge.txt"] = strings.Repeat(strings.Repeat("y", 180)+"\n", 2000)
	calls := 0
	cfg := Config{Transport: "api", Name: "codex", Model: "gpt-test", APIKey: "fictional", ContextBytes: 2048, HTTPClient: fakeOpenAI(t, `{"verdict":"clean","findings":[]}`, &calls)}
	report, err := Run(context.Background(), cfg, s)
	if err != nil {
		t.Fatal(err)
	}
	if report.Complete || report.Result.Verdict != "uncertain" || calls != 1 {
		t.Fatal("omitted evidence produced a clean review")
	}
}
func TestRunSkipsInferenceWhenNothingFits(t *testing.T) {
	s := source.Snapshot{Changes: []source.Change{{ID: 1, Path: "huge.txt", Before: true, Head: true}}, Head: map[string]string{"huge.txt": strings.Repeat(strings.Repeat("x", 180)+"\n", 2000)}, Before: map[string]string{"huge.txt": strings.Repeat(strings.Repeat("y", 180)+"\n", 2000)}}
	calls := 0
	cfg := Config{Transport: "api", Name: "codex", Model: "gpt-test", ContextBytes: 2048, HTTPClient: fakeOpenAI(t, `{}`, &calls)}
	report, err := Run(context.Background(), cfg, s)
	if err != nil || calls != 0 || report.Requests != 0 || report.Result.Verdict != "uncertain" {
		t.Fatal("empty context spent inference tokens or became clean")
	}
}
func TestRunRejectsFindingOutsideSuppliedHunks(t *testing.T) {
	var before, after strings.Builder
	for i := 1; i <= 180; i++ {
		fmt.Fprintf(&before, "line %d\n", i)
		if i == 10 {
			fmt.Fprintln(&after, "changed")
		} else {
			fmt.Fprintf(&after, "line %d\n", i)
		}
	}
	s := source.Snapshot{Changes: []source.Change{{ID: 1, Path: "many.txt", Before: true, Head: true}}, Head: map[string]string{"many.txt": after.String()}, Before: map[string]string{"many.txt": before.String()}}
	calls := 0
	cfg := Config{Transport: "api", Name: "codex", Model: "gpt-test", APIKey: "fictional", HTTPClient: fakeOpenAI(t, `{"verdict":"findings","findings":[{"file":1,"line":60,"kind":"correctness"}]}`, &calls)}
	if _, err := Run(context.Background(), cfg, s); err == nil {
		t.Fatal("unsupported finding accepted")
	}
}

func TestRunDoesNotCountCLIWhenExecutableIsUnavailable(t *testing.T) {
	cfg := Config{Name: "codex", Model: "gpt-test", Transport: "cli", Binary: t.TempDir() + "/missing-cli", AuthHome: t.TempDir()}
	report, err := Run(context.Background(), cfg, resultSnapshot())
	if err == nil || report.Requests != 0 || report.Usage.TotalTokens != 0 {
		t.Fatal("unavailable CLI was counted as an inference invocation")
	}
}
