package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type openAIRoundTripFunc func(*http.Request) (*http.Response, error)

func (f openAIRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func openAIJSONResponse(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

func TestOpenAIRequestsOnlyReasoningAndReturnsActualUsage(t *testing.T) {
	calls := 0
	cfg := Config{Name: "codex", Model: "gpt-5.4-mini", APIKey: "fictional-api-key", HTTPClient: &http.Client{Transport: openAIRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.openai.com/v1/responses" || r.Header.Get("Authorization") != "Bearer fictional-api-key" {
			t.Fatal("unexpected inference endpoint or auth")
		}
		data, _ := io.ReadAll(r.Body)
		if strings.Contains(string(data), "fictional-api-key") {
			t.Fatal("credential in prompt")
		}
		var body map[string]any
		if json.Unmarshal(data, &body) != nil {
			t.Fatal("invalid request")
		}
		if body["tool_choice"] != "none" || len(body["tools"].([]any)) != 0 || body["store"] != false || body["max_output_tokens"] != float64(2048) {
			t.Fatal("tools, storage or output budget not fixed in code")
		}
		if body["reasoning"].(map[string]any)["effort"] != "low" {
			t.Fatal("unexpected reasoning effort")
		}
		if !strings.Contains(string(data), "json_schema") {
			t.Fatal("missing native output schema")
		}
		return openAIJSONResponse(200, `{"status":"completed","output":[{"type":"reasoning"},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"{\"verdict\":\"clean\",\"findings\":[]}"}]}],"usage":{"input_tokens":123,"output_tokens":30,"total_tokens":153,"input_tokens_details":{"cached_tokens":50},"output_tokens_details":{"reasoning_tokens":20}}}`), nil
	})}}
	raw, usage, err := requestOpenAI(context.Background(), cfg, "policy", "data")
	if err != nil || !json.Valid(raw) || usage.InputTokens != 123 || usage.OutputTokens != 30 || usage.ReasoningTokens != 20 || usage.CachedInputTokens != 50 || calls != 1 {
		t.Fatal("response or usage normalization failed")
	}
}

func TestOpenAIRejectsToolCallsRefusalsAndIncompleteResponses(t *testing.T) {
	bodies := []string{
		`{"status":"incomplete","output":[]}`,
		`{"status":"completed","output":[{"type":"function_call"}]}`,
		`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"refusal","text":"refused"}]}]}`,
		`{"status":"completed","output":[]}`,
	}
	for _, body := range bodies {
		cfg := Config{Model: "gpt-test", APIKey: "fictional", HTTPClient: &http.Client{Transport: openAIRoundTripFunc(func(*http.Request) (*http.Response, error) { return openAIJSONResponse(200, body), nil })}}
		if _, _, err := requestOpenAI(context.Background(), cfg, "policy", "data"); err == nil {
			t.Fatal("unsafe or incomplete OpenAI response accepted")
		}
	}
}

func TestProviderHTTPFailureNeverLeaksBodyOrCredential(t *testing.T) {
	calls := 0
	cfg := Config{APIKey: "fictional-api-key", HTTPClient: &http.Client{Transport: openAIRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return openAIJSONResponse(429, `{"secret":"DO_NOT_DISPLAY_PROVIDER_BODY"}`), nil
	})}}
	_, err := post(context.Background(), cfg, "https://api.openai.com/v1/responses", map[string]string{}, nil)
	if err == nil || strings.Contains(err.Error(), "DO_NOT_DISPLAY") || strings.Contains(err.Error(), cfg.APIKey) || calls != 1 {
		t.Fatal("failure leaked provider output or retried")
	}
}
