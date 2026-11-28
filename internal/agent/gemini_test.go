package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(status int, body string) *http.Response {
	header := make(http.Header)
	header.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestRequestGeminiUsesFixedToolFreeStructuredAPI(t *testing.T) {
	key := "fictional-api-key-do-not-log"
	model := "gemini-2.5-flash"
	output := `{"verdict":"clean","findings":[]}`
	response := `{"candidates":[{"content":{"parts":[{"text":"hidden reasoning","thought":true},{"text":"{\"verdict\":\"clean\",\""},{"text":"findings\":[]}"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":21,"thoughtsTokenCount":33,"cachedContentTokenCount":12,"totalTokenCount":154}}`
	var called int
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called++
		if req.Method != http.MethodPost || req.URL.Scheme != "https" || req.URL.Host != "generativelanguage.googleapis.com" || req.URL.Path != "/v1beta/models/"+model+":generateContent" {
			t.Fatalf("unexpected request target: %s %s", req.Method, req.URL)
		}
		if req.URL.RawQuery != "" || strings.Contains(req.URL.String(), key) {
			t.Fatal("API key was placed in URL")
		}
		if got := req.Header.Get("x-goog-api-key"); got != key {
			t.Fatal("API key header missing")
		}
		if req.Header.Get("Content-Type") != "application/json" {
			t.Fatal("JSON content type missing")
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatalf("invalid request JSON: %v", err)
		}
		var promptBody struct {
			System struct {
				Parts []geminiTextPart `json:"parts"`
			} `json:"systemInstruction"`
			Contents []struct {
				Role  string           `json:"role"`
				Parts []geminiTextPart `json:"parts"`
			} `json:"contents"`
		}
		if json.Unmarshal(mustJSON(t, body), &promptBody) != nil || len(promptBody.System.Parts) != 1 || promptBody.System.Parts[0].Text != "system review rules" || len(promptBody.Contents) != 1 || promptBody.Contents[0].Role != "user" || len(promptBody.Contents[0].Parts) != 1 || promptBody.Contents[0].Parts[0].Text != "fictional source prompt" {
			t.Fatal("system instruction or user prompt was not encoded correctly")
		}
		for _, forbidden := range []string{"tools", "toolConfig", "cachedContent"} {
			if _, exists := body[forbidden]; exists {
				t.Fatalf("request unexpectedly enables %s", forbidden)
			}
		}
		var generation struct {
			MIME      string          `json:"responseMimeType"`
			Schema    json.RawMessage `json:"responseJsonSchema"`
			MaxTokens int             `json:"maxOutputTokens"`
		}
		if err := json.Unmarshal(body["generationConfig"], &generation); err != nil {
			t.Fatal("generation config missing")
		}
		if generation.MIME != "application/json" || generation.MaxTokens != geminiMaxOutputTokens || !json.Valid(generation.Schema) {
			t.Fatal("structured output controls were not set")
		}
		var schemaDoc map[string]any
		if err := json.Unmarshal(generation.Schema, &schemaDoc); err != nil || schemaDoc["type"] != "object" {
			t.Fatal("review schema was not sent")
		}
		return jsonResponse(http.StatusOK, response), nil
	})}
	got, usage, err := requestGemini(context.Background(), Config{Model: model, APIKey: key, HTTPClient: client}, "system review rules", "fictional source prompt")
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 || string(got) != output {
		t.Fatalf("unexpected response %q; calls=%d", got, called)
	}
	if usage.InputTokens != 100 || usage.OutputTokens != 54 || usage.ReasoningTokens != 33 || usage.CachedInputTokens != 12 || usage.TotalTokens != 154 {
		t.Fatalf("unexpected usage accounting: %#v", usage)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal("cannot marshal captured request")
	}
	return b
}

func TestRequestGeminiRejectsMissingKeyAndUnsafeModelWithoutRequest(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected request")
		return nil, nil
	})}
	for _, cfg := range []Config{
		{Model: "gemini-2.5-flash", HTTPClient: client},
		{Model: "gemini-2.5-flash?key=secret", APIKey: "fictional", HTTPClient: client},
		{Model: "../generateContent", APIKey: "fictional", HTTPClient: client},
	} {
		if _, _, err := requestGemini(context.Background(), cfg, "system", "prompt"); err == nil {
			t.Fatal("invalid Gemini request accepted")
		}
	}
}

func TestDecodeGeminiRejectsBlockedIncompleteAndToolResponses(t *testing.T) {
	valid := `{"candidates":[{"content":{"parts":[{"text":"{\"verdict\":\"clean\",\"findings\":[]}"}]},"finishReason":"STOP"}]}`
	cases := []string{
		`{`,
		`{"promptFeedback":{"blockReason":"SAFETY"}}`,
		`{"candidates":[]}`,
		`{"candidates":[{},{}]}`,
		`{"candidates":[{"content":{"parts":[{"text":"refused"}]},"finishReason":"SAFETY"}]}`,
		`{"candidates":[{"content":{"parts":[{"text":"I cannot provide a code review."}]},"finishReason":"STOP"}]}`,
		`{"candidates":[{"content":{"parts":[{"text":"truncated"}]},"finishReason":"MAX_TOKENS"}]}`,
		`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"run"}}]},"finishReason":"STOP"}]}`,
		`{"candidates":[{"content":{"parts":[{"executableCode":{"code":"run"}}]},"finishReason":"STOP"}]}`,
		`{"candidates":[{"content":{"parts":[{"text":""}]},"finishReason":"STOP"}]}`,
		`{"candidates":[{"content":{"parts":[{"thought":true,"text":"reasoning"}]},"finishReason":"STOP"}]}`,
		`{"candidates":[{"content":{"parts":[{"text":"visible","inlineData":{"data":"aGVsbG8="}}]},"finishReason":"STOP"}]}`,
	}
	for _, body := range cases {
		if _, _, err := decodeGeminiResponse([]byte(body)); err == nil {
			t.Fatalf("unsafe or incomplete response accepted: %s", body)
		}
	}
	if _, _, err := decodeGeminiResponse([]byte(valid)); err != nil {
		t.Fatalf("valid response rejected: %v", err)
	}
}

func TestRequestGeminiDoesNotExposeKeyOrPromptOnAPIError(t *testing.T) {
	key, prompt := "fictional-private-key", "fictional-private-source"
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusUnauthorized, `{"error":"`+key+` `+prompt+`"}`), nil
	})}
	_, _, err := requestGemini(context.Background(), Config{Model: "gemini-2.5-flash", APIKey: key, HTTPClient: client}, "system", prompt)
	if err == nil || strings.Contains(err.Error(), key) || strings.Contains(err.Error(), prompt) {
		t.Fatal("upstream error leaked credentials or source text")
	}
}

func TestGeminiReasoningControlsAreBoundedByModelFamily(t *testing.T) {
	for _, model := range []string{"gemini-3.8-flash", "gemini-2.5-flash"} {
		cfg := Config{Model: model, APIKey: "fictional", HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			var body struct {
				Generation struct {
					Thinking map[string]any `json:"thinkingConfig"`
				} `json:"generationConfig"`
			}
			if json.NewDecoder(req.Body).Decode(&body) != nil {
				t.Fatal("invalid request")
			}
			if model == "gemini-3.8-flash" && body.Generation.Thinking["thinkingLevel"] != "LOW" {
				t.Fatal("unexpected reasoning level")
			}
			if model == "gemini-2.5-flash" && body.Generation.Thinking["thinkingBudget"] != float64(512) {
				t.Fatal("unexpected reasoning budget")
			}
			return jsonResponse(200, `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"{\"verdict\":\"clean\",\"findings\":[]}"}]}}]}`), nil
		})}}
		if _, _, err := requestGemini(context.Background(), cfg, "policy", "context"); err != nil {
			t.Fatal(err)
		}
	}
}
