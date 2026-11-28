package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"strings"
)

const geminiGenerateEndpoint = "https://generativelanguage.googleapis.com/v1beta/models/"
const geminiMaxOutputTokens = maxOutputTokens

var geminiModelRE = regexp.MustCompile(`^gemini-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

type geminiRequest struct {
	SystemInstruction geminiTextContent      `json:"systemInstruction"`
	Contents          []geminiTextContent    `json:"contents"`
	GenerationConfig  geminiGenerationConfig `json:"generationConfig"`
}

type geminiTextContent struct {
	Parts []geminiTextPart `json:"parts"`
	Role  string           `json:"role,omitempty"`
}

type geminiTextPart struct {
	Text string `json:"text"`
}

type geminiGenerationConfig struct {
	CandidateCount     int             `json:"candidateCount"`
	ResponseMIMEType   string          `json:"responseMimeType"`
	ResponseJSONSchema json.RawMessage `json:"responseJsonSchema"`
	MaxOutputTokens    int             `json:"maxOutputTokens"`
	ThinkingConfig     map[string]any  `json:"thinkingConfig,omitempty"`
}

type geminiResponse struct {
	Candidates     []geminiCandidate `json:"candidates"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	UsageMetadata geminiUsageMetadata `json:"usageMetadata"`
}

type geminiCandidate struct {
	Content struct {
		Parts []map[string]json.RawMessage `json:"parts"`
	} `json:"content"`
	FinishReason  string `json:"finishReason"`
	SafetyRatings []struct {
		Blocked bool `json:"blocked"`
	} `json:"safetyRatings"`
}

type geminiUsageMetadata struct {
	PromptTokenCount        int `json:"promptTokenCount"`
	CandidatesTokenCount    int `json:"candidatesTokenCount"`
	ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	CachedContentTokenCount int `json:"cachedContentTokenCount"`
	TotalTokenCount         int `json:"totalTokenCount"`
}

// requestGemini sends one tool-free structured request to the fixed Gemini Developer API.
// It returns only visible candidate JSON and token accounting; the caller validates the result.
func requestGemini(ctx context.Context, cfg Config, system, prompt string) ([]byte, Usage, error) {
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, Usage{}, errors.New("Gemini API key is required")
	}
	if !geminiModelRE.MatchString(cfg.Model) {
		return nil, Usage{}, errors.New("invalid Gemini model id")
	}
	if strings.TrimSpace(system) == "" || strings.TrimSpace(prompt) == "" {
		return nil, Usage{}, errors.New("Gemini system instructions and prompt are required")
	}

	payload := geminiRequest{
		SystemInstruction: geminiTextContent{Parts: []geminiTextPart{{Text: system}}},
		Contents:          []geminiTextContent{{Role: "user", Parts: []geminiTextPart{{Text: prompt}}}},
		GenerationConfig: geminiGenerationConfig{
			ResponseMIMEType:   "application/json",
			ResponseJSONSchema: json.RawMessage(schema),
			MaxOutputTokens:    geminiMaxOutputTokens,
			CandidateCount:     1,
		},
	}
	if strings.HasPrefix(cfg.Model, "gemini-3") || strings.HasPrefix(cfg.Model, "gemini-4") {
		payload.GenerationConfig.ThinkingConfig = map[string]any{"thinkingLevel": "LOW", "includeThoughts": false}
	} else if strings.HasPrefix(cfg.Model, "gemini-2.5") {
		payload.GenerationConfig.ThinkingConfig = map[string]any{"thinkingBudget": 512, "includeThoughts": false}
	}
	endpoint := geminiGenerateEndpoint + url.PathEscape(cfg.Model) + ":generateContent"
	data, err := post(ctx, cfg, endpoint, payload, map[string]string{
		"Content-Type":   "application/json",
		"x-goog-api-key": cfg.APIKey,
	})
	if err != nil {
		return nil, Usage{}, err
	}
	return decodeGeminiResponse(data)
}

func decodeGeminiResponse(data []byte) ([]byte, Usage, error) {
	var response geminiResponse
	if len(data) == 0 || json.Unmarshal(data, &response) != nil {
		return nil, Usage{}, errors.New("invalid Gemini API response")
	}
	usage := Usage{
		InputTokens:       response.UsageMetadata.PromptTokenCount,
		OutputTokens:      response.UsageMetadata.CandidatesTokenCount + response.UsageMetadata.ThoughtsTokenCount,
		ReasoningTokens:   response.UsageMetadata.ThoughtsTokenCount,
		CachedInputTokens: response.UsageMetadata.CachedContentTokenCount,
		TotalTokens:       response.UsageMetadata.TotalTokenCount,
	}
	if response.PromptFeedback.BlockReason != "" && response.PromptFeedback.BlockReason != "BLOCK_REASON_UNSPECIFIED" {
		return nil, usage, errors.New("Gemini blocked the prompt")
	}
	if len(response.Candidates) != 1 {
		return nil, usage, errors.New("Gemini returned an unexpected candidate count")
	}
	candidate := response.Candidates[0]
	if candidate.FinishReason != "STOP" {
		return nil, usage, errors.New("Gemini response was blocked or incomplete")
	}
	for _, rating := range candidate.SafetyRatings {
		if rating.Blocked {
			return nil, usage, errors.New("Gemini blocked the response")
		}
	}

	var visible strings.Builder
	for _, part := range candidate.Content.Parts {
		for key := range part {
			if key != "text" && key != "thought" && key != "thoughtSignature" {
				return nil, usage, errors.New("Gemini returned a tool or non-text part")
			}
		}
		if raw, ok := part["thought"]; ok {
			var thought bool
			if json.Unmarshal(raw, &thought) != nil {
				return nil, usage, errors.New("invalid Gemini thought marker")
			}
			if thought {
				continue
			}
		}
		raw, ok := part["text"]
		if !ok {
			return nil, usage, errors.New("Gemini response contains a non-text part")
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return nil, usage, errors.New("invalid Gemini text part")
		}
		visible.WriteString(text)
	}
	output := strings.TrimSpace(visible.String())
	if output == "" {
		return nil, usage, errors.New("Gemini returned an empty response")
	}
	if !json.Valid([]byte(output)) {
		return nil, usage, errors.New("Gemini returned a refusal or non-JSON response")
	}

	return []byte(output), usage, nil
}
