package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

func requestOpenAI(ctx context.Context, cfg Config, system, prompt string) ([]byte, Usage, error) {
	var schemaObject any
	if json.Unmarshal([]byte(schema), &schemaObject) != nil {
		return nil, Usage{}, errors.New("invalid output schema")
	}
	payload := map[string]any{
		"model": cfg.Model, "instructions": system, "input": []any{map[string]any{"role": "user", "content": []any{map[string]string{"type": "input_text", "text": prompt}}}},
		"tools": []any{}, "tool_choice": "none", "store": false, "max_output_tokens": maxOutputTokens,
		"text": map[string]any{"format": map[string]any{"type": "json_schema", "name": "vemi_review", "strict": true, "schema": schemaObject}},
	}
	if strings.HasPrefix(cfg.Model, "gpt-5") || strings.HasPrefix(cfg.Model, "gpt-6") {
		payload["reasoning"] = map[string]string{"effort": "low"}
	}
	data, err := post(ctx, cfg, "https://api.openai.com/v1/responses", payload, map[string]string{"Authorization": "Bearer " + cfg.APIKey})
	if err != nil {
		return nil, Usage{}, err
	}
	var response struct {
		Status string          `json:"status"`
		Error  json.RawMessage `json:"error"`
		Output []struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			Input        int `json:"input_tokens"`
			Output       int `json:"output_tokens"`
			Total        int `json:"total_tokens"`
			InputDetails struct {
				Cached int `json:"cached_tokens"`
			} `json:"input_tokens_details"`
			OutputDetails struct {
				Reasoning int `json:"reasoning_tokens"`
			} `json:"output_tokens_details"`
		} `json:"usage"`
	}
	if json.Unmarshal(data, &response) != nil {
		return nil, Usage{}, errors.New("invalid OpenAI response")
	}
	usage := Usage{InputTokens: response.Usage.Input, OutputTokens: response.Usage.Output, TotalTokens: response.Usage.Total, CachedInputTokens: response.Usage.InputDetails.Cached, ReasoningTokens: response.Usage.OutputDetails.Reasoning}
	if response.Status != "completed" || len(response.Error) > 0 && string(response.Error) != "null" {
		return nil, usage, errors.New("incomplete or rejected OpenAI inference")
	}
	var text strings.Builder
	messages := 0
	for _, item := range response.Output {
		switch item.Type {
		case "reasoning":
			continue
		case "message":
			if item.Role != "assistant" {
				return nil, usage, errors.New("unexpected OpenAI response role")
			}
			messages++
			for _, part := range item.Content {
				if part.Type != "output_text" {
					return nil, usage, errors.New("OpenAI refused or returned a tool request")
				}
				text.WriteString(part.Text)
			}
		default:
			return nil, usage, errors.New("unexpected OpenAI tool or output item")
		}
	}
	if messages != 1 || text.Len() == 0 {
		return nil, usage, errors.New("missing OpenAI review result")
	}
	return []byte(text.String()), usage, nil
}
