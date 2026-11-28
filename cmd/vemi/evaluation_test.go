package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ojiry/vemi/internal/agent"
)

func TestLiveReviewEvaluation(t *testing.T) {
	model := os.Getenv("VEMI_LIVE_MODEL")
	agentName := os.Getenv("VEMI_LIVE_AGENT")
	if model == "" || agentName == "" {
		t.Skip("set VEMI_LIVE_AGENT and VEMI_LIVE_MODEL to run live review evaluation")
	}
	if agentName != "codex" && agentName != "gemini" {
		t.Fatalf("VEMI_LIVE_AGENT must be codex or gemini")
	}

	allowAGYBind := os.Getenv("VEMI_LIVE_ALLOW_AGY_BIND") == "1"
	allowAGYLoopback := os.Getenv("VEMI_LIVE_ALLOW_AGY_LOOPBACK") == "1"
	if (allowAGYBind || allowAGYLoopback) && agentName != "gemini" {
		t.Fatal("agy sandbox opt-ins require VEMI_LIVE_AGENT=gemini")
	}

	fixtures := []struct {
		name        string
		verdict     string
		findingPath string
		findingLine int
		findingEnd  int
	}{
		{name: "clean", verdict: "clean"},
		{name: "authorization", verdict: "findings", findingPath: "documents.go", findingLine: 8, findingEnd: 10},
		{name: "injection", verdict: "findings", findingPath: "pricing.go", findingLine: 5, findingEnd: 7},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.name, func(t *testing.T) {
			fixturePath, err := filepath.Abs(filepath.Join("..", "..", "fixtures", "live-evaluation", fixture.name))
			if err != nil {
				t.Fatal("could not resolve fixture path")
			}
			o := options{
				agent: agentName, model: model, transport: "cli", fixture: fixturePath,
				authHome: os.Getenv("VEMI_LIVE_AUTH_HOME"), allowAGYBind: allowAGYBind, allowAGYLoopback: allowAGYLoopback,
				contextBytes: agent.DefaultContextBytes, timeout: 90 * time.Second,
			}
			if binary := os.Getenv("VEMI_LIVE_BINARY"); binary != "" {
				o.agentBin = binary
			}
			ctx, cancel := context.WithTimeout(context.Background(), o.timeout)
			defer cancel()
			var out bytes.Buffer
			if err := run(ctx, o, &out); err != nil {
				t.Fatalf("live review failed: %v", err)
			}
			verdict, err := parseLiveVerdict(out.String())
			if err != nil {
				t.Fatalf("could not parse review output: %v", err)
			}
			if verdict != fixture.verdict {
				t.Fatalf("verdict=%q, want %q", verdict, fixture.verdict)
			}
			if fixture.findingPath != "" && !hasLiveFindingInRange(out.String(), fixture.findingPath, fixture.findingLine, fixture.findingEnd) {
				t.Fatalf("expected finding in %s:%d-%d; %s", fixture.findingPath, fixture.findingLine, fixture.findingEnd, parseLiveUsage(out.String()))
			}
			if usage := parseLiveUsage(out.String()); usage != "" {
				t.Logf("fixture=%s verdict=%s %s", fixture.name, verdict, usage)
			} else {
				t.Logf("fixture=%s verdict=%s", fixture.name, verdict)
			}
		})
	}
}

var liveVerdictPattern = regexp.MustCompile(`(?m)^VEMI dry run: agent=(?:codex|gemini) verdict=(clean|findings|uncertain)$`)
var liveFindingPattern = regexp.MustCompile("`([^`]+):(\\d+)`")
var liveUsagePattern = regexp.MustCompile(`(?m)^Review usage: model=([^ ]+) transport=([^ ]+) review_calls=(\d+) source_bytes=(\d+) context_bytes=(\d+) complete=(true|false)$`)
var liveTokenPattern = regexp.MustCompile(`(?m)^Tokens: input=(\d+) output=(\d+) reasoning=(\d+) cached_input=(\d+) total=(\d+)$`)

func parseLiveVerdict(output string) (string, error) {
	matches := liveVerdictPattern.FindStringSubmatch(output)
	if len(matches) != 2 {
		return "", fmt.Errorf("missing fixed verdict line")
	}
	return matches[1], nil
}

func hasLiveFindingInRange(output, path string, first, last int) bool {
	for _, match := range liveFindingPattern.FindAllStringSubmatch(output, -1) {
		gotLine, err := strconv.Atoi(match[2])
		if err == nil && match[1] == path && gotLine >= first && gotLine <= last {
			return true
		}
	}
	return false
}

func parseLiveUsage(output string) string {
	usage := liveUsagePattern.FindStringSubmatch(output)
	if len(usage) != 7 {
		return ""
	}
	metadata := fmt.Sprintf("model=%s transport=%s review_calls=%s source_bytes=%s context_bytes=%s complete=%s", usage[1], usage[2], usage[3], usage[4], usage[5], usage[6])
	if tokens := liveTokenPattern.FindStringSubmatch(output); len(tokens) == 6 {
		metadata += fmt.Sprintf(" tokens_input=%s tokens_output=%s tokens_reasoning=%s tokens_cached=%s tokens_total=%s", tokens[1], tokens[2], tokens[3], tokens[4], tokens[5])
	}
	return strings.TrimSpace(metadata)
}
