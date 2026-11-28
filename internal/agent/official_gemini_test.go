package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func officialGeminiJSON(toolCalls int, models string) string {
	return fmt.Sprintf(`{"session_id":"session-1","response":"{\"verdict\":\"clean\",\"findings\":[]}","stats":{"models":%s,"tools":{"totalCalls":%d,"totalSuccess":0,"totalFail":0,"totalDurationMs":0,"totalDecisions":{},"byName":{}},"files":{"totalLinesAdded":0,"totalLinesRemoved":0}}}`, models, toolCalls)
}

func officialGeminiModelJSON(input, prompt, output, total, cached, thoughts, tool, requests, errors int) string {
	return fmt.Sprintf(`{"gemini-2.5-flash":{"api":{"totalRequests":%d,"totalErrors":%d,"totalLatencyMs":20,"errorsByType":{}},"tokens":{"input":%d,"prompt":%d,"candidates":%d,"total":%d,"cached":%d,"thoughts":%d,"tool":%d},"roles":{}}}`, requests, errors, input, prompt, output, total, cached, thoughts, tool)
}

func TestDecodeOfficialGeminiJSONUsesCLIStatsAndRejectsUnsafeOutput(t *testing.T) {
	model := officialGeminiModelJSON(88, 100, 16, 120, 12, 4, 0, 1, 0)
	data := officialGeminiJSON(0, model)
	out, usage, err := decodeOfficialGeminiJSON([]byte(data), "gemini-2.5-flash")
	if err != nil {
		t.Fatalf("valid official CLI response rejected: %v", err)
	}
	if string(out) != `{"verdict":"clean","findings":[]}` || usage.InputTokens != 100 || usage.OutputTokens != 20 || usage.TotalTokens != 120 || usage.CachedInputTokens != 12 || usage.ReasoningTokens != 4 {
		t.Fatalf("unexpected result or usage: %s %+v", out, usage)
	}
	multipleModels := strings.TrimSuffix(model, "}") + `,"gemini-2.5-pro":{"api":{"totalRequests":1,"totalErrors":0,"totalLatencyMs":1,"errorsByType":{}},"tokens":{"input":1,"prompt":1,"candidates":1,"total":2,"cached":0,"thoughts":0,"tool":0},"roles":{}}}`
	for _, input := range []string{
		officialGeminiJSON(1, model),
		officialGeminiJSON(0, multipleModels),
		strings.Replace(data, `"totalCalls":0`, `"totalCalls":null`, 1),
		strings.Replace(data, `"cached":12`, `"cached":-1`, 1),
		strings.Replace(data, `"totalErrors":0`, `"totalErrors":1`, 1),
	} {
		if _, _, err := decodeOfficialGeminiJSON([]byte(input), "gemini-2.5-flash"); err == nil {
			t.Fatal("invalid official CLI response was accepted")
		}
	}
	if _, _, err := decodeOfficialGeminiJSON([]byte(data), "gemini-2.5-pro"); err == nil {
		t.Fatal("fallback to a different model was accepted")
	}
}

func TestResolveOfficialGeminiScriptRequiresInstalledGoogleBundle(t *testing.T) {
	script := filepath.Join(t.TempDir(), "gemini.js")
	if err := os.WriteFile(script, []byte("// A fictional script outside the installed package.\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveOfficialGeminiScript(script); err == nil {
		t.Fatal("arbitrary script was accepted")
	}
}

func TestOfficialGeminiInputIncludesSchemaAndEvidence(t *testing.T) {
	input := officialGeminiInput("system", "{\"files\":[]}")
	if !strings.Contains(input, schema) || !strings.HasSuffix(input, "Snapshot evidence:\n{\"files\":[]}") {
		t.Fatal("official Gemini input omitted the output schema or evidence")
	}
}

func TestClassifyOfficialGeminiStderrDoesNotEchoProviderText(t *testing.T) {
	if got := classifyOfficialGeminiStderr("OAuth invalid_grant for user@example.invalid"); got != "Gemini CLI login expired or invalid; sign in with Gemini CLI before retrying" {
		t.Fatalf("unexpected auth classification: %q", got)
	}
	secret := "fictional-secret-value"
	if got := classifyOfficialGeminiStderr(secret + " failed"); got != "" || strings.Contains(got, secret) {
		t.Fatal("provider diagnostic was echoed")
	}
}

func TestOfficialGeminiCountsThoughtsSeparatelyFromCandidates(t *testing.T) {
	data := officialGeminiJSON(0, officialGeminiModelJSON(100, 100, 2, 122, 0, 20, 0, 1, 0))
	_, usage, err := decodeOfficialGeminiJSON([]byte(data), "gemini-2.5-flash")
	if err != nil || usage.OutputTokens != 22 || usage.ReasoningTokens != 20 || usage.TotalTokens != 122 {
		t.Fatal("thinking tokens were rejected or omitted from output usage")
	}
}

func TestOfficialGeminiManualLoginProducesFixedDiagnostic(t *testing.T) {
	message := classifyOfficialGeminiStderr("Manual authorization is required in this non-interactive session. user@example.invalid")
	if message != "Gemini CLI login expired or invalid; sign in with Gemini CLI before retrying" {
		t.Fatal("manual sign-in requirement was not classified safely")
	}
}
