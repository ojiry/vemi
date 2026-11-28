package agent

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDecodeCodexCLIEventsUsageAndRejectsTools(t *testing.T) {
	stream := `{"type":"thread.started"}
{"type":"turn.started"}
{"type":"item.completed","item":{"type":"agent_message"}}
{"type":"turn.completed","usage":{"input_tokens":120,"output_tokens":18,"total_tokens":138,"input_tokens_details":{"cached_tokens":12},"output_tokens_details":{"reasoning_tokens":5}}}
`
	usage, err := decodeCodexCLIEvents([]byte(stream))
	if err != nil {
		t.Fatal("valid Codex event stream rejected")
	}
	if usage.InputTokens != 120 || usage.OutputTokens != 18 || usage.TotalTokens != 138 || usage.CachedInputTokens != 12 || usage.ReasoningTokens != 5 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
	tool := `{"type":"item.completed","item":{"type":"command_execution"}}` + "\n" + `{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`
	usage, err = decodeCodexCLIEvents([]byte(tool))
	if err == nil || usage.InputTokens != 1 || usage.OutputTokens != 1 || usage.TotalTokens != 2 {
		t.Fatalf("tool event rejection did not retain later usage: usage=%+v err=%v", usage, err)
	}
	if strings.Contains(err.Error(), "command_execution") {
		t.Fatal("tool event details were exposed in the error")
	}
	if _, err := decodeCodexCLIEvents([]byte(`{"type":"turn.completed","usage":{}}`)); err == nil {
		t.Fatal("incomplete Codex event stream accepted")
	}
}

func TestDecodeCodexCLIEventsRejectsInvalidOrMultipleUsage(t *testing.T) {
	for _, usage := range []string{
		`{"input_tokens":null,"output_tokens":2,"total_tokens":2}`,
		`{"input_tokens":-1,"output_tokens":2,"total_tokens":1}`,
		`{"input_tokens":1,"output_tokens":2,"total_tokens":3,"output_tokens_details":{"reasoning_tokens":-1}}`,
	} {
		stream := `{"type":"turn.completed","usage":` + usage + `}`
		if _, err := decodeCodexCLIEvents([]byte(stream)); err == nil {
			t.Fatalf("invalid usage accepted: %s", usage)
		}
	}
	validCompletion := `{"type":"turn.completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`
	if _, err := decodeCodexCLIEvents([]byte(validCompletion + "\n" + validCompletion)); err == nil {
		t.Fatal("multiple completed turns accepted")
	}
}

func TestDecodeAGYStreamStructuredResultAndUsage(t *testing.T) {
	stream := `{"event":"init","init":{"permission_mode":"strict","model":"gemini-3.8-flash-low"}}
{"event":"step_update","step_update":{"step_type":"agent_response"}}
{"event":"step_update","step_update":{"step_type":"finish"}}
{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean","findings":[]},"usage":{"input_tokens":90,"output_tokens":22,"thinking_tokens":8,"cache_read_tokens":10,"total_tokens":112}}}`
	out, usage, err := decodeAGYStream([]byte(stream), "gemini-3.8-flash-low")
	if err != nil {
		t.Fatal("valid AGY stream rejected")
	}
	if string(out) != `{"verdict":"clean","findings":[]}` {
		t.Fatal("structured result changed")
	}
	if usage.InputTokens != 90 || usage.OutputTokens != 22 || usage.ReasoningTokens != 8 || usage.CachedInputTokens != 10 || usage.TotalTokens != 112 {
		t.Fatalf("unexpected usage: %+v", usage)
	}
}

func TestDecodeAGYStreamRejectsPolicyMismatchToolsAndSubagents(t *testing.T) {
	prefix := `{"event":"init","init":{"permission_mode":"strict","model":"gemini-3.8-flash-low"}}` + "\n"
	result := `{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean","findings":[]},"usage":{"input_tokens":2,"output_tokens":2,"thinking_tokens":1,"cache_read_tokens":0,"total_tokens":4}}}`
	cases := []string{
		`{"event":"init","init":{"permission_mode":"default","model":"gemini-3.8-flash-low"}}`,
		`{"event":"init","init":{"permission_mode":"strict","model":"different-model"}}`,
		prefix + `{"event":"step_update","step_update":{"step_type":"tool","tool_name":"command(*)"}}` + "\n" + result,
		prefix + `{"event":"step_update","step_update":{"step_type":"agent_response","subagent_info":{"id":"child"}}}` + "\n" + result,
		prefix + `{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean"}}}`,
		prefix + `{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean"},"usage":{}}}`,
		prefix + `{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean"},"usage":{"input_tokens":null,"output_tokens":1}}}`,
		prefix + `{"event":"result","result":{"status":"SUCCESS","structured_output":{"verdict":"clean"},"usage":{"input_tokens":1}}}`,
	}
	for i, stream := range cases {
		if _, _, err := decodeAGYStream([]byte(stream), "gemini-3.8-flash-low"); err == nil {
			t.Fatalf("unsafe AGY stream %d accepted", i)
		}
	}
}

func TestNativeSandboxProfileIsDenyByDefaultAndLocalProxyOnly(t *testing.T) {
	profile, err := nativeSandboxProfile("/tmp/vemi-work", "/opt/homebrew/bin/agy", "127.0.0.1:43210", "gemini", false, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"(deny default)", `(allow process-exec* (literal "/opt/homebrew/bin/agy"))`, `(remote tcp "localhost:43210")`, `(subpath "/tmp/vemi-work")`} {
		if !strings.Contains(profile, required) {
			t.Errorf("sandbox profile missing %s", required)
		}
	}
	for _, forbidden := range []string{"network-inbound", "network-bind", "remote udp", "subpath \"/Users/"} {
		if strings.Contains(profile, forbidden) {
			t.Errorf("sandbox profile unexpectedly contains %s", forbidden)
		}
	}
}

func TestNativeSandboxAllowsOnlyCodexVersionRootRead(t *testing.T) {
	binary := "/opt/homebrew/Caskroom/codex/0.171.0/bin/codex"
	profile, err := nativeSandboxProfile("/tmp/vemi-work", binary, "127.0.0.1:43210", "codex", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, `(subpath "/opt/homebrew/Caskroom/codex/0.171.0")`) {
		t.Fatal("Codex version resource directory is not readable")
	}
	if strings.Contains(profile, `(subpath "/opt/homebrew")`) {
		t.Fatal("sandbox exposes the whole Homebrew tree")
	}
}

func TestClassifyCLIStderrIsNarrowAndNeverEchoesOutput(t *testing.T) {
	message := classifyCLIStderr("gemini", "listen EACCES 0.0.0.0:43129")
	if !strings.Contains(message, "Antigravity CLI (agy)") || !strings.Contains(message, "existing OS sandbox blocks") {
		t.Fatal("known listener denial was not actionable")
	}
	secret := "fictional-secret-value"
	for _, diagnostic := range []string{secret + " authentication failed", "bind failed without permission denial", "permission denied reading settings"} {
		got := classifyCLIStderr("gemini", diagnostic)
		if got != "" && strings.Contains(got, secret) {
			t.Fatal("diagnostic echoed raw provider output")
		}
	}
	if got := classifyCLIStderr("codex", "listen EACCES"); got != "" {
		t.Fatal("non-Gemini diagnostic misclassified")
	}
}

func TestNativeProxyRejectsUnauthorizedAndForbiddenRequestsWithoutDial(t *testing.T) {
	p := &nativeProxy{ctx: context.Background(), provider: "codex", user: "vemi", token: "fictional-proxy-token", conns: map[net.Conn]bool{}}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("vemi:fictional-proxy-token"))
	cases := []struct {
		name, method, target, host, auth string
		want                             int
	}{
		{"missing auth", http.MethodConnect, "api.openai.com:443", "api.openai.com:443", "", http.StatusProxyAuthRequired},
		{"wrong auth", http.MethodConnect, "api.openai.com:443", "api.openai.com:443", "Basic invalid", http.StatusProxyAuthRequired},
		{"other provider", http.MethodConnect, "oauth2.googleapis.com:443", "oauth2.googleapis.com:443", auth, http.StatusForbidden},
		{"wrong port", http.MethodConnect, "api.openai.com:444", "api.openai.com:444", auth, http.StatusForbidden},
		{"plain HTTP", http.MethodGet, "http://api.openai.com/", "api.openai.com", auth, http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := &http.Request{Method: tc.method, URL: &url.URL{}, Host: tc.host, RequestURI: tc.target, Header: make(http.Header)}
			if strings.Contains(tc.target, "/") {
				req.URL.Path = "/"
			}
			if tc.auth != "" {
				req.Header.Set("Proxy-Authorization", tc.auth)
			}
			w := httptest.NewRecorder()
			p.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status=%d, want %d", w.Code, tc.want)
			}
			if strings.Contains(w.Body.String(), p.token) {
				t.Fatal("proxy response exposed its authentication token")
			}
		})
	}
}

func TestAGYBindOptInDoesNotPermitInboundOrOtherOutbound(t *testing.T) {
	profile, err := nativeSandboxProfile("/tmp/vemi-work", "/trusted/agy", "127.0.0.1:43210", "gemini", true, false)
	if err != nil || !strings.Contains(profile, "(allow network-bind)") {
		t.Fatal("explicit agy bind permission missing")
	}
	for _, denied := range []string{"network-inbound", "remote udp", `remote tcp "*:`, "system-socket"} {
		if strings.Contains(profile, denied) {
			t.Fatal("bind opt-in expanded an unrelated network permission")
		}
	}
	if !strings.Contains(profile, `(remote tcp "localhost:43210")`) {
		t.Fatal("fixed proxy restriction missing")
	}
	if _, err := nativeSandboxProfile("/tmp/vemi-work", "/trusted/codex", "127.0.0.1:43210", "codex", true, false); err == nil {
		t.Fatal("Codex accepted agy bind opt-in")
	}
}

func TestAGYDiagnosticDistinguishesListenFromBindDenial(t *testing.T) {
	message := classifyCLIStderr("gemini", "Failed to start: listen tcp 127.0.0.1:0: listen: operation not permitted")
	if !strings.Contains(message, "socket allocation only") || !strings.Contains(message, "inbound connections remain denied") {
		t.Fatal("listen denial was mistaken for bind denial")
	}
	if strings.Contains(message, "127.0.0.1") {
		t.Fatal("raw provider diagnostics were echoed")
	}
}

func TestAGYLoopbackOptInStaysLocalAndIncludesBind(t *testing.T) {
	profile, err := nativeSandboxProfile("/tmp/vemi-work", "/trusted/agy", "127.0.0.1:43210", "gemini", false, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{`(allow network-bind)`, `(allow network-inbound (local ip "localhost:*"))`, `(allow network-outbound (remote ip "localhost:*"))`, `(remote tcp "localhost:43210")`} {
		if !strings.Contains(profile, rule) {
			t.Fatal("missing loopback-only permission")
		}
	}
	for _, bad := range []string{`(allow network-inbound)`, `(remote ip "*:`, `remote udp`, "system-socket"} {
		if strings.Contains(profile, bad) {
			t.Fatal("loopback opt-in grants unrelated networking")
		}
	}
	if _, err := nativeSandboxProfile("/tmp/vemi-work", "/trusted/codex", "127.0.0.1:43210", "codex", false, true); err == nil {
		t.Fatal("Codex accepted agy loopback permission")
	}
}
