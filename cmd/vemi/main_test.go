package main

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

func TestParseReviewModesAndRejectsPublishingFlags(t *testing.T) {
	for _, args := range [][]string{
		{"review", "--agent", "codex", "--fixture", "fixtures/regression", "--prepare-only"},
		{"review", "--agent", "gemini", "--repo", "acme/project", "--reviewer", "reviewer", "--model", "gemini-test"},
	} {
		if _, err := parse(args); err != nil {
			t.Fatalf("valid args rejected: %v", err)
		}
	}
	for _, args := range [][]string{
		{"review", "--agent", "codex", "--fixture", "x", "--publish-comments"},
		{"review", "--agent", "codex", "--fixture", "x", "--allow-approve"},
		{"review", "--agent", "unknown", "--fixture", "x"},
		{"review", "--agent", "codex", "--fixture", "x", "--repo", "acme/p"},
		{"review", "--agent", "codex", "--repo", "acme/project"},
	} {
		if _, err := parse(args); err == nil {
			t.Fatalf("invalid args accepted: %v", args)
		}
	}
	if _, err := parse([]string{"review", "--help"}); err != flag.ErrHelp {
		t.Fatalf("help got %v", err)
	}
}

func TestPrivateTokenRejectsUnsafeModeAndSymlink(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "token")
	if err := os.WriteFile(p, []byte("fictional_token_12345"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := privateToken(p)
	if err != nil || got != "fictional_token_12345" {
		t.Fatalf("private token rejected: %v", err)
	}
	hardlink := filepath.Join(d, "hardlink")
	if err = os.Link(p, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err = privateToken(p); err == nil {
		t.Fatal("multiply linked token file accepted")
	}
	if err = os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = privateToken(p); err == nil {
		t.Fatal("permissive token file accepted")
	}
	link := filepath.Join(d, "link")
	if err = os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err = privateToken(link); err == nil {
		t.Fatal("token symlink accepted")
	}
}

func TestHelpAndUnknownPublishFlagHaveSafeOutput(t *testing.T) {
	var out, stderr bytes.Buffer
	if code := mainExit([]string{"--help"}, &out, &stderr); code != 0 || out.Len() == 0 {
		t.Fatalf("help failed: code=%d", code)
	}
	out.Reset()
	stderr.Reset()
	if code := mainExit([]string{"review", "--agent", "codex", "--fixture", "x", "--publish"}, &out, &stderr); code == 0 || out.Len() != 0 {
		t.Fatalf("unknown publishing option not rejected safely: code=%d", code)
	}
	if code := mainExit([]string{"unknown", "--help"}, &out, &stderr); code == 0 {
		t.Fatalf("help option after invalid command was accepted: code=%d", code)
	}
}

func TestPreparationNeedsNoModelOrCredentialAndBudgetIsExplicit(t *testing.T) {
	o, err := parse([]string{"review", "--fixture", "fixtures/regression", "--prepare-only"})
	if err != nil || !o.prepareOnly || o.contextBytes != 24*1024 {
		t.Fatal("provider-free preparation not supported")
	}
	for _, args := range [][]string{
		{"review", "--agent", "codex", "--fixture", "x"},
		{"review", "--fixture", "x", "--prepare-only", "--context-bytes", "1"},
		{"review", "--fixture", "x", "--prepare-only", "--context-bytes", "9999999"},
		{"review", "--fixture", "x", "--prepare-only", "--transport", "invalid"},
	} {
		if _, err := parse(args); err == nil {
			t.Fatal("invalid inference or budget option accepted")
		}
	}
}

func TestCLITransportIsDefaultAndAPICredentialsAreExplicit(t *testing.T) {
	base := []string{"review", "--agent", "codex", "--model", "gpt-6-luna", "--fixture", "x"}
	o, err := parse(base)
	if err != nil || o.transport != "cli" {
		t.Fatal("existing-login CLI transport is not default")
	}
	if _, err = parse(append(append([]string{}, base...), "--api-key-file", "private.key")); err == nil {
		t.Fatal("CLI accepted an API credential option")
	}
	o, err = parse(append(append([]string{}, base...), "--transport", "api", "--api-key-file", "private.key"))
	if err != nil || o.transport != "api" {
		t.Fatal("explicit API transport rejected")
	}
	if _, err = parse(append(append([]string{}, base...), "--transport", "api", "--agent-bin", "codex")); err == nil {
		t.Fatal("API accepted a CLI executable option")
	}
}

func TestRemovedNodeGeminiOptionsStayRejected(t *testing.T) {
	for _, option := range []string{"--gemini-cli", "--node"} {
		args := []string{"review", "--agent", "gemini", "--model", "gemini-test", "--fixture", "x", option}
		if option == "--node" {
			args = append(args, "/trusted/node")
		}
		if _, err := parse(args); err == nil {
			t.Fatalf("removed Node Gemini option %s accepted", option)
		}
	}
	if _, err := parse([]string{"review", "--agent", "gemini", "--model", "gemini-test", "--fixture", "x", "--auth-home", "/private/auth"}); err == nil {
		t.Fatal("Gemini auth home override accepted")
	}
}

func TestAGYBindRequiresExplicitGeminiCLIOptIn(t *testing.T) {
	base := []string{"review", "--agent", "gemini", "--model", "gemini-test", "--fixture", "x"}
	o, err := parse(base)
	if err != nil || o.allowAGYBind || o.allowAGYLoopback {
		t.Fatalf("agy network permissions should be denied by default: options=%+v err=%v", o, err)
	}
	o, err = parse(append(append([]string{}, base...), "--allow-agy-bind"))
	if err != nil || !o.allowAGYBind || o.allowAGYLoopback {
		t.Fatalf("explicit socket-bind-only opt-in rejected: options=%+v err=%v", o, err)
	}
	o, err = parse(append(append([]string{}, base...), "--allow-agy-loopback"))
	if err != nil || o.allowAGYBind || !o.allowAGYLoopback {
		t.Fatalf("loopback opt-in should work alone: options=%+v err=%v", o, err)
	}
	for _, args := range [][]string{
		{"review", "--agent", "codex", "--model", "gpt-test", "--fixture", "x", "--allow-agy-bind"},
		{"review", "--agent", "codex", "--model", "gpt-test", "--fixture", "x", "--allow-agy-loopback"},
		{"review", "--agent", "gemini", "--transport", "api", "--model", "gemini-test", "--fixture", "x", "--allow-agy-bind"},
		{"review", "--agent", "gemini", "--transport", "api", "--model", "gemini-test", "--fixture", "x", "--allow-agy-loopback"},
	} {
		if _, err := parse(args); err == nil {
			t.Fatalf("non-Gemini-CLI bind opt-in accepted: %v", args)
		}
	}
}
