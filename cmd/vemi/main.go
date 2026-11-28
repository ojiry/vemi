package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/ojiry/vemi/internal/agent"
	"github.com/ojiry/vemi/internal/secrets"
	"github.com/ojiry/vemi/internal/source"
)

type options struct {
	geminiCLI                                                                  bool
	node                                                                       string
	prepareOnly                                                                bool
	transport, agentBin, authHome                                              string
	contextBytes                                                               int
	agent, fixture, repo, reviewer, base, githubTokenFile, apiKeyFile, scanner string
	model                                                                      string
	pr                                                                         int
	timeout                                                                    time.Duration
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "VEMI performs a read-only static review of an assigned pull request or local fixture.")
	fmt.Fprintln(w, "\nUsage:\n  vemi review --fixture DIR --prepare-only\n  vemi review --agent codex|gemini --model MODEL --fixture DIR\n  vemi review --agent codex|gemini --model MODEL --repo OWNER/REPO --reviewer NAME [--base BRANCH] [--pr NUMBER]")
	fmt.Fprintln(w, "\nOptions:\n  --model NAME          explicit model id (required for review)\n  --transport cli|api   inference transport (default: cli)\n  --agent-bin PATH      native CLI executable override\n  --gemini-cli          use Node-based Gemini CLI (gemini) instead of Antigravity CLI (agy)\n  --node PATH           Node executable for --gemini-cli\n  --auth-home DIR       Codex or Gemini CLI (gemini) authentication home\n  --context-bytes N     evidence JSON budget (default: 24576)\n  --prepare-only        prepare context without inference or credentials\n  --api-key-file PATH   private provider API key file (or provider environment)\n  --github-token-file PATH  private GitHub token file (optional for public repositories)\n  --timeout DURATION    review time limit (default: 3m)\n  --gitleaks PATH       secret scanner executable")
}

func parse(args []string) (options, error) {
	return parseTo(args, os.Stdout)
}

func parseTo(args []string, helpOut io.Writer) (options, error) {
	var o options
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		usage(helpOut)
		return o, flag.ErrHelp
	}
	if args[0] != "review" {
		return o, errors.New("expected the review command")
	}
	fs := flag.NewFlagSet("vemi review", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.agent, "agent", "", "review agent: codex or gemini")
	fs.StringVar(&o.fixture, "fixture", "", "local fixture directory")
	fs.StringVar(&o.repo, "repo", "", "GitHub repository in OWNER/REPO form")
	fs.StringVar(&o.reviewer, "reviewer", "", "GitHub reviewer login")
	fs.StringVar(&o.base, "base", "main", "base branch")
	fs.IntVar(&o.pr, "pr", 0, "specific pull request number (0 lists assigned requests)")
	fs.StringVar(&o.model, "model", "", "agent model")
	fs.StringVar(&o.transport, "transport", "cli", "inference transport")
	fs.StringVar(&o.agentBin, "agent-bin", "", "native CLI executable")
	fs.BoolVar(&o.geminiCLI, "gemini-cli", false, "use Node-based Gemini CLI (gemini) instead of Antigravity CLI (agy)")
	fs.StringVar(&o.node, "node", "", "Node executable for Gemini CLI (gemini)")
	fs.StringVar(&o.authHome, "auth-home", "", "Codex or Gemini CLI (gemini) authentication home")
	fs.IntVar(&o.contextBytes, "context-bytes", agent.DefaultContextBytes, "evidence byte budget")
	fs.BoolVar(&o.prepareOnly, "prepare-only", false, "prepare context without inference")
	fs.StringVar(&o.apiKeyFile, "api-key-file", "", "private provider API key file")
	fs.StringVar(&o.githubTokenFile, "github-token-file", "", "private GitHub token file")
	fs.StringVar(&o.scanner, "gitleaks", "", "gitleaks executable")
	fs.DurationVar(&o.timeout, "timeout", 3*time.Minute, "review time limit")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			usage(helpOut)
		}
		return o, err
	}
	if fs.NArg() != 0 {
		return o, errors.New("unexpected positional arguments")
	}
	if (!o.prepareOnly || o.agent != "") && o.agent != "codex" && o.agent != "gemini" {
		return o, errors.New("agent must be codex or gemini")
	}
	if o.transport != "cli" && o.transport != "api" {
		return o, errors.New("transport must be cli or api")
	}
	if o.transport == "cli" && o.apiKeyFile != "" {
		return o, errors.New("API key files require --transport api")
	}
	if o.transport == "api" && (o.agentBin != "" || o.authHome != "") {
		return o, errors.New("CLI options require --transport cli")
	}
	if o.geminiCLI && (o.agent != "gemini" || o.transport != "cli") {
		return o, errors.New("--gemini-cli requires --agent gemini and --transport cli")
	}
	if o.node != "" && !o.geminiCLI {
		return o, errors.New("--node requires --gemini-cli")
	}
	if o.authHome != "" && o.agent != "codex" && !o.geminiCLI {
		return o, errors.New("authentication home override requires Codex or Gemini CLI (gemini)")
	}
	if !o.prepareOnly && o.model == "" {
		return o, errors.New("provide --model for inference")
	}
	if o.contextBytes < 2048 || o.contextBytes > 128*1024 {
		return o, errors.New("context budget must be between 2048 and 131072 bytes")
	}
	if (o.fixture == "") == (o.repo == "") {
		return o, errors.New("provide exactly one of --fixture or --repo")
	}
	if o.pr < 0 {
		return o, errors.New("pull request number cannot be negative")
	}
	if o.timeout <= 0 || o.timeout > 30*time.Minute {
		return o, errors.New("timeout must be between 1ns and 30m")
	}
	if o.fixture != "" {
		if o.reviewer != "" || o.githubTokenFile != "" || o.pr != 0 || o.base != "main" {
			return o, errors.New("GitHub options require --repo")
		}
	} else {
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$`).MatchString(o.repo) || !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`).MatchString(o.reviewer) {
			return o, errors.New("invalid repository or reviewer")
		}
		if o.base == "" || len(o.base) > 100 {
			return o, errors.New("invalid base branch")
		}
	}
	return o, nil
}

func tokenFrom(o options) (string, error) {
	if o.githubTokenFile != "" {
		return privateToken(o.githubTokenFile)
	}
	t := os.Getenv("GH_TOKEN")
	if t == "" {
		t = os.Getenv("GITHUB_TOKEN")
	}
	if t != "" && (len(t) > 2048 || strings.ContainsAny(t, "\r\n\x00 ")) {
		return "", errors.New("invalid GitHub token")
	}
	return t, nil
}
func privateToken(path string) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("unsafe private credential file")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !actual.Mode().IsRegular() || actual.Mode().Perm() != 0600 {
		return "", errors.New("unsafe private credential file")
	}
	st, ok := actual.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() || st.Nlink != 1 {
		return "", errors.New("unsafe private credential file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 2049))
	if err != nil || len(b) == 0 || len(b) > 2048 {
		return "", errors.New("invalid private credential file")
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, "\r\n\x00 ") {
		return "", errors.New("invalid private credential file")
	}
	return t, nil
}

func run(ctx context.Context, o options, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	var snap source.Snapshot
	var pull *source.PullRequest
	if o.fixture != "" {
		s, err := source.LoadFixture(o.fixture)
		if err != nil {
			return errors.New("fixture could not be loaded")
		}
		snap = s
	} else {
		token, err := tokenFrom(o)
		if err != nil {
			return err
		}
		s, pr, err := (source.GitHub{Token: token}).Fetch(ctx, o.repo, o.reviewer, o.base, o.pr)
		if errors.Is(err, source.ErrNoPR) {
			fmt.Fprintln(out, "VEMI found no eligible pull request")
			return nil
		}
		if err != nil {
			return errors.New("GitHub source could not be loaded")
		}
		snap = s
		pull = pr
	}
	if err := snap.Validate(); err != nil {
		return errors.New("source snapshot is invalid")
	}
	scanner := o.scanner
	if scanner == "" {
		var err error
		scanner, err = secrets.FindScanner()
		if err != nil {
			return errors.New("secret scanner is unavailable")
		}
	}
	scanJSON, err := json.Marshal(snap)
	if err != nil {
		return errors.New("snapshot could not be prepared for scanning")
	}
	if err = secrets.ScanSnapshot(ctx, scanner, scanJSON); err != nil {
		return errors.New("secret scan blocked review")
	}
	if o.prepareOnly {
		packet, err := agent.Prepare(snap, o.contextBytes)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "VEMI prepared: source_bytes=%d context_bytes=%d complete=%t requests=0\n", packet.SourceBytes, packet.SelectedBytes, packet.Complete)
		return err
	}
	key := os.Getenv("OPENAI_API_KEY")
	if o.agent == "gemini" {
		key = os.Getenv("GEMINI_API_KEY")
	}
	if o.transport == "cli" {
		key = ""
	}
	if o.apiKeyFile != "" {
		key, err = privateToken(o.apiKeyFile)
		if err != nil {
			return err
		}
	}
	cfg := agent.Config{Transport: o.transport, Binary: o.agentBin, AuthHome: o.authHome, GeminiCLI: o.geminiCLI, Node: o.node, Name: o.agent, Model: o.model, APIKey: key, ContextBytes: o.contextBytes}
	report, err := agent.Run(ctx, cfg, snap)
	if err != nil {
		if report.Requests > 0 {
			_ = writeUsage(out, report)
		}
		return fmt.Errorf("inference review failed: %w", err)
	}
	result := report.Result
	body, err := result.Render(snap)
	if err != nil {
		return errors.New("agent result was invalid")
	}
	bodyJSON, _ := json.Marshal(body)
	if err = secrets.ScanSnapshot(ctx, scanner, bodyJSON); err != nil {
		return errors.New("secret scan blocked review output")
	}
	if pull != nil {
		if _, err = fmt.Fprintf(out, "Reviewed %s PR #%d at head %s\n", o.repo, pull.Number, pull.Head); err != nil {
			return errors.New("could not display review source")
		}
	}
	if err = writeUsage(out, report); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(out, "VEMI dry run: agent=%s verdict=%s\n%s\n", o.agent, result.Verdict, body); err != nil {
		return errors.New("could not display review result")
	}
	return nil
}

func writeUsage(out io.Writer, report agent.Report) error {
	if _, err := fmt.Fprintf(out, "Review usage: model=%s transport=%s review_calls=%d source_bytes=%d context_bytes=%d complete=%t\n", report.Model, report.Transport, report.Requests, report.SourceBytes, report.ContextBytes, report.Complete); err != nil {
		return errors.New("could not display review usage")
	}
	if report.Usage.TotalTokens > 0 {
		if _, err := fmt.Fprintf(out, "Tokens: input=%d output=%d reasoning=%d cached_input=%d total=%d\n", report.Usage.InputTokens, report.Usage.OutputTokens, report.Usage.ReasoningTokens, report.Usage.CachedInputTokens, report.Usage.TotalTokens); err != nil {
			return errors.New("could not display token usage")
		}
	} else if report.Requests > 0 {
		if _, err := fmt.Fprintln(out, "Tokens: provider usage unavailable"); err != nil {
			return errors.New("could not display token usage")
		}
	}
	return nil
}

func mainExit(args []string, out, errOut io.Writer) int {
	return mainExitContext(context.Background(), args, out, errOut)
}

func mainExitContext(ctx context.Context, args []string, out, errOut io.Writer) int {
	o, err := parseTo(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, "VEMI: invalid command or options")
		return 2
	}
	if err = run(ctx, o, out); err != nil {
		fmt.Fprintln(errOut, "VEMI blocked:", err.Error())
		return 1
	}
	return 0
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := mainExitContext(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	if code != 0 {
		os.Exit(code)
	}
}
