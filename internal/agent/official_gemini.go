package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

const officialGeminiTimeout = 90 * time.Second

// requestOfficialGeminiCLI runs the installed Gemini CLI (gemini) with a staged login
// and a deny-by-default macOS sandbox. The repository and host configuration are
// never exposed to the child process.
func requestOfficialGeminiCLI(ctx context.Context, cfg Config, system, prompt string) ([]byte, Usage, error) {
	if runtime.GOOS != "darwin" {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) isolation requires macOS sandbox-exec")
	}
	if !modelPattern.MatchString(cfg.Model) || !geminiModelRE.MatchString(cfg.Model) {
		return nil, Usage{}, errors.New("invalid Gemini CLI (gemini) model id")
	}
	if strings.TrimSpace(system) == "" || strings.TrimSpace(prompt) == "" || len(system) > 32*1024 || len(prompt) > 512*1024 {
		return nil, Usage{}, errors.New("invalid CLI review input")
	}
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > officialGeminiTimeout {
		ctx, cancel = context.WithTimeout(ctx, officialGeminiTimeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, Usage{}, errors.New("Gemini CLI review canceled")
	}

	script, modulesRoot, err := resolveOfficialGeminiScript(cfg.Binary)
	if err != nil {
		return nil, Usage{}, err
	}
	node, err := resolveOfficialNode(cfg.Node)
	if err != nil {
		return nil, Usage{}, err
	}
	home := cfg.AuthHome
	if home == "" {
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, Usage{}, errors.New("cannot locate Gemini CLI login")
		}
	}

	work, err := os.MkdirTemp("", "vemi-gemini-cli-")
	if err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated Gemini CLI review")
	}
	defer os.RemoveAll(work)
	work, err = filepath.EvalSymlinks(work)
	if err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated Gemini CLI review")
	}
	geminiHome := filepath.Join(work, ".gemini")
	if err = os.Mkdir(geminiHome, 0700); err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated Gemini CLI login")
	}
	if err = stageCodexAuth(filepath.Join(home, ".gemini", "oauth_creds.json"), filepath.Join(geminiHome, "oauth_creds.json")); err != nil {
		return nil, Usage{}, errors.New("Gemini CLI login unavailable or unsafe; sign in with Gemini CLI first")
	}

	settings := map[string]any{
		"security": map[string]any{"auth": map[string]any{"selectedType": "oauth-personal"}},
		"skills":   map[string]any{"enabled": false}, "hooksConfig": map[string]any{"enabled": false},
		"extensions": map[string]any{"enabled": false}, "mcpServers": map[string]any{},
		"mcp": map[string]any{"allowed": []string{}}, "telemetry": map[string]any{"enabled": false},
		"privacy": map[string]any{"usageStatisticsEnabled": false},
		"general": map[string]any{"disableAutoUpdate": true, "enableAutoUpdate": false},
		"tools":   map[string]any{"core": []string{}}, "advanced": map[string]any{"ignoreLocalEnv": true},
	}
	settingsData, _ := json.Marshal(settings)
	settingsPath := filepath.Join(geminiHome, "settings.json")
	if err = os.WriteFile(settingsPath, settingsData, 0600); err != nil {
		return nil, Usage{}, errors.New("cannot prepare Gemini CLI settings")
	}
	policyPath := filepath.Join(work, "deny-tools.toml")
	policy := []byte("[[rule]]\ntoolName = \"*\"\ndecision = \"deny\"\npriority = 999\n")
	if err = os.WriteFile(policyPath, policy, 0600); err != nil {
		return nil, Usage{}, errors.New("cannot prepare Gemini CLI policy")
	}

	proxyURL, proxyAddress, closeProxy, err := startCLIProxy(ctx, "gemini")
	if err != nil {
		if ctx.Err() != nil {
			return nil, Usage{}, errors.New("Gemini CLI review timed out or was canceled")
		}
		return nil, Usage{}, errors.New("fixed-host Gemini provider proxy could not start")
	}
	defer closeProxy()
	profile, err := nativeSandboxProfile(work, node, proxyAddress, "gemini")
	if err != nil {
		return nil, Usage{}, err
	}
	profile += "(allow file-read* (subpath " + strconvQuote(modulesRoot) + "))\n"
	profilePath := filepath.Join(work, "sandbox.sb")
	if err = os.WriteFile(profilePath, []byte(profile), 0600); err != nil {
		return nil, Usage{}, errors.New("cannot prepare Gemini CLI sandbox")
	}

	env := []string{
		"PATH=/usr/bin:/bin", "HOME=" + work, "TMPDIR=" + work, "LANG=en_US.UTF-8",
		"NO_COLOR=1", "TERM=dumb", "CI=true", "NO_BROWSER=true",
		"GEMINI_CLI_HOME=" + work, "GEMINI_CLI_SYSTEM_SETTINGS_PATH=" + settingsPath,
		"GEMINI_CLI_SYSTEM_DEFAULTS_PATH=" + settingsPath, "GEMINI_FORCE_FILE_STORAGE=true",
		"GEMINI_TELEMETRY_ENABLED=false", "OTEL_SDK_DISABLED=true", "OTEL_NODE_RESOURCE_DETECTORS=none",
		"HTTPS_PROXY=" + proxyURL, "https_proxy=" + proxyURL, "HTTP_PROXY=" + proxyURL, "http_proxy=" + proxyURL,
		"NO_PROXY=", "no_proxy=",
	}
	args := []string{"-f", profilePath, node, script, "--skip-trust", "--output-format", "json", "--approval-mode", "default", "--admin-policy", policyPath, "--model", cfg.Model, "--prompt", "Review the supplied snapshot from standard input and return only the requested JSON schema."}
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", args...)
	cmd.Dir = work
	cmd.Env = env
	cmd.Stdin = strings.NewReader(officialGeminiInput(system, prompt))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	var stdout, stderr cliBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err = cmd.Start(); err != nil {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) could not start inside the OS sandbox")
	}
	if cfg.onRequest != nil {
		cfg.onRequest()
	}
	pid := cmd.Process.Pid
	err = cmd.Wait()
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	if stdout.exceeded || stderr.exceeded {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) output exceeds limit")
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, Usage{}, errors.New("Gemini CLI review timed out or was canceled")
		}
		if message := classifyOfficialGeminiStderr(stderr.String() + "\n" + stdout.String()); message != "" {
			return nil, Usage{}, errors.New(message)
		}
		code := "unknown"
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = fmt.Sprint(exitErr.ExitCode())
		}
		return nil, Usage{}, fmt.Errorf("Gemini CLI (gemini) failed (exit %s)", code)
	}
	return decodeOfficialGeminiJSON(stdout.Bytes(), cfg.Model)
}

func resolveOfficialGeminiScript(explicit string) (string, string, error) {
	path := explicit
	if path == "" {
		var err error
		path, err = exec.LookPath("gemini")
		if err != nil {
			return "", "", errors.New("Gemini CLI (gemini) script not found; provide --agent-bin")
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", errors.New("invalid Gemini CLI (gemini) path")
	}
	script, err := filepath.EvalSymlinks(abs)
	if err != nil || filepath.Ext(script) != ".js" || filepath.Base(script) != "gemini.js" {
		return "", "", errors.New("Gemini CLI (gemini) must resolve to the installed gemini.js bundle")
	}
	st, err := os.Stat(script)
	if err != nil || !st.Mode().IsRegular() {
		return "", "", errors.New("invalid Gemini CLI (gemini) bundle")
	}
	modulesRoot := ""
	for dir := filepath.Dir(script); ; dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "node_modules" {
			modulesRoot = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	if modulesRoot == "" || modulesRoot == string(filepath.Separator) {
		return "", "", errors.New("cannot safely scope Gemini CLI package reads")
	}
	rel, err := filepath.Rel(modulesRoot, script)
	if err != nil || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel != filepath.Join("@google", "gemini-cli", "bundle", "gemini.js") {
		return "", "", errors.New("Gemini CLI bundle is outside the official installed package")
	}
	manifestPath := filepath.Join(modulesRoot, "@google", "gemini-cli", "package.json")
	manifestStat, err := os.Lstat(manifestPath)
	if err != nil || !manifestStat.Mode().IsRegular() || manifestStat.Size() > 32*1024 {
		return "", "", errors.New("Gemini CLI (gemini) package manifest is unavailable")
	}
	manifest, err := os.ReadFile(manifestPath)
	var packageInfo struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err != nil || json.Unmarshal(manifest, &packageInfo) != nil || packageInfo.Name != "@google/gemini-cli" || packageInfo.Version == "" {
		return "", "", errors.New("Gemini CLI (gemini) package manifest is invalid")
	}
	return script, modulesRoot, nil
}

func resolveOfficialNode(explicit string) (string, error) {
	path := explicit
	if path == "" {
		var err error
		path, err = exec.LookPath("node")
		if err != nil {
			return "", errors.New("Node runtime for Gemini CLI not found; provide --node")
		}
	}
	return resolveExecutable(path)
}

func classifyOfficialGeminiStderr(diagnostic string) string {
	text := strings.ToLower(diagnostic)
	if strings.Contains(text, "invalid_grant") || strings.Contains(text, "unauthorized") || strings.Contains(text, "sign in") || strings.Contains(text, "authentication") || strings.Contains(text, "manual authorization") {
		return "Gemini CLI login expired or invalid; sign in with Gemini CLI before retrying"
	}
	if strings.Contains(text, "listen") && (strings.Contains(text, "eperm") || strings.Contains(text, "permission denied")) {
		return "Gemini CLI attempted a network listener, which the OS sandbox blocks"
	}
	return ""
}

func officialGeminiInput(system, prompt string) string {
	return system + "\nOutput JSON schema:\n" + schema + "\nSnapshot evidence:\n" + prompt
}

type officialGeminiEnvelope struct {
	SessionID string               `json:"session_id"`
	Response  *string              `json:"response"`
	Stats     *officialGeminiStats `json:"stats"`
	Error     json.RawMessage      `json:"error"`
	Warnings  []string             `json:"warnings"`
}

type officialGeminiStats struct {
	Models map[string]officialGeminiModel `json:"models"`
	Tools  struct {
		TotalCalls     *int           `json:"totalCalls"`
		TotalSuccess   int            `json:"totalSuccess"`
		TotalFail      int            `json:"totalFail"`
		TotalDuration  int            `json:"totalDurationMs"`
		TotalDecisions map[string]int `json:"totalDecisions"`
		ByName         map[string]any `json:"byName"`
	} `json:"tools"`
	Files struct {
		TotalLinesAdded   int `json:"totalLinesAdded"`
		TotalLinesRemoved int `json:"totalLinesRemoved"`
	} `json:"files"`
}

type officialGeminiModel struct {
	API struct {
		TotalRequests  *int           `json:"totalRequests"`
		TotalErrors    int            `json:"totalErrors"`
		TotalLatencyMs int            `json:"totalLatencyMs"`
		ErrorsByType   map[string]int `json:"errorsByType"`
	} `json:"api"`
	Tokens struct {
		Input      *int `json:"input"`
		Prompt     *int `json:"prompt"`
		Candidates *int `json:"candidates"`
		Total      *int `json:"total"`
		Cached     *int `json:"cached"`
		Thoughts   *int `json:"thoughts"`
		Tool       *int `json:"tool"`
	} `json:"tokens"`
	Roles map[string]json.RawMessage `json:"roles"`
}

func decodeOfficialGeminiJSON(data []byte, model string) ([]byte, Usage, error) {
	var envelope officialGeminiEnvelope
	if len(data) == 0 || len(data) > cliOutputLimit || decodeStrict(data, &envelope, false) != nil {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) returned invalid JSON")
	}
	if envelope.Response == nil || strings.TrimSpace(*envelope.Response) == "" || envelope.Stats == nil || envelope.SessionID == "" || len(envelope.Warnings) != 0 || len(envelope.Error) != 0 && string(envelope.Error) != "null" {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) returned an error or incomplete response")
	}
	stats := envelope.Stats
	if stats.Tools.TotalCalls == nil || *stats.Tools.TotalCalls != 0 || stats.Tools.TotalSuccess != 0 || stats.Tools.TotalFail != 0 || stats.Files.TotalLinesAdded != 0 || stats.Files.TotalLinesRemoved != 0 {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) attempted a tool or file change")
	}
	if len(stats.Models) != 1 {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) returned an unexpected model set")
	}
	actualModel, metrics := firstOfficialGeminiModel(stats.Models)
	if actualModel != model || metrics.API.TotalRequests == nil || *metrics.API.TotalRequests < 1 || metrics.API.TotalErrors != 0 || len(metrics.API.ErrorsByType) != 0 {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) model or request metadata mismatch")
	}
	t := metrics.Tokens
	if t.Input == nil || t.Prompt == nil || t.Candidates == nil || t.Total == nil || t.Cached == nil || t.Thoughts == nil || t.Tool == nil || *t.Input < 0 || *t.Prompt < 0 || *t.Candidates < 0 || *t.Total < 0 || *t.Cached < 0 || *t.Thoughts < 0 || *t.Tool < 0 || *t.Input != *t.Prompt-*t.Cached || *t.Cached > *t.Prompt || *t.Thoughts > int(^uint(0)>>1)-*t.Candidates || *t.Tool != 0 {
		return nil, Usage{}, errors.New("Gemini CLI (gemini) returned invalid token metadata")
	}
	usage := Usage{InputTokens: *t.Prompt, OutputTokens: *t.Candidates + *t.Thoughts, ReasoningTokens: *t.Thoughts, CachedInputTokens: *t.Cached, TotalTokens: *t.Total}
	if err := validateCLIUsage(usage); err != nil {
		return nil, Usage{}, err
	}
	return []byte(*envelope.Response), usage, nil
}

func firstOfficialGeminiModel(models map[string]officialGeminiModel) (string, officialGeminiModel) {
	for name, metrics := range models {
		return name, metrics
	}
	return "", officialGeminiModel{}
}

func strconvQuote(value string) string {
	data, _ := json.Marshal(value)
	return string(data)
}
