package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	cliOutputLimit = 256 * 1024
	cliMaxLifetime = 3 * time.Minute
)

var cliTargets = map[string]map[string]bool{
	"codex": {"api.openai.com": true, "chatgpt.com": true},
	"gemini": {
		"daily-cloudcode-pa.googleapis.com":         true,
		"www.googleapis.com":                        true,
		"cloudcode-pa.googleapis.com":               true,
		"daily-cloudcode-pa.sandbox.googleapis.com": true,
		"antigravity.google.com":                    true,
		"agentaicode.googleapis.com":                true,
		"aicode.googleapis.com":                     true,
		"businessaicode.googleapis.com":             true,
		"oauth2.googleapis.com":                     true,
		"accounts.google.com":                       true,
	},
}

type cliBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (b *cliBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > cliOutputLimit {
		b.exceeded = true
		return 0, errors.New("output limit")
	}
	return b.Buffer.Write(p)
}

// requestCLI invokes the user's signed-in native CLI inside a deny-by-default macOS sandbox.
func requestCLI(ctx context.Context, cfg Config, system, prompt string) ([]byte, Usage, error) {
	if cfg.Name != "codex" && cfg.Name != "gemini" {
		return nil, Usage{}, errors.New("select codex or gemini explicitly")
	}
	if cfg.Transport != "" && cfg.Transport != "cli" {
		return nil, Usage{}, errors.New("native CLI transport was not selected")
	}
	if !modelPattern.MatchString(cfg.Model) || cfg.Name == "gemini" && !geminiModelRE.MatchString(cfg.Model) {
		return nil, Usage{}, errors.New("invalid native CLI model id")
	}
	if runtime.GOOS != "darwin" {
		return nil, Usage{}, errors.New("native CLI isolation requires macOS sandbox-exec")
	}
	if strings.TrimSpace(system) == "" || strings.TrimSpace(prompt) == "" || len(system) > 32*1024 || len(prompt) > 512*1024 {
		return nil, Usage{}, errors.New("invalid CLI review input")
	}
	var cancel context.CancelFunc
	if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > cliMaxLifetime {
		ctx, cancel = context.WithTimeout(ctx, cliMaxLifetime)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, Usage{}, errors.New("CLI review canceled")
	}
	home := cfg.AuthHome
	if home == "" {
		var err error
		home, err = os.UserHomeDir()
		if err != nil {
			return nil, Usage{}, errors.New("cannot locate native CLI login")
		}
	}
	binary, err := nativeCLIBinary(cfg.Name, cfg.Binary, home)
	if err != nil {
		return nil, Usage{}, err
	}
	work, err := os.MkdirTemp("", "vemi-native-cli-")
	if err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated CLI review")
	}
	defer os.RemoveAll(work)
	work, err = filepath.EvalSymlinks(work)
	if err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated CLI review")
	}
	project := filepath.Join(work, "project")
	if err = os.Mkdir(project, 0700); err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated CLI project")
	}
	if err = os.Mkdir(filepath.Join(project, ".git"), 0700); err != nil {
		return nil, Usage{}, errors.New("cannot prepare isolated CLI project")
	}
	args := []string{}
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + work, "TMPDIR=" + work, "LANG=en_US.UTF-8", "NO_COLOR=1", "TERM=dumb", "NO_PROXY=", "no_proxy=", "HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy="}
	resultPath := filepath.Join(work, "result.json")
	if cfg.Name == "codex" {
		codexHome := filepath.Join(work, ".codex")
		if err = os.Mkdir(codexHome, 0700); err != nil {
			return nil, Usage{}, errors.New("cannot prepare isolated Codex login")
		}
		if err = stageCodexAuth(filepath.Join(home, ".codex", "auth.json"), filepath.Join(codexHome, "auth.json")); err != nil {
			return nil, Usage{}, err
		}
		env = append(env, "CODEX_HOME="+codexHome)
		schemaPath := filepath.Join(work, "schema.json")
		if err = os.WriteFile(schemaPath, []byte(schema), 0600); err != nil {
			return nil, Usage{}, errors.New("cannot prepare CLI output schema")
		}
		instructionsPath := filepath.Join(work, "instructions.txt")
		if err = os.WriteFile(instructionsPath, []byte(system), 0600); err != nil {
			return nil, Usage{}, errors.New("cannot prepare CLI instructions")
		}
		args = []string{"exec", "--ignore-user-config", "--ignore-rules", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", "-c", "project_root_markers=[]", "-c", "features.shell_tool=false", "-c", "features.apply_patch_freeform=false", "-c", "features.apps=false", "-c", "features.plugins=false", "-c", "features.remote_plugin=false", "-c", "features.hooks=false", "-c", "web_search=\"disabled\"", "-c", "model_reasoning_effort=\"low\"", "-c", "model_instructions_file=" + strconv.Quote(instructionsPath), "--output-schema", schemaPath, "--output-last-message", resultPath, "--json", "--model", cfg.Model, "-"}
	} else {
		if err = stageHostAGYAuth(ctx, work); err != nil {
			return nil, Usage{}, err
		}
		settings := map[string]any{"toolPermission": "strict", "agentMode": "plan", "allowNonWorkspaceAccess": false, "disableSlashCommands": true, "permissions": map[string]any{"deny": []string{"command(*)", "read_file(*)", "write_file(*)", "read_url(*)", "execute_url(*)", "mcp(*)"}}, "historySize": 0}
		data, _ := json.Marshal(settings)
		settingsPath := filepath.Join(work, "settings.json")
		if err = os.WriteFile(settingsPath, data, 0600); err != nil {
			return nil, Usage{}, errors.New("cannot prepare Gemini CLI policy")
		}
		args = []string{"--input-format", "stream-json", "--output-format", "stream-json", "--mode", "plan", "--disable-slash-commands", "--settings", settingsPath, "--json-schema", schema, "--model", cfg.Model, "--effort", "low"}
		env = append(env, "GEMINI_CLI_HOME="+work, "GEMINI_TELEMETRY_ENABLED=false", "OTEL_SDK_DISABLED=true", "OTEL_NODE_RESOURCE_DETECTORS=none")
	}
	proxyURL, proxyAddress, closeProxy, err := startCLIProxy(ctx, cfg.Name)
	if err != nil {
		if ctx.Err() != nil {
			return nil, Usage{}, errors.New("native CLI review timed out or was canceled")
		}
		if err.Error() == "loopback bind denied" {
			return nil, Usage{}, errors.New("local provider proxy unavailable; sandbox policy does not permit the required loopback listener")
		}
		return nil, Usage{}, errors.New("local provider proxy could not start")
	}
	defer closeProxy()
	env = append(env, "HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL, "HTTP_PROXY="+proxyURL, "http_proxy="+proxyURL)
	profile, err := nativeSandboxProfile(work, binary, proxyAddress, cfg.Name, cfg.AllowAGYBind, cfg.AllowAGYLoopback)
	if err != nil {
		return nil, Usage{}, err
	}
	profilePath := filepath.Join(work, "sandbox.sb")
	if err = os.WriteFile(profilePath, []byte(profile), 0600); err != nil {
		return nil, Usage{}, errors.New("cannot prepare macOS CLI sandbox")
	}
	commandArgs := append([]string{"-f", profilePath, binary}, args...)
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", commandArgs...)
	cmd.Dir = project
	cmd.Env = env
	var stdin io.Reader
	if cfg.Name == "codex" {
		stdin = strings.NewReader(prompt)
	} else {
		message := map[string]any{"event": "user", "message": map[string]string{"content": system + "\n" + prompt}}
		line, marshalErr := json.Marshal(message)
		if marshalErr != nil {
			return nil, Usage{}, errors.New("cannot encode Gemini input")
		}
		stdin = bytes.NewReader(append(line, '\n'))
	}
	cmd.Stdin = stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	var stdout, diagnostic cliBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &diagnostic
	if err = cmd.Start(); err != nil {
		return nil, Usage{}, errors.New("native CLI could not start inside the OS sandbox")
	}
	if cfg.onRequest != nil {
		cfg.onRequest()
	}
	pid := cmd.Process.Pid
	err = cmd.Wait()
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	if stdout.exceeded || diagnostic.exceeded {
		return nil, Usage{}, errors.New("native CLI output exceeds limit")
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, Usage{}, errors.New("native CLI review timed out or was canceled")
		}
		if message := classifyCLIStderr(cfg.Name, diagnostic.String()); message != "" {
			return nil, Usage{}, errors.New(message)
		}
		code := "unknown"
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = strconv.Itoa(exitErr.ExitCode())
		}
		return nil, Usage{}, fmt.Errorf("%s failed (exit %s)", nativeCLIProduct(cfg.Name), code)
	}
	if cfg.Name == "codex" {
		usage, parseErr := decodeCodexCLIEvents(stdout.Bytes())
		if parseErr != nil {
			return nil, usage, parseErr
		}
		output, readErr := readCLIResult(resultPath)
		if readErr != nil {
			return nil, Usage{}, readErr
		}
		return output, usage, nil
	}
	return decodeAGYStream(stdout.Bytes(), cfg.Model)
}

func nativeCLIBinary(provider, explicit, home string) (string, error) {
	name := "agy"
	if provider == "codex" {
		name = "codex"
	}
	candidates := []string{filepath.Join(home, ".local", "bin", name), "/opt/homebrew/bin/" + name, "/usr/local/bin/" + name}
	if provider == "codex" {
		candidates = append(candidates, "/Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex")
	}
	if explicit != "" {
		return resolveExecutable(explicit)
	}
	if p, err := exec.LookPath(name); err == nil {
		if resolved, e := resolveExecutable(p); e == nil {
			return resolved, nil
		}
	}
	for _, p := range candidates {
		if resolved, e := resolveExecutable(p); e == nil {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("%s executable not found", nativeCLIProduct(provider))
}

func nativeCLIProduct(provider string) string {
	if provider == "gemini" {
		return "Antigravity CLI (agy)"
	}
	return "Codex CLI"
}

func resolveExecutable(path string) (string, error) {
	p, err := filepath.Abs(path)
	if err != nil {
		return "", errors.New("invalid native CLI path")
	}
	p, err = filepath.EvalSymlinks(p)
	if err != nil {
		return "", errors.New("native CLI executable not found")
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 {
		return "", errors.New("invalid native CLI executable")
	}
	return p, nil
}

func stageCodexAuth(from, to string) error {
	fd, err := syscall.Open(from, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("Codex login unavailable; sign in with Codex first")
	}
	f := os.NewFile(uintptr(fd), from)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 64*1024 {
		return errors.New("unsafe Codex login file")
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) || stat.Nlink != 1 {
		return errors.New("unsafe Codex login file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 64*1024+1))
	if err != nil || len(data) > 64*1024 || !json.Valid(data) {
		return errors.New("invalid Codex login file")
	}
	if err = os.WriteFile(to, data, 0600); err != nil {
		return errors.New("cannot stage Codex login")
	}
	return nil
}

func nativeSandboxProfile(work, executable, proxyAddress, provider string, allowAGYBind, allowAGYLoopback bool) (string, error) {
	_, port, err := net.SplitHostPort(proxyAddress)
	if err != nil || port == "" {
		return "", errors.New("invalid local proxy endpoint")
	}
	if !filepath.IsAbs(work) || !filepath.IsAbs(executable) {
		return "", errors.New("invalid sandbox path")
	}
	if (allowAGYBind || allowAGYLoopback) && provider != "gemini" {
		return "", errors.New("bind permission is only available for Antigravity CLI (agy)")
	}
	q := strconv.Quote
	profile := `(version 1)
(deny default)
(allow process-fork)
(allow process-info*)
(allow signal (target self))
(allow sysctl-read)
(allow system-info)
(allow file-read-metadata)
(allow file-read* (literal "/") (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/usr/libexec") (subpath "/Library/Apple") (subpath "/private/preboot") (literal "/private/etc/hosts") (subpath "/private/etc/ssl") (subpath "/private/var/db/timezone") (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom"))
(allow file-read* file-write* (literal "/dev/dtracehelper"))
(allow file-ioctl (literal "/dev/dtracehelper"))
(allow ipc-posix-shm-read-data (ipc-posix-name "apple.cfprefs.daemonv1") (ipc-posix-name "apple.shm.notification_center"))
(allow mach-lookup)
(allow file-read* file-write* (subpath ` + q(work) + `))
(allow file-read* (literal ` + q(executable) + `))
(allow process-exec* (literal ` + q(executable) + `))
(allow network-outbound (remote tcp "localhost:` + port + `"))
`
	if allowAGYBind || allowAGYLoopback {
		// Explicit user opt-in: macOS cannot reliably scope bind to localhost or port zero.
		profile += "(allow network-bind)\n"
	}
	if allowAGYLoopback {
		// Listener creation is allowed; accept/connect filtering limits application traffic to loopback.
		profile += "(allow network-inbound (local ip \"localhost:*\"))\n(allow network-outbound (remote ip \"localhost:*\"))\n"
	}
	profile += fmt.Sprintf("(allow ipc-posix-shm-read-data (ipc-posix-name %s))\n", q(fmt.Sprintf("apple.cfprefs.%dv1", os.Getuid())))
	if provider == "codex" {
		if root := codexVersionRoot(executable); root != "" {
			profile += fmt.Sprintf("(allow file-read* (subpath %s))\n", q(root))
		}
	}
	if provider == "codex" {
		for _, file := range codexPackageFiles(executable) {
			profile += fmt.Sprintf("(allow file-read* (literal %s))\n", q(file))
		}
	}
	return profile, nil
}

func codexVersionRoot(executable string) string {
	parts := strings.Split(filepath.Clean(executable), string(filepath.Separator))
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "Caskroom" && parts[i+1] == "codex" {
			return filepath.Join(append([]string{string(filepath.Separator)}, parts[1:i+3]...)...)
		}
	}
	return ""
}
func codexPackageFiles(executable string) []string {
	if filepath.Base(filepath.Dir(executable)) != "MacOS" {
		return nil
	}
	contents := filepath.Dir(filepath.Dir(executable))
	candidate := filepath.Join(contents, "Resources", "codex-package.json")
	if st, err := os.Lstat(candidate); err == nil && st.Mode().IsRegular() {
		return []string{candidate}
	}
	return nil
}

func readCLIResult(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > cliOutputLimit {
		return nil, errors.New("Codex CLI returned no valid structured result")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot read Codex CLI result")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, cliOutputLimit+1))
	if err != nil || len(data) == 0 || len(data) > cliOutputLimit || !json.Valid(data) {
		return nil, errors.New("Codex CLI returned invalid structured output")
	}
	return data, nil
}

func decodeCodexCLIEvents(data []byte) (Usage, error) {
	if len(data) == 0 || len(data) > cliOutputLimit {
		return Usage{}, errors.New("invalid Codex CLI event stream")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), cliOutputLimit)
	var usage Usage
	completed := 0
	var rejection error
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event struct {
			Type  string          `json:"type"`
			Usage json.RawMessage `json:"usage"`
			Item  struct {
				Type string `json:"type"`
			} `json:"item"`
		}
		if json.Unmarshal(line, &event) != nil {
			return usage, errors.New("invalid Codex CLI event")
		}
		switch event.Type {
		case "thread.started", "turn.started", "item.started", "item.updated", "item.completed", "turn.completed":
		default:
			if rejection == nil {
				rejection = errors.New("Codex CLI emitted an unsupported event")
			}
		}
		if event.Type == "turn.failed" || event.Type == "error" {
			if rejection == nil {
				rejection = errors.New("Codex CLI turn failed")
			}
		}
		if strings.HasPrefix(event.Type, "item.") && event.Item.Type != "" && event.Item.Type != "reasoning" && event.Item.Type != "agent_message" && event.Item.Type != "assistant_message" {
			if rejection == nil {
				rejection = errors.New("Codex CLI attempted a tool or unsupported action")
			}
		}
		if strings.Contains(event.Type, "tool") || strings.Contains(event.Type, "agent") && event.Type != "agent_message" {
			if rejection == nil {
				rejection = errors.New("Codex CLI attempted a tool or subagent")
			}
		}
		if event.Type == "turn.completed" {
			completed++
			if completed != 1 {
				return Usage{}, errors.New("Codex CLI did not complete exactly one turn")
			}
			var u struct {
				Input        *int `json:"input_tokens"`
				Output       *int `json:"output_tokens"`
				Total        *int `json:"total_tokens"`
				Cached       *int `json:"cached_input_tokens"`
				Reasoning    *int `json:"reasoning_tokens"`
				InputDetails struct {
					Cached *int `json:"cached_tokens"`
				} `json:"input_tokens_details"`
				OutputDetails struct {
					Reasoning *int `json:"reasoning_tokens"`
				} `json:"output_tokens_details"`
			}
			if len(event.Usage) == 0 || json.Unmarshal(event.Usage, &u) != nil || u.Input == nil || u.Output == nil {
				return Usage{}, errors.New("Codex CLI returned invalid usage")
			}
			usage = Usage{InputTokens: *u.Input, OutputTokens: *u.Output}
			if u.Total != nil {
				usage.TotalTokens = *u.Total
			}
			if u.Cached != nil {
				usage.CachedInputTokens = *u.Cached
			}
			if usage.CachedInputTokens == 0 && u.InputDetails.Cached != nil {
				usage.CachedInputTokens = *u.InputDetails.Cached
			}
			if u.Reasoning != nil {
				usage.ReasoningTokens = *u.Reasoning
			}
			if usage.ReasoningTokens == 0 && u.OutputDetails.Reasoning != nil {
				usage.ReasoningTokens = *u.OutputDetails.Reasoning
			}
			if usage.TotalTokens == 0 {
				usage.TotalTokens = usage.InputTokens + usage.OutputTokens
			}
			if err := validateCLIUsage(usage); err != nil {
				return Usage{}, err
			}
		}
	}
	if scanner.Err() != nil {
		return usage, errors.New("Codex CLI event stream exceeds limit")
	}
	if completed != 1 {
		return Usage{}, errors.New("Codex CLI did not complete exactly one turn")
	}
	if rejection != nil {
		return usage, rejection
	}
	return usage, nil
}

func classifyCLIStderr(provider, diagnostic string) string {
	text := strings.ToLower(diagnostic)
	denied := strings.Contains(text, "eperm") || strings.Contains(text, "eacces") || strings.Contains(text, "operation not permitted") || strings.Contains(text, "permission denied")
	listener := strings.Contains(text, "listen") || strings.Contains(text, "listener") || strings.Contains(text, "bind")
	if provider == "gemini" && denied && listener {
		if strings.Contains(text, ": listen:") {
			return "Antigravity CLI (agy) requires local listening permission; --allow-agy-bind permits socket allocation only and inbound connections remain denied"
		}
		return "Antigravity CLI (agy) tried to open a network listener, which the existing OS sandbox blocks"
	}
	return ""
}

func decodeAGYStream(data []byte, model string) ([]byte, Usage, error) {
	if len(data) == 0 || len(data) > cliOutputLimit {
		return nil, Usage{}, errors.New("invalid AGY event stream")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), cliOutputLimit)
	initSeen, resultSeen := false, false
	var output json.RawMessage
	var usage Usage
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var event struct {
			Event string `json:"event"`
			Init  struct {
				Permission string `json:"permission_mode"`
				Model      string `json:"model"`
			} `json:"init"`
			Step struct {
				Type     string          `json:"step_type"`
				ToolName string          `json:"tool_name"`
				Subagent json.RawMessage `json:"subagent_info"`
			} `json:"step_update"`
			Result struct {
				Status string          `json:"status"`
				Output json.RawMessage `json:"structured_output"`
				Usage  json.RawMessage `json:"usage"`
			} `json:"result"`
		}
		if json.Unmarshal(line, &event) != nil {
			return nil, Usage{}, errors.New("invalid AGY event")
		}
		switch event.Event {
		case "init":
			if initSeen || resultSeen || event.Init.Permission != "strict" || event.Init.Model != model {
				return nil, Usage{}, errors.New("AGY session policy or model mismatch")
			}
			initSeen = true
		case "step_update":
			if !initSeen || resultSeen || event.Step.ToolName != "" || len(event.Step.Subagent) > 0 && string(event.Step.Subagent) != "null" {
				return nil, Usage{}, errors.New("AGY attempted a tool or subagent")
			}
			switch event.Step.Type {
			case "user_input", "agent_response", "checkpoint", "finish":
			default:
				return nil, Usage{}, errors.New("AGY emitted an unsupported step")
			}
		case "result":
			if !initSeen || resultSeen || event.Result.Status != "SUCCESS" || len(event.Result.Output) == 0 || !json.Valid(event.Result.Output) || len(event.Result.Usage) == 0 {
				return nil, Usage{}, errors.New("AGY returned no successful structured result")
			}
			var u struct {
				Input    *int `json:"input_tokens"`
				Output   *int `json:"output_tokens"`
				Thinking int  `json:"thinking_tokens"`
				Cached   int  `json:"cache_read_tokens"`
				Total    int  `json:"total_tokens"`
			}
			if json.Unmarshal(event.Result.Usage, &u) != nil || u.Input == nil || u.Output == nil {
				return nil, Usage{}, errors.New("AGY returned invalid usage")
			}
			resultSeen = true
			output = append([]byte(nil), event.Result.Output...)
			usage = Usage{InputTokens: *u.Input, OutputTokens: *u.Output, ReasoningTokens: u.Thinking, CachedInputTokens: u.Cached, TotalTokens: u.Total}
		default:
			return nil, Usage{}, errors.New("AGY emitted an unsupported event")
		}
	}
	if scanner.Err() != nil {
		return nil, Usage{}, errors.New("AGY event stream exceeds limit")
	}
	if !initSeen || !resultSeen {
		return nil, Usage{}, errors.New("AGY stream ended without a result")
	}
	if err := validateCLIUsage(usage); err != nil {
		return nil, Usage{}, err
	}
	return output, usage, nil
}

func validateCLIUsage(u Usage) error {
	if u.InputTokens < 0 || u.OutputTokens < 0 || u.ReasoningTokens < 0 || u.CachedInputTokens < 0 || u.TotalTokens < 0 || u.CachedInputTokens > u.InputTokens || u.ReasoningTokens > u.OutputTokens {
		return errors.New("invalid native CLI usage metadata")
	}
	return nil
}

// startCLIProxy is a loopback-only CONNECT proxy; it never terminates TLS.
func startCLIProxy(ctx context.Context, provider string) (string, string, func(), error) {
	if _, ok := cliTargets[provider]; !ok {
		return "", "", nil, errors.New("unsupported proxy provider")
	}
	if ctx.Err() != nil {
		return "", "", nil, errors.New("proxy context ended")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, errors.New("loopback bind denied")
	}
	var random [32]byte
	if _, err = rand.Read(random[:]); err != nil {
		ln.Close()
		return "", "", nil, errors.New("proxy credential setup failed")
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	pctx, cancel := context.WithTimeout(ctx, cliMaxLifetime)
	p := &nativeProxy{ctx: pctx, cancel: cancel, provider: provider, user: "vemi", token: token, conns: map[net.Conn]bool{}}
	p.server = &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = p.server.Serve(ln) }()
	go func() { <-pctx.Done(); p.close() }()
	address := ln.Addr().String()
	_, port, _ := net.SplitHostPort(address)
	u := &url.URL{Scheme: "http", User: url.UserPassword(p.user, token), Host: net.JoinHostPort("127.0.0.1", port)}
	return u.String(), address, p.close, nil
}

type nativeProxy struct {
	ctx                   context.Context
	cancel                context.CancelFunc
	provider, user, token string
	server                *http.Server
	mu                    sync.Mutex
	closed                bool
	conns                 map[net.Conn]bool
	once                  sync.Once
}

func (p *nativeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := proxyCredentials(r.Header.Get("Proxy-Authorization"))
	if !ok || !secureEqual(user, p.user) || !secureEqual(pass, p.token) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="vemi"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect || r.URL == nil || r.URL.Path != "" || r.RequestURI != r.Host {
		http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != "443" || net.ParseIP(host) != nil || !cliTargets[p.provider][strings.ToLower(host)] {
		http.Error(w, "destination denied", http.StatusForbidden)
		return
	}
	upstream, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(p.ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "CONNECT unavailable", http.StatusInternalServerError)
		return
	}
	client, rw, err := hijacker.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if !p.register(client, upstream) {
		client.Close()
		upstream.Close()
		return
	}
	if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err == nil {
		err = rw.Flush()
	}
	if err != nil {
		p.unregister(client, upstream)
		client.Close()
		upstream.Close()
		return
	}
	go p.tunnel(client, upstream, rw.Reader)
}
func (p *nativeProxy) register(cs ...net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil {
		return false
	}
	for _, c := range cs {
		p.conns[c] = true
	}
	return true
}
func (p *nativeProxy) unregister(cs ...net.Conn) {
	p.mu.Lock()
	for _, c := range cs {
		delete(p.conns, c)
	}
	p.mu.Unlock()
}
func (p *nativeProxy) tunnel(client, upstream net.Conn, reader io.Reader) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, reader); done <- struct{}{} }()
	go func() { io.Copy(client, upstream); done <- struct{}{} }()
	select {
	case <-done:
	case <-p.ctx.Done():
	}
	p.unregister(client, upstream)
	client.Close()
	upstream.Close()
}
func (p *nativeProxy) close() {
	p.once.Do(func() {
		p.cancel()
		p.server.Close()
		p.mu.Lock()
		p.closed = true
		cs := make([]net.Conn, 0, len(p.conns))
		for c := range p.conns {
			cs = append(cs, c)
		}
		p.mu.Unlock()
		for _, c := range cs {
			c.Close()
		}
	})
}
func proxyCredentials(h string) (string, string, bool) {
	if len(h) < 6 || !strings.EqualFold(h[:6], "Basic ") {
		return "", "", false
	}
	b, e := base64.StdEncoding.DecodeString(h[6:])
	if e != nil {
		return "", "", false
	}
	i := bytes.IndexByte(b, ':')
	if i < 0 {
		return "", "", false
	}
	return string(b[:i]), string(b[i+1:]), true
}
func secureEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
