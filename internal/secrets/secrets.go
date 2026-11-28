// Package secrets runs the repository's local secret scanning policy.
package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const minVersion = "8.30.0"

var versionPattern = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)\s*$`)

// FindScanner locates gitleaks on PATH, then in the trusted shared workspace guard.
func FindScanner() (string, error) {
	if p, err := exec.LookPath("gitleaks"); err == nil {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	p := filepath.Join(home, "workspace", ".git-guard", "bin", "gitleaks")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p, nil
	}
	return "", errors.New("gitleaks not found")
}

func checkVersion(ctx context.Context, scanner string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, scanner, "version")
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err != nil {
		return errors.New("gitleaks version check failed")
	}
	m := versionPattern.FindStringSubmatch(string(out))
	if m == nil {
		return errors.New("invalid gitleaks version")
	}
	got := make([]int, 3)
	for i := range got {
		got[i], _ = strconv.Atoi(m[i+1])
	}
	want := []int{8, 30, 0}
	for i := range got {
		if got[i] > want[i] {
			return nil
		}
		if got[i] < want[i] {
			return errors.New("gitleaks version is too old")
		}
	}
	return nil
}

// ScanSnapshot scans every string value in JSON using gitleaks' default rules.
func ScanSnapshot(ctx context.Context, scanner string, snapshotJSON []byte) error {
	if err := checkVersion(ctx, scanner); err != nil {
		return err
	}
	if len(snapshotJSON) > 16<<20 {
		return errors.New("snapshot exceeds size limit")
	}
	dec := json.NewDecoder(bytes.NewReader(snapshotJSON))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return errors.New("invalid snapshot")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("invalid snapshot")
	}
	stringsFound := make([]string, 0)
	totalBytes := 0
	var collect func(any, int) error
	collect = func(v any, depth int) error {
		if depth > 16 {
			return errors.New("snapshot nesting exceeds limit")
		}
		switch x := v.(type) {
		case string:
			if len(stringsFound) >= 1000 {
				return errors.New("snapshot string count exceeds limit")
			}
			totalBytes += len(x)
			if totalBytes > 8<<20 {
				return errors.New("snapshot strings exceed size limit")
			}
			stringsFound = append(stringsFound, x)
		case []any:
			for _, child := range x {
				if err := collect(child, depth+1); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, child := range x {
				if err := collect(child, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := collect(value, 0); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "vemi-snapshot-")
	if err != nil {
		return errors.New("snapshot setup failed")
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0700); err != nil {
		return errors.New("snapshot setup failed")
	}
	if err := os.WriteFile(filepath.Join(tmp, "rules.toml"), []byte("[extend]\nuseDefault = true\n"), 0600); err != nil {
		return errors.New("snapshot setup failed")
	}
	if err := os.WriteFile(filepath.Join(tmp, "empty.ignore"), nil, 0600); err != nil {
		return errors.New("snapshot setup failed")
	}
	contentRoot := filepath.Join(tmp, "files")
	if err := os.Mkdir(contentRoot, 0700); err != nil {
		return errors.New("snapshot setup failed")
	}
	for i, content := range stringsFound {
		if content == "" {
			continue
		}
		name := filepath.Join(contentRoot, fmt.Sprintf("id-%d.txt", i+1))
		if err := os.WriteFile(name, []byte(content), 0600); err != nil {
			return errors.New("snapshot setup failed")
		}
	}
	return runScanner(ctx, scanner, "dir", "--config", filepath.Join(tmp, "rules.toml"), "--gitleaks-ignore-path", filepath.Join(tmp, "empty.ignore"), contentRoot)
}

func safeRelative(name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || filepath.VolumeName(name) != "" || strings.ContainsRune(name, 0) {
		return "", errors.New("invalid path")
	}
	if runtime.GOOS == "windows" {
		name = strings.ReplaceAll(name, `\`, `/`)
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("path escapes root")
	}
	return clean, nil
}

func runScanner(ctx context.Context, scanner, mode string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 190*time.Second)
	defer cancel()
	allArgs := []string{mode, "--redact=100", "--no-banner", "--ignore-gitleaks-allow", "--max-archive-depth=1", "--max-decode-depth=2", "--timeout=180"}
	allArgs = append(allArgs, args...)
	cmd := exec.CommandContext(ctx, scanner, allArgs...)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return errors.New("secret scan failed")
	}
	return nil
}

func git(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Stderr = io.Discard
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("git repository inspection failed")
	}
	return out, nil
}

// ScanRepository scans all reachable history, the index, and tracked/unignored working files.
func ScanRepository(ctx context.Context) error {
	scanner, err := FindScanner()
	if err != nil {
		return errors.New("gitleaks not found")
	}
	if err := checkVersion(ctx, scanner); err != nil {
		return err
	}
	rootBytes, err := git(ctx, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	root := strings.TrimSuffix(string(rootBytes), "\n")
	shallow, err := git(ctx, "-C", root, "rev-parse", "--is-shallow-repository")
	if err != nil || strings.TrimSpace(string(shallow)) != "false" {
		return errors.New("full Git history is required")
	}
	policy, err := os.MkdirTemp("", "vemi-policy-")
	if err != nil {
		return errors.New("scan setup failed")
	}
	defer os.RemoveAll(policy)
	_ = os.Chmod(policy, 0700)
	rules := filepath.Join(policy, "rules.toml")
	ignore := filepath.Join(policy, "empty.ignore")
	if err := os.WriteFile(rules, []byte("[extend]\nuseDefault = true\n"), 0600); err != nil {
		return errors.New("scan setup failed")
	}
	if err := os.WriteFile(ignore, nil, 0600); err != nil {
		return errors.New("scan setup failed")
	}
	ctxRoot, cancel := context.WithTimeout(ctx, 190*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctxRoot, scanner, "git", "--redact=100", "--no-banner", "--ignore-gitleaks-allow", "--config", rules, "--gitleaks-ignore-path", ignore, "--log-opts=--all --reflog --full-history -m", "--max-archive-depth=1", "--max-decode-depth=2", "--timeout=180")
	cmd.Dir = root
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Run(); err != nil {
		return errors.New("secret scan failed")
	}
	stageCtx, stageCancel := context.WithTimeout(ctx, 190*time.Second)
	stageCmd := exec.CommandContext(stageCtx, scanner, "git", "--redact=100", "--no-banner", "--ignore-gitleaks-allow", "--config", rules, "--gitleaks-ignore-path", ignore, "--staged", "--max-archive-depth=1", "--max-decode-depth=2", "--timeout=180")
	stageCmd.Dir = root
	stageCmd.Stdout, stageCmd.Stderr = io.Discard, io.Discard
	stageErr := stageCmd.Run()
	stageCancel()
	if stageErr != nil {
		return errors.New("secret scan failed")
	}
	listing, err := git(ctx, "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return err
	}
	files, err := os.MkdirTemp("", "vemi-files-")
	if err != nil {
		return errors.New("snapshot setup failed")
	}
	defer os.RemoveAll(files)
	_ = os.Chmod(files, 0700)
	seen := map[string]bool{}
	for _, raw := range bytes.Split(listing, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		name := string(raw)
		if seen[name] {
			continue
		}
		seen[name] = true
		rel, err := safeRelative(name)
		if err != nil {
			return errors.New("unsafe repository path")
		}
		path := filepath.Join(root, rel)
		if err := rejectSymlinkParents(root, rel); err != nil {
			return errors.New("unsafe repository path")
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.New("repository file inspection failed")
		}
		dst := filepath.Join(files, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return errors.New("snapshot setup failed")
		}
		var data []byte
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return errors.New("repository file inspection failed")
			}
			data = []byte(target)
		} else if info.Mode().IsRegular() {
			data, err = os.ReadFile(path)
			if err != nil {
				return errors.New("repository file inspection failed")
			}
		} else {
			return errors.New("unsupported repository file type")
		}
		if err := os.WriteFile(dst, data, 0600); err != nil {
			return errors.New("snapshot setup failed")
		}
	}
	return runScanner(ctx, scanner, "dir", "--config", rules, "--gitleaks-ignore-path", ignore, files)
}

func rejectSymlinkParents(root, rel string) error {
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	cur := root
	for _, part := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink parent")
		}
	}
	return nil
}
