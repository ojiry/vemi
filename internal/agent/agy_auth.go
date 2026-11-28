package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	agyKeychainOutputLimit = 64 * 1024
	agyKeychainTimeout     = 10 * time.Second
)

var (
	errAGYKeychainUnavailable = errors.New("cannot read Antigravity login")
	errAGYAuthInvalid         = errors.New("Antigravity login data is invalid")
	errAGYAuthStage           = errors.New("cannot prepare isolated Antigravity login")
)

type agyOAuthEnvelope struct {
	Token struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	} `json:"token"`
}

// decodeAGYKeyringValue decodes the native keyring's base64 JSON envelope.
func decodeAGYKeyringValue(value []byte) ([]byte, error) {
	value = []byte(strings.TrimSpace(string(value)))
	if len(value) == 0 || len(value) > agyKeychainOutputLimit {
		return nil, errAGYAuthInvalid
	}
	if strings.HasPrefix(string(value), "go-keyring-base64:") {
		value = []byte(strings.TrimPrefix(string(value), "go-keyring-base64:"))
	}
	if len(value) > 0 && value[0] == '{' {
		var envelope agyOAuthEnvelope
		if err := json.Unmarshal(value, &envelope); err != nil || envelope.Token.AccessToken == "" || envelope.Token.RefreshToken == "" {
			return nil, errAGYAuthInvalid
		}
		return value, nil
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(value)))
	n, err := base64.StdEncoding.Decode(decoded, value)
	if err != nil {
		return nil, errAGYAuthInvalid
	}
	decoded = decoded[:n]
	var envelope agyOAuthEnvelope
	if err := json.Unmarshal(decoded, &envelope); err != nil || envelope.Token.AccessToken == "" || envelope.Token.RefreshToken == "" {
		return nil, errAGYAuthInvalid
	}
	return decoded, nil
}

// stageAGYAuthValue validates and stages credentials without reading the host keychain.
func stageAGYAuthValue(home string, keyringValue []byte) error {
	payload, err := decodeAGYKeyringValue(keyringValue)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(home) {
		return errAGYAuthStage
	}
	for _, relative := range []string{filepath.Join(".gemini", "jetski-standalone-oauth-token"), filepath.Join(".gemini", "antigravity-cli", "antigravity-oauth-token")} {
		path := filepath.Join(home, relative)
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0700); err != nil {
			return errAGYAuthStage
		}
		if err := os.Chmod(dir, 0700); err != nil {
			return errAGYAuthStage
		}
		if err := os.WriteFile(path, payload, 0600); err != nil {
			return errAGYAuthStage
		}
		if err := os.Chmod(path, 0600); err != nil {
			return errAGYAuthStage
		}
	}
	return nil
}

// stageHostAGYAuth reads the existing native credential only on the host and
// writes validated credentials into the isolated CLI home.
func stageHostAGYAuth(parent context.Context, home string) error {
	ctx, cancel := context.WithTimeout(parent, agyKeychainTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", "gemini", "-a", "antigravity", "-w")
	cmd.Stderr = io.Discard
	var stdout boundedAGYKeychainBuffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil || stdout.exceeded || ctx.Err() != nil {
		return errAGYKeychainUnavailable
	}
	return stageAGYAuthValue(home, stdout.Bytes())
}

type boundedAGYKeychainBuffer struct {
	data     []byte
	exceeded bool
}

func (b *boundedAGYKeychainBuffer) Write(p []byte) (int, error) {
	if len(b.data)+len(p) > agyKeychainOutputLimit {
		b.exceeded = true
		return 0, errors.New("output limit")
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *boundedAGYKeychainBuffer) Bytes() []byte { return b.data }
