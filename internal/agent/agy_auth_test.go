package agent

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fictionalAGYKeyringValue(t *testing.T) []byte {
	t.Helper()
	const envelope = `{"token":{"access_token":"fictional-access-token","refresh_token":"fictional-refresh-token"},"metadata":{"provider":"test"}}`
	return []byte("go-keyring-base64:" + base64.StdEncoding.EncodeToString([]byte(envelope)))
}

func TestDecodeAGYKeyringValue(t *testing.T) {
	got, err := decodeAGYKeyringValue(fictionalAGYKeyringValue(t))
	if err != nil {
		t.Fatal("fictional valid keyring value rejected")
	}
	var parsed map[string]any
	if err := json.Unmarshal(got, &parsed); err != nil {
		t.Fatal("decoded envelope is not intact JSON")
	}
	if parsed["metadata"] == nil {
		t.Fatal("valid envelope metadata was not preserved")
	}
}

func TestDecodeAGYKeyringValueRejectsInvalidInputs(t *testing.T) {
	for name, value := range map[string][]byte{
		"empty":         nil,
		"oversized":     make([]byte, agyKeychainOutputLimit+1),
		"bad base64":    []byte("%%%"),
		"bad json":      []byte(base64.StdEncoding.EncodeToString([]byte("not json"))),
		"missing token": []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":{"access_token":"a"}}`))),
		"empty tokens":  []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":{"access_token":"","refresh_token":"r"}}`))),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeAGYKeyringValue(value); err == nil {
				t.Fatal("invalid keyring value accepted")
			}
		})
	}
	secret := "fictional-secret-sentinel"
	badJSON := []byte(base64.StdEncoding.EncodeToString([]byte(`{"token":{"access_token":"` + secret + `"`)))
	_, err := decodeAGYKeyringValue(badJSON)
	if err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), string(badJSON)) {
		t.Fatal("malformed credential error exposed input")
	}
}

func TestBoundedAGYKeychainBuffer(t *testing.T) {
	var b boundedAGYKeychainBuffer
	if n, err := b.Write(make([]byte, agyKeychainOutputLimit)); err != nil || n != agyKeychainOutputLimit {
		t.Fatal("buffer rejected exact limit")
	}
	if n, err := b.Write([]byte("x")); err == nil || n != 0 || !b.exceeded || len(b.Bytes()) != agyKeychainOutputLimit {
		t.Fatal("buffer failed to reject output over limit")
	}
}

func TestStageAGYAuthWritesTwoPrivateCopies(t *testing.T) {
	home := t.TempDir()
	value := fictionalAGYKeyringValue(t)
	if err := stageAGYAuthValue(home, value); err != nil {
		t.Fatal("valid auth staging failed")
	}
	paths := []string{
		filepath.Join(home, ".gemini", "jetski-standalone-oauth-token"),
		filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token"),
	}
	var first []byte
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal("staged token file missing")
		}
		if string(data) != `{"token":{"access_token":"fictional-access-token","refresh_token":"fictional-refresh-token"},"metadata":{"provider":"test"}}` {
			t.Fatal("staged envelope was not preserved intact")
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("staged token file permissions are not 0600")
		}
		if i == 0 {
			first = data
		} else if string(first) != string(data) {
			t.Fatal("staged token copies differ")
		}
	}
	for _, dir := range []string{filepath.Dir(paths[0]), filepath.Dir(paths[1])} {
		info, err := os.Stat(dir)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatal("staged token directory permissions are not 0700")
		}
	}
}

func TestStageAGYAuthRejectsInvalidValueWithoutWriting(t *testing.T) {
	home := t.TempDir()
	if err := stageAGYAuthValue(home, []byte("not a credential")); err == nil {
		t.Fatal("invalid keyring value accepted")
	}
	if _, err := os.Stat(filepath.Join(home, ".gemini")); !os.IsNotExist(err) {
		t.Fatal("invalid credential created staging files")
	}
}
