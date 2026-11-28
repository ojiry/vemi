package secrets

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("VEMI_SCANNER_HELPER") != "1" {
		return
	}
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "version" {
		_, _ = os.Stdout.WriteString(os.Getenv("VEMI_SCANNER_VERSION"))
		os.Exit(0)
	}
	if capture := os.Getenv("VEMI_SCANNER_CAPTURE"); capture != "" {
		var root string
		for _, arg := range args {
			if st, err := os.Stat(arg); err == nil && st.IsDir() {
				root = arg
			}
		}
		contents := map[string]string{}
		if root != "" {
			_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
				if err != nil || entry.IsDir() {
					return nil
				}
				data, readErr := os.ReadFile(path)
				if readErr == nil {
					rel, _ := filepath.Rel(root, path)
					contents[rel] = string(data)
				}
				return nil
			})
		}
		data, _ := json.Marshal(contents)
		_ = os.WriteFile(capture, data, 0600)
	}
	// Emit a fake finding to ensure scanner output never leaks through the API.
	_, _ = os.Stderr.WriteString("FAKE_SECRET_VALUE")
	if os.Getenv("VEMI_SCANNER_FAIL") == "1" {
		os.Exit(1)
	}
	os.Exit(0)
}

func helperScanner(t *testing.T, version string, fail bool) string {
	t.Helper()
	if err := os.Setenv("VEMI_SCANNER_HELPER", "1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Setenv("VEMI_SCANNER_VERSION", version); err != nil {
		t.Fatal(err)
	}
	if fail {
		_ = os.Setenv("VEMI_SCANNER_FAIL", "1")
	} else {
		_ = os.Unsetenv("VEMI_SCANNER_FAIL")
	}
	return os.Args[0]
}

func TestCheckVersionRejectsOldAndAcceptsMinimum(t *testing.T) {
	good := helperScanner(t, "8.30.0\n", false)
	if err := checkVersion(context.Background(), good); err != nil {
		t.Fatalf("minimum version rejected: %v", err)
	}
	old := helperScanner(t, "8.29.9\n", false)
	if err := checkVersion(context.Background(), old); err == nil {
		t.Fatal("old version accepted")
	}
}

func TestScanSnapshotRejectsInvalidJSONAndBounds(t *testing.T) {
	p := helperScanner(t, "8.30.1", false)
	if err := ScanSnapshot(context.Background(), p, []byte(`{"incomplete":`)); err == nil {
		t.Fatal("invalid JSON accepted")
	}
	if err := ScanSnapshot(context.Background(), p, make([]byte, 16<<20+1)); err == nil {
		t.Fatal("oversized JSON accepted")
	}
	if err := ScanSnapshot(context.Background(), p, []byte(`[[[[[[[[[[[[[[[[["deep"]]]]]]]]]]]]]]]]`)); err == nil {
		t.Fatal("excessive nesting accepted")
	}
}

func TestScanSnapshotCollectsStringsAsSyntheticFiles(t *testing.T) {
	p := helperScanner(t, "8.30.1", false)
	capture := filepath.Join(t.TempDir(), "capture.json")
	t.Setenv("VEMI_SCANNER_CAPTURE", capture)
	input := []byte(`{"path":"source/secret.txt","content":{"nested":["multiline\nPRIVATE_KEY",{"body":"body text"}]}}`)
	if err := ScanSnapshot(context.Background(), p, input); err != nil {
		t.Fatalf("ScanSnapshot failed: %v", err)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal("scanner did not capture files")
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"id-1.txt": "source/secret.txt", "id-2.txt": "multiline\nPRIVATE_KEY", "id-3.txt": "body text"}
	if len(got) != len(want) {
		t.Fatalf("got files %v", got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s=%q, want %q", name, got[name], value)
		}
	}
	if _, ok := got["source/secret.txt"]; ok {
		t.Fatal("source path was used as a filename")
	}
}

func TestScanSnapshotAcceptsTopLevelJSONString(t *testing.T) {
	p := helperScanner(t, "8.30.1", false)
	capture := filepath.Join(t.TempDir(), "capture.json")
	t.Setenv("VEMI_SCANNER_CAPTURE", capture)
	if err := ScanSnapshot(context.Background(), p, []byte(`"raw body\nPRIVATE_KEY"`)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got["id-1.txt"] != "raw body\nPRIVATE_KEY" {
		t.Fatalf("unexpected files: %v", got)
	}
}

func TestScanSnapshotFailureDoesNotExposeScannerOutput(t *testing.T) {
	p := helperScanner(t, "8.30.1", true)
	err := ScanSnapshot(context.Background(), p, []byte(`{"sample.txt":"fictional content"}`))
	if err == nil {
		t.Fatal("scanner failure accepted")
	}
	if strings.Contains(err.Error(), "FAKE_SECRET_VALUE") {
		t.Fatal("scanner output exposed")
	}
}
