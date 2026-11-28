# Implementation status

## Current design

VEMI is a standard-library Go application. GitHub retrieval, tree/blob validation, Gitleaks scanning, evidence selection, deduplication, response validation, rendering, and usage reporting are deterministic. The model is used only for semantic reasoning over bounded text. PR code, repository configuration, and hooks are never executed. GitHub access is GET-only; there is no publish, comment, or approval API.

The default `cli` transport uses the existing native Codex sign-in or Google Antigravity CLI (`agy`) sign-in. `--model` is required; VEMI does not choose a default, retry, switch providers, or automatically escalate the model. `--agent-bin` selects a CLI executable, and `--auth-home` applies only to Codex CLI. CLI execution is restricted by a macOS deny-by-default profile and a fixed-provider HTTPS proxy. `agy` socket operations remain denied by default. `--allow-agy-bind` opts into socket allocation only. `--allow-agy-loopback` is a separate Gemini CLI-only macOS opt-in that works alone and permits the local service; controlled checks found incoming accepted connections limited to loopback peers, although bind itself can target any interface. External provider traffic remains limited to the existing fixed-provider proxy. No Node CLI is used. The explicit `--transport api` option uses one direct OpenAI Responses or Gemini Developer API request and requires a provider API key. The CLI path may make internal provider requests.

## Evidence preparation

The evidence builder uses a configurable JSON budget from 2 KiB to 128 KiB, defaulting to 24 KiB. It selects changed hunks with up to eight nearby lines, complete files up to 80 lines, and up to three related Go declarations. Other languages receive basic changed-file context. These rules are deterministic but do not guarantee that all relevant repository context fits.

No useful evidence skips inference. Incomplete evidence cannot produce a clean verdict. Go validation checks verdicts, changed-file IDs, head line locations, and finding categories. Prose, malformed, refused, blocked, truncated, or tool-like results are rejected. Provider usage is displayed when available; cost and review quality have not been optimized or benchmarked.

Fixtures live in a nested Go module so `go test ./...` does not compile or execute sample PR code.

## Verification status

The current Go implementation has standard and race tests, static checks, and history/current-file secret scanning. API transport has mocked HTTP coverage; live API inference has not been run because both `OPENAI_API_KEY` and `GEMINI_API_KEY` are absent. The current Codex CLI completed a live fixture review with `gpt-6-luna`, identifying the seeded regression at `calc.go:5`: 7,758 input and 35 output tokens for 313 evidence bytes. This illustrates CLI overhead, not an accuracy or cost benchmark.

Native Antigravity CLI (`agy`) 1.5.18 completed all three fictional review cases with `gemini-3.8-flash-low`, using the explicit `--allow-agy-loopback` option and a host-side lookup of the existing native Keychain token. Only validated token JSON is staged privately; no settings or Keychain executable are passed to the child. Controlled probes verified that loopback connections are accepted, nonloopback connections are not accepted, and direct external connections are blocked. Bind itself can target any interface. Additional provider CLI installations require explicit user approval. Keep the scheduled launchd example disabled.

Prepare-only can verify source retrieval, scanning, and evidence without inference or provider sign-in:

```sh
bin/vemi review --fixture fixtures/regression --prepare-only
```

Repository checks:

```sh
go build -o bin/vemi ./cmd/vemi
go test ./...
go test -race ./...
go vet ./...
./scripts/scan-secrets
```

## Remaining work

1. Evaluate evidence budgets and model choices with authorized provider access before making broader claims about cost or review quality.
2. Validate against representative pull requests. No result should be published automatically.

The opt-in live evaluation now covers clean refactoring, a removed authorization guard, and a prompt-injection comment accompanying a defect. Codex `gpt-6-luna` and Gemini `gemini-3.8-flash-low` through `agy` passed all three; see README for recorded usage. Codex used 20,879 total tokens and Gemini 31,058; these are token measurements, not price comparisons. These cases do not establish broad review accuracy. CLI tool rejection now retains validated usage metadata on failure.
