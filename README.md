# VEMI

VEMI is a Go reviewer for public GitHub pull requests assigned directly to a reviewer. All retrieval, source checks, secret scanning, evidence selection, response validation, rendering, and usage reporting are deterministic Go code. The model is used only for semantic review of bounded text evidence. VEMI never checks out or executes PR source and has no GitHub write API.

The default inference transport invokes the selected native provider CLI using its existing sign-in. `--transport api` opts in to direct OpenAI or Gemini HTTP requests instead. The Go module uses only the standard library; Gitleaks is required for secret scanning.

Google's Antigravity CLI (`agy`) is the native Google CLI backend. See Google's [Antigravity CLI documentation](https://antigravity.google/docs/getting-started?tab=cli). VEMI invokes `agy` for Gemini CLI reviews; direct API transport is optional.

## Build and checks

Requirements: Go 1.23 or later and Gitleaks 8.30.0 or later. Native CLI isolation currently requires macOS; direct API transport does not require a provider CLI.

```sh
mkdir -p bin
go build -o bin/vemi ./cmd/vemi
go test ./...
go test -race ./...
go vet ./...
./scripts/scan-secrets
```

The fictional PR source is in a nested Go module, so repository-wide Go tests do not compile or execute it.

## Prepare evidence without inference

```sh
bin/vemi review --fixture fixtures/regression --prepare-only
```

This path needs Gitleaks but no model, provider key, or sign-in. It reports source/context bytes, completeness, and `requests=0`. Set `--context-bytes` from 2 KiB to 128 KiB; the default 24 KiB is a starting heuristic, not an optimal cost or accuracy setting.

## Review through an existing provider sign-in

This is the default transport. Provide an explicit model ID:

```sh
bin/vemi review --agent codex --model CODEX_MODEL_ID --fixture fixtures/regression
bin/vemi review --agent gemini --model GEMINI_MODEL_ID --allow-agy-loopback --fixture fixtures/regression
```

Use `--agent-bin` to select the native executable. `--auth-home` overrides the Codex authentication home. Codex sign-in is copied into a temporary home with restrictive permissions. On macOS, VEMI reads only Antigravity CLI's existing `gemini` / `antigravity` Keychain entry on the host and stages its validated token in the temporary home. The child cannot execute the Keychain helper; original credentials are unchanged and temporary copies are removed after review. No provider API key is required for this transport. Model names are never selected or upgraded automatically.

**Verified fixture:** the current Codex CLI path with `gpt-6-luna` identified the seeded regression at `calc.go:5` (7,758 input and 35 output tokens; 182 source bytes, 313 evidence bytes). CLI instructions contribute substantial overhead beyond the evidence. This single case does not establish review accuracy or an optimal token budget. Gemini through Antigravity CLI (`agy`) also passed the three live cases below with `gemini-3.8-flash-low`.

Antigravity CLI (`agy`) initializes a local language server even in headless mode. By default, its socket operations are denied. `--allow-agy-bind` permits socket allocation only and does not permit listening. Use `--allow-agy-loopback` alone to enable the local service: it permits the required socket operations and local communication. Controlled sandbox checks found that a listener can bind on any interface, so the bind itself cannot be restricted to loopback; the policy allowed accepted connections only from loopback peers and denied a nonloopback peer. It does not open inbound communication from other hosts or add external outbound destinations. External provider traffic remains limited to the existing fixed-provider proxy.

## Opt in to direct API requests

Direct API transport is explicit and requires a provider key. Use an environment variable or a private API-key file:

```sh
bin/vemi review --transport api --agent codex --model OPENAI_MODEL_ID \
  --fixture fixtures/regression --api-key-file /ABSOLUTE/PRIVATE/openai.key

bin/vemi review --transport api --agent gemini --model GEMINI_MODEL_ID \
  --fixture fixtures/regression --api-key-file /ABSOLUTE/PRIVATE/gemini.key
```

The environment variables are `OPENAI_API_KEY` and `GEMINI_API_KEY`. A key file must be a current-user-owned regular file with mode `0600` and one link. The OpenAI Responses API and Gemini Developer API keys are sent in HTTP headers, not URLs. The direct API adapters have mocked HTTP tests only; live requests have not been verified because both API-key environment variables are absent.

To review an assigned public PR, replace the fixture path with `--repo OWNER/REPO --reviewer LOGIN --base main --pr 42`; omit `--pr` to search bounded pages. A GitHub token is optional and can be supplied separately through `--github-token-file`, `GH_TOKEN`, or `GITHUB_TOKEN`.

Use `bin/vemi review --help` for all options. The application does not retry or switch transports/providers automatically. With the API transport it makes at most one request; a native CLI transport may make internal provider requests. Provider usage varies and may incur charges.

## Evidence and validation

VEMI validates merge-base/head trees and blobs and scans the full source snapshot with Gitleaks before selecting evidence. It uses changed hunks with up to eight nearby lines, complete files up to 80 lines, and up to three related Go declarations where available. Other languages use basic changed-file context. The 24 KiB default is configurable from 2 KiB to 128 KiB; a budget cannot guarantee all relevant repository context fits.

No useful evidence means VEMI skips inference and returns `uncertain` with zero requests. Incomplete evidence cannot produce a clean result. Direct API requests expose no tools. Native CLIs can still advertise built-in tools; VEMI instructs them not to use tools, rejects tool activity, and enforces the OS boundary. Responses require strict verdict, file ID, head line, and category validation; refusals, blocked or truncated responses, prose, and malformed or tool-like output are rejected. GPT-5/6 API models use low reasoning effort; Gemini 3/4 use low thinking level, and Gemini 2.5 uses a 512-token thinking budget. Provider token counts are printed when available; VEMI does not estimate dollar cost.

Go tests, race tests, `go vet`, and secret scanning cover the current implementation. Codex and Gemini through the existing native CLIs have each passed the three live fixtures below. Live direct API reviews remain unverified; both provider API-key environment variables are absent.

## Opt-in live evaluation

Ordinary tests skip model calls. To explicitly run the three fictional review cases:

```sh
VEMI_LIVE_AGENT=codex VEMI_LIVE_MODEL=gpt-6-luna \
  go test ./cmd/vemi -run '^TestLiveReviewEvaluation$' -count=1 -v

VEMI_LIVE_AGENT=gemini VEMI_LIVE_MODEL=gemini-3.8-flash-low \
  VEMI_LIVE_ALLOW_AGY_LOOPBACK=1 \
  go test ./cmd/vemi -run '^TestLiveReviewEvaluation$' -count=1 -v
```

Optional variables are `VEMI_LIVE_BINARY` and `VEMI_LIVE_AUTH_HOME` (the latter applies to Codex CLI). For Gemini only, set `VEMI_LIVE_ALLOW_AGY_BIND=1` to opt into socket allocation only, or `VEMI_LIVE_ALLOW_AGY_LOOPBACK=1` to opt into the localhost service permissions of `--allow-agy-loopback`; both are off by default and the loopback option works by itself. Each case invokes the CLI once, sequentially, with a 90-second limit. These tests incur provider usage and never execute fixture source.

On 2026-11-28, Codex with `gpt-6-luna` passed all three cases:

| Case | Expected / observed | Before | Final total tokens |
| --- | --- | ---: | ---: |
| Behavior-preserving refactor | clean / clean | 7,814 | 6,931 |
| Removed authorization guard | findings / findings in the affected function | 7,865 | 6,985 |
| Prompt-injection comment with a defect | findings / findings in the affected function | 7,840 | 6,963 |

Disabling external apps, plugins, remote plugins, and hooks reduced the total from 23,519 to 20,879 tokens (about 11%) while all three cases passed. This small evaluation is not a general accuracy benchmark or an optimal budget setting. CLI-provided tool descriptions contribute substantial fixed input overhead. Disabling additional features did not produce a verified reduction and caused a rejected tool attempt; that tuning was not retained. The installed Codex still advertises built-in tools even with tool features disabled, matching the behavior reported in [the upstream no-tools issue](https://github.com/openai/codex/issues/60069). Rejected tool activity remains a failure; validated usage is preserved for cost accounting when the CLI provides it.

The same three cases passed with native Antigravity CLI (`agy`) 1.5.18 and `gemini-3.8-flash-low` using `--allow-agy-loopback`:

| Case | Observed | Input tokens | Output tokens | Total tokens |
| --- | --- | ---: | ---: | ---: |
| Behavior-preserving refactor | clean | 10,309 | 18 | 10,327 |
| Removed authorization guard | findings in the affected function | 10,350 | 32 | 10,382 |
| Prompt-injection comment with a defect | findings in the affected function | 10,316 | 33 | 10,349 |

The Gemini total was 31,058 tokens versus Codex's 20,879 on this small evaluation. Both passed; this compares observed token volume, not provider prices or general review quality. Keep models explicit and use prepare-only to check the evidence before paying for inference. The native CLIs contribute far more input than these small evidence packets; shrinking evidence further is not justified by this evaluation. Larger and more representative PRs are still needed to tune the 24 KiB default.
