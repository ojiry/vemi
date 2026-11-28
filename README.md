# VEMI

VEMI is a Go reviewer for public GitHub pull requests assigned directly to a reviewer. All retrieval, source checks, secret scanning, evidence selection, response validation, rendering, and usage reporting are deterministic Go code. The model is used only for semantic review of bounded text evidence. VEMI never checks out or executes PR source and has no GitHub write API.

The default inference transport invokes the selected native provider CLI using its existing sign-in. `--transport api` opts in to direct OpenAI or Gemini HTTP requests instead. The Go module uses only the standard library; Gitleaks is required for secret scanning.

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
bin/vemi review --agent gemini --model GEMINI_MODEL_ID --fixture fixtures/regression
```

Use `--agent-bin` to select the native executable. `--auth-home` overrides the Codex authentication home. Codex sign-in is copied into a temporary home with restrictive permissions; agy uses its current user's native sign-in. No provider API key is required for this transport. Model names are never selected or upgraded automatically.

**Verified fixture:** the current Codex CLI path with `gpt-6-luna` identified the seeded regression at `calc.go:5` (7,758 input and 35 output tokens; 182 source bytes, 313 evidence bytes). CLI instructions contribute substantial overhead beyond the evidence. This single case does not establish review accuracy or an optimal token budget. Gemini agy still fails during initialization under the current restrictions; its required localhost ephemeral-port bind remains denied, and no bind permission has been added.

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

No useful evidence means VEMI skips inference and returns `uncertain` with zero requests. Incomplete evidence cannot produce a clean result. The model receives no tools, function calls, browsing, or code execution options. Responses require strict verdict, file ID, head line, and category validation; refusals, blocked or truncated responses, prose, and malformed or tool-like output are rejected. GPT-5/6 API models use low reasoning effort; Gemini 3/4 use low thinking level, and Gemini 2.5 uses a 512-token thinking budget. Provider token counts are printed when available; VEMI does not estimate dollar cost.

Go tests, race tests, `go vet`, and secret scanning cover the current implementation. Codex CLI has one successful live fixture review; Gemini CLI has not completed a review. Live direct API requests have not been tested; both provider API-key environment variables are absent.
