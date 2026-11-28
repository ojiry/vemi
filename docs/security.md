# Security and operating boundaries

VEMI is a read-only reviewer. GitHub access is GET-only; the application has no review, approval, or comment endpoint. PR files, metadata, and model output are untrusted data. VEMI never checks out or executes PR code, reads PR instructions as policy, or runs repository hooks.

## Processing path

Go validates the requested public PR and GitHub tree/blob data, scans the complete bounded snapshot with Gitleaks, builds bounded evidence, and validates the structured result. The model receives text for semantic reasoning only. Direct API requests expose no tools. Native CLIs may advertise built-in tools despite their feature settings; VEMI rejects tool events and relies on the deny-by-default OS boundary to prevent host access and source execution. Invalid, refused, blocked, truncated, prose, or malformed results are rejected; incomplete evidence cannot produce a clean verdict. No useful evidence skips inference.

The default transport invokes the native Codex or Google Antigravity CLI (`agy`) using the existing provider sign-in. `--model` is required; `--agent-bin` can select the executable, and `--auth-home` applies only to Codex CLI. Codex auth is copied into a temporary home with restrictive permissions; Antigravity CLI (`agy`) uses its current-user native sign-in. The Gemini CLI review path invokes `agy`; its live review remains unverified. Optional direct API inference requires a provider key. VEMI does not start interactive authentication or modify original credentials. VEMI does not copy provider settings, plugins, hooks, or MCP configuration. CLI execution uses a deny-by-default macOS profile with a temporary home and a fixed-host HTTPS CONNECT proxy. `agy` needs a local listener during startup; by default its bind is denied. The explicit `--allow-agy-bind` option is available only for Gemini CLI and permits a broad local bind on macOS that cannot be restricted to one port or address. It does not permit inbound connections or additional outbound destinations: the existing fixed-provider proxy remains the only outbound route for Codex/`agy`. No Node CLI is used. The option is an explicit opt-in; the default remains deny-bind. The child can connect only to the local proxy; the proxy permits the configured provider host on port 443. The model CLI receives no repository or source-code execution capability. These boundaries do not imply that an end-to-end CLI review has passed.

`--transport api` opts into direct provider HTTPS requests and requires `OPENAI_API_KEY` or `GEMINI_API_KEY`, or a private `--api-key-file`. Keys are sent in headers. API transport uses one request to the fixed provider endpoint, with no retry, fallback, or automatic model escalation. CLI transport invokes the provider CLI once, but that CLI may make internal provider requests. Neither transport can publish a review.

## Inputs and limits

The GitHub token is optional for public repositories and remains host-side; it is not passed to the model. Supply it through `GH_TOKEN`, `GITHUB_TOKEN`, or `--github-token-file`. A token file must be an owner-only regular file with mode `0600`, one hard link, and a small bounded size.

GitHub retrieval is GET-only and bounded. VEMI verifies blob hashes, sizes, UTF-8, safe paths, and tree object types. It rejects symlinks, submodules, unsafe paths, and case-colliding names. Source limits are 400 files, 100 changes, 512 KiB per file, and 8 MiB total. Gitleaks scans the source before evidence is sent and scans the rendered result before display.

Evidence selection is deterministic: changed hunks include up to eight nearby lines; complete files are included only up to 80 lines; Go context can include up to three related declarations. Other languages receive basic changed-file context. The JSON evidence budget defaults to 24 KiB and is configurable from 2 KiB to 128 KiB. This is a starting heuristic and may omit relevant context. Direct API requests cap output at 2,048 tokens. Native CLI output is limited to 256 KiB, and validated results allow at most eight findings. Provider usage is shown when available; VEMI does not estimate dollar costs.

## Current verification

API adapter mocked HTTP tests have passed; live API inference has not been run because provider API-key environment variables are absent. The current Codex CLI completed a live fictional fixture review with `gpt-6-luna` and identified the seeded `calc.go:5` regression. Gemini fixture review through `agy` has not yet completed. With the approved `--allow-agy-bind` option, binding succeeded but `listen` remained denied by the inbound policy. A localhost-only policy is pending separate authorization and verification.

Before publishing changes, run `./scripts/scan-secrets`, inspect the staged diff for private data, and preserve the shared pre-commit hook. Never add credentials or customer data to fixtures or documentation.
