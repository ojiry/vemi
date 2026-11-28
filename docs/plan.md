# Implementation Status

## MVP scope

Public, directly assigned PR retrieval; verified merge-base/head snapshots; static read-only review; shared agent interface; strict result validation; displayed dry-run output. No additional orchestration, daemon, UI, or posting features were added.

## Implemented

- Existing GitHub selection, blob integrity/path checks, scanning and result renderer are retained.
- `--agent codex|claude|agy` selects explicitly, with no silent fallback. Optional configuration `agent` defaults to legacy `claude`.
- Codex has a separate container image and local Responses API bridge. All head files and changed before files become untrusted evidence; no PR code runs. The host forwards requests only to `api.openai.com/v1/responses`, removes tool definitions, forces `tool_choice=none`, and sets `store=false`.
- Claude's prior isolated adapter is retained, without claiming local validation.
- agy is detected locally and its help checked. Its interface deliberately blocks execution until an isolated inference transport can be verified. Plan/sandbox flags alone are insufficient evidence.
- Dry runs now display the validated verdict/body, rather than just a completion message.
- Fictional GitHub fixtures exercise the production retrieval/snapshot/validation pipeline. An opt-in real Codex CLI test uses a fake local inference response and no real credentials.

## Validation

- Python suite: 15 passing tests when the real-CLI smoke test is enabled (14 offline tests plus one real Codex CLI/local fake-inference protocol test).
- Node syntax check passed for the Codex bridge.
- `./scripts/scan-secrets` passed for local refs/reflogs, index, and tracked/unignored files using Gitleaks 8.30.1.
- Real CLI protocol check used installed Codex 0.171.0, fictional source, local fake inference and a temporary HOME. No real model call or desktop login was used.

## Environment and remaining checks

The existing repository was clean before work. Codex CLI 0.171.0 and agy 1.5.15 were found outside the ordinary PATH. Gitleaks 8.30.1 is available through the shared workspace guard. Docker and Claude were not found in the checked installation locations.

A live container build/run, real inference, real GitHub retrieval, fork trials, network-isolation probes, and launchd operation remain unverified. No GitHub posts, approvals, pushes, or credential changes were performed. Do not consider a fake-inference protocol test evidence of model accuracy or production readiness.

Before operating: install/enable Docker, build a pinned runner image, configure dedicated provider and read-only GitHub credentials outside the repository, keep both publish flags false, and perform an assigned-public-PR dry run using the operations guide. Verify runtime sandbox limits and failure/stop behavior before enabling any pre-existing optional posting feature.
