# VEMI

VEMI statically reviews one public GitHub pull request assigned to a configured reviewer. It fetches verified Git blobs without checking out or executing PR code, runs an isolated agent, validates findings, and displays a fixed-format review. **Dry run is the default.**

## Minimal review

Requirements: Python 3.9+, Docker, Gitleaks 8.30+, a read-only GitHub token, and the chosen inference provider's API key. Existing desktop CLI login credentials are not mounted into containers.

1. Follow the private state-directory setup in [Security and Operations](docs/security.md). Keep the directory `0700` and configuration/token files `0600`.
2. Choose `agent` in `review.json`: `codex` or `claude`. Set the exact model ID and the corresponding runner image digest. Leave `publish_comments` and `allow_approve` false.
3. Build the matching runner with a verified Node base digest and exact CLI version:

   ```sh
   docker build -f runner/Dockerfile.codex \
     --build-arg NODE_BASE="$VEMI_NODE_BASE_DIGEST" \
     --build-arg CODEX_VERSION=0.171.0 -t vemi-codex ./runner
   docker image inspect --format '{{.Id}}' vemi-codex
   ```

   Put the returned `sha256:...` image ID in configuration. For Claude, use `runner/Dockerfile` and `CLAUDE_VERSION` instead.
4. For Codex, create `openai.token`; for Claude, create `anthropic.token`. Both use a separate `github.token`. Never put real credentials in this repository.
5. Run:

   ```sh
   python3 scripts/review.py /ABSOLUTE/PRIVATE/STATE --agent codex
   ```

The command selects one eligible, directly assigned, open, non-draft public PR and prints the validated verdict and findings. No matching PR is reported explicitly. Invalid data, scanning failures, runtime errors, and uncertain results never produce an automatic clean review. There is no agent fallback. Existing configurations without `agent` retain the Claude adapter.

## Agents and boundaries

| Agent | Implementation | Verification |
| --- | --- | --- |
| Codex CLI | Isolated Responses API bridge; all head files and changed before files are supplied as evidence; host removes tools and disables tool selection | CLI help and local fake-inference protocol smoke test; live API/container trial still required |
| Claude Code | Existing isolated Messages API bridge with Read/Grep/Glob | Adapter retained; CLI not installed locally, live run unverified |
| agy | Explicit interface entry that fails closed before credentials or GitHub access | Installed CLI help checked; isolation/transport not verified, execution unavailable |

Codex performs a static full-snapshot review, rather than executing shell commands to explore code. The complete head snapshot includes related files. The model receives untrusted evidence only; the working directory contains no PR instructions. Inference is restricted to the selected provider's fixed API endpoint. Credentials, host home, Git configuration, and Docker socket are not exposed to the agent container.

`agy --mode plan --sandbox` exists, but its help does not establish the isolation and credential separation required here. VEMI refuses `--agent agy` until a verified transport is available. It never silently substitutes Codex. Claude support is explicitly unverified on this machine.

The legacy opt-in posting/approval settings remain documented in the operations guide. They are unnecessary for the MVP. Keep both flags false for all trial runs.

## Tests

Offline tests require only Python; they never contact GitHub or an inference service:

```sh
python3 -m unittest discover -s tests -v
```

The fixture integration test exercises PR selection, production snapshot/blob checks, read-only file permissions, shared adapter dispatch, result validation, and displayed dry-run output. Separate tests reject unsafe Git objects, output prose/locations, and disallowed inference destinations.

To exercise the **real Codex CLI**, with fictional source, an isolated temporary HOME, and fake local inference (no real credentials or model call):

```sh
VEMI_CODEX_BIN=/ABSOLUTE/PATH/TO/codex \
VEMI_NODE_BIN=/ABSOLUTE/PATH/TO/node \
python3 -m unittest discover -s tests -p test_codex_cli.py -v
```

This checks the CLI/bridge protocol, not model review quality or Docker isolation. Run `./scripts/scan-secrets` with Gitleaks on PATH before committing. See [implementation status](docs/plan.md) for environment limitations and remaining live checks.
