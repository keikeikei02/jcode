# Jcode Fork Policy

Status: local fork policy  
Owner intent: keep this fork deterministic, low-latency, and free of Anthropic OAuth routing.

## Goals

- Keep Kei's local Jcode fork useful as a primary harnessed agent engine.
- Cherry-pick upstream fixes deliberately instead of merging upstream auth behavior blindly.
- Preserve a clear provider/auth boundary: Anthropic requests use the API-key path only.
- Build new harness features in small, testable slices: `/status`, context visibility, extension control, `/advisor`, harness profiles, then KC cache.

## Non-goals

- Do not re-enable Anthropic/Claude subscription OAuth routing.
- Do not import Claude Code OAuth tokens, Keychain credentials, or hosted OAuth flows as a Jcode runtime credential.
- Do not add new live-engine bridges, worker orchestration, or broad UI rewrites as part of this policy slice.
- Do not treat caches, summaries, UI state, transcripts, or native tool memory as authoritative truth.

## Auth Policy

Anthropic/Claude must be routed through the direct API-key provider path:

- CLI/provider alias: `anthropic-api`
- Runtime/API-key aliases: `claude`, `anthropic`, `claude-api`, `anthropic-api`, `anthropic-api-key`, `claude-api-key`
- Credential source: `ANTHROPIC_API_KEY` or Jcode's `anthropic.env`

Disabled Anthropic OAuth aliases must remain non-routable:

- `claude-oauth`
- `anthropic-oauth`
- `claude-oauth:<model>`
- any Claude Code OAuth token or native credential import path

OpenAI OAuth remains a separate policy decision and is not disabled by this document.

## Upstream Sync Rule

When pulling from upstream Jcode:

1. Inspect upstream commits that touch auth, provider selection, model routing, account import, or login flows.
2. Cherry-pick only the needed changes.
3. Re-run the no-Anthropic-OAuth regression tests before keeping the cherry-pick.
4. If a fix depends on Anthropic OAuth, port the underlying non-OAuth bug fix without restoring the OAuth route.
5. Keep this file updated when the fork policy changes.

## Required Regression Checks

At minimum, run:

```bash
cargo test -p jcode-provider-core anthropic_oauth_tokens_stay_disabled_across_routing_surfaces
cargo test -p jcode-provider-core claude_oauth_api_method_stays_opaque_when_policy_disabled
```

Recommended for auth/provider changes:

```bash
cargo test -p jcode-provider-core
cargo check -p jcode-provider-core
```

## Future Improvement Order

1. `/status --json` truth surface.
2. Agent.md/context visibility and precedence.
3. Extension Control Center with disabled/failed/shadowed states.
4. Read-only `/advisor`.
5. Harness profiles.
6. KC cache/context preprocessor.

