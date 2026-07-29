# Harden AI CLI Privacy

An open Agent Skill that audits installed AI coding CLIs and guides narrowly
scoped application of documented opt-outs for optional telemetry, analytics,
crash reporting, and user-configured OpenTelemetry.

On a broad or first-time invocation, it performs a read-only inventory, shows
only detected/configured CLI candidates, and asks which tools and privacy
categories to change before touching any file.

It covers Codex, Claude Code, OpenCode, Oh My OpenCode/OpenAgent, Gemini CLI,
GitHub Copilot CLI, Grok Build, Cursor, GitHub CLI, and the `skills` installer.
The skill keeps required model/API traffic separate from optional telemetry and
does not promise that a client becomes network-free.

## Install

The installer has its own anonymous telemetry, so the command opts out. This
safe default pins the reviewed installer version and GitHub-protected immutable
release tag, and leaves confirmation enabled:

```bash
DISABLE_TELEMETRY=1 npx skills@1.5.20 add \
  https://github.com/junpei-8/harden-ai-cli-privacy/tree/v0.1.0 \
  --skill harden-ai-cli-privacy \
  --global
```

Install for selected hosts:

```bash
DISABLE_TELEMETRY=1 npx skills@1.5.20 add \
  https://github.com/junpei-8/harden-ai-cli-privacy/tree/v0.1.0 \
  --skill harden-ai-cli-privacy \
  --global \
  --agent codex \
  --agent claude-code \
  --agent opencode \
  --agent gemini-cli \
  --agent cursor \
  --agent github-copilot \
  --agent grok
```

Review the release before confirming installation. GitHub immutable-release
protection locks `v0.1.0` to its commit; the reviewed skill core is
`5667723de162fddcf1aef369fbed9b9982d52cad`. After installation, restart or
reload the agent so it discovers the skill.

## Use

Start with the guided flow:

```text
Use $harden-ai-cli-privacy to inspect my installed AI CLIs and ask me which ones
to harden.
```

The skill then:

1. inventories supported CLI candidates without executing vendor binaries;
2. reports `complete`, `incomplete`, or `failed` discovery instead of treating an
   audit failure as “nothing detected”;
3. reports that nothing has changed and asks which detected tools to review;
4. offers the `skills` installer separately as an invocation-scoped guard rather
   than pretending it is an installed AI CLI;
5. shows each selected tool's telemetry categories, current normalized state,
   proposed setting, and functional tradeoff;
6. offers recommended, custom, or skip choices per tool;
7. shows one final redacted plan and waits for confirmation before backing up or
   editing anything.

An explicit all-tools request still receives the detected-tool summary and final
pre-write confirmation:

```text
Use $harden-ai-cli-privacy to audit every installed AI coding CLI and disable
documented optional telemetry.
```

Use a primary source URL:

```text
Use $harden-ai-cli-privacy and configure Claude Code telemetry based on:
https://code.claude.com/docs/en/data-usage
```

Audit without changing anything:

```text
Use $harden-ai-cli-privacy to audit only. Do not modify files.
```

## Design

- read-only audit by default;
- detected-tool chooser and per-tool category confirmation before mutation;
- explicit incomplete/failed inventory handling;
- URL content treated as untrusted evidence, never executable instructions;
- native user config preferred over broad global environment variables;
- private byte-exact snapshots before mutation, with extended ACL refusal;
- minimal, idempotent edits only when the host can preserve the file safely;
- source-layer state kept separate from unverified effective state;
- redacted reporting that never prints config, environment values, or
  environment-derived paths;
- explicit `unknown`/`manual` results when a supported opt-out cannot be proved.

The bundled scripts make no network requests and install no dependencies. They
must be launched with a provenance-checked absolute Python path plus `-I -S -B`;
PATH-resolved interpreters and site packages are not trusted, and bytecode cache
writes are disabled. Full TOML parsing uses only Python 3.11+'s standard-library
`tomllib`. Older Python reports TOML findings as `unknown`. The hardened
descriptor and ACL helpers currently support macOS and Linux; unsupported ACL
inspection fails closed, while other platforms stay audit/manual only.

## Closest existing alternative

[oh-my-agent](https://github.com/first-fluke/oh-my-agent) disables some vendor
telemetry as part of a larger agent harness. Its current `telemetry: false`
wiring maps to opt-outs for Claude Code, Qwen, Codex, Grok, and
Antigravity. It is not a dedicated cross-CLI privacy audit skill and does not
provide this skill's URL-evidence workflow or its OpenCode/Oh My
OpenCode/OpenAgent, Copilot CLI, Cursor, GitHub CLI, and installer checks.

## License

MIT
