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

For every supported tool, the audit labels a control as one of three scopes:
native tool/account configuration that protects ordinary future launches without
changing a shell profile; a one-shot environment prefix; or a separately
approved launch-context change (such as a shell profile, wrapper, terminal/IDE,
or CI setting). It never edits a shell profile, wrapper, or launcher as part of
the recommended flow.

| Tool | Future launches without a shell-profile edit | One-shot/process route | Separate persistent launch context needed? |
| --- | --- | --- | --- |
| Codex CLI | Native user config | Profile/launch selection can change the active config | No, unless a proven host override exists |
| Claude Code | `settings.json` `env` (tool-owned config, not parent zsh) | The same variables can prefix one launch | No, unless a higher-priority source overrides it |
| Gemini CLI | Native user config | `GEMINI_TELEMETRY_*` process overrides | No, unless a proven override exists |
| OpenCode | Native global config | Project/custom/inline config can override it | No, unless a launch-selected config is the override |
| Oh My OpenAgent main, stable v4.6.0 | No native telemetry selector asserted | `OMO_SEND_ANONYMOUS_TELEMETRY=0` or `OMO_DISABLE_POSTHOG=1` | Yes, for automatic future coverage |
| Oh My OpenAgent Codex Light, stable v4.6.0 | No native telemetry selector asserted | Global `OMO_*` flags or the `OMO_CODEX_*` aliases | Yes, for automatic future coverage |
| GitHub Copilot CLI OTel | Documented default off when no activation trigger exists | Environment/managed triggers can enable it | Source-dependent |
| Grok Build | Native user config | `GROK_TELEMETRY_*` / `GROK_EXTERNAL_OTEL` overrides | No, unless a proven override exists |
| Cursor | Account Privacy Mode (manual/GUI) | No generic local kill switch asserted | No for Privacy Mode |
| GitHub CLI | Native `gh` config | `GH_TELEMETRY=false` or `DO_NOT_TRACK=true` | No for native config |
| `skills` installer | No native persistent route asserted | Prefix each command with `DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1` | Yes, for automatic future coverage |

## Install

The installer has its own anonymous telemetry, so the command opts out. This
safe default pins the reviewed installer version and GitHub-protected immutable
release tag, and leaves confirmation enabled:

```bash
DISABLE_TELEMETRY=1 npx skills@1.5.20 add \
  https://github.com/junpei-8/harden-ai-cli-privacy/tree/v0.2.0 \
  --skill harden-ai-cli-privacy \
  --global
```

Install for selected hosts:

```bash
DISABLE_TELEMETRY=1 npx skills@1.5.20 add \
  https://github.com/junpei-8/harden-ai-cli-privacy/tree/v0.2.0 \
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
protection locks `v0.2.0` to its commit; the reviewed skill core is
`e9bcb76c2bffa2b2495834642033569d9826bd34`. After installation, restart or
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
   proposed setting, functional tradeoff, and whether it is persistent,
   one-shot, or needs a separate launch-context change;
6. offers recommended, custom, or skip choices per tool;
7. shows one final redacted plan and waits for confirmation before backing up or
   editing native tool config. A persistent shell, wrapper, launcher, terminal,
   IDE, or CI change always needs another explicit choice and confirmation.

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
- clear separation of persistent tool config, one-shot environment prefixes, and
  separately approved persistent launch-context changes;
- private byte-exact snapshots before mutation, with extended ACL refusal;
- minimal, idempotent edits only when the host can preserve the file safely;
- source-layer state kept separate from unverified effective state;
- redacted reporting that never prints config, environment values, or
  environment-derived paths;
- explicit `unknown`/`manual` results when a supported opt-out cannot be proved.

Some tools have no supported native persistent opt-out. For example, stable Oh
My OpenAgent v4.6.0 uses process environment flags for PostHog; the `skills`
installer has only a one-shot guard. In those cases, a normal future launch is
not automatically protected unless the user separately approves an appropriate
launch-context change. Mutable development documentation is treated as version
drift evidence, not as proof of a stable selector.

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
