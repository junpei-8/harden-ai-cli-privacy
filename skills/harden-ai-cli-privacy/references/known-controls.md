# Known AI CLI privacy controls

Last reviewed: 2026-07-29.

This is a baseline, not evergreen authority. Reverify against the installed
version before applying. Keep categories separate; a blank cell is not evidence
that a channel does not exist. A user-config value is only a source-layer
observation; do not call it effective when CLI, environment, project, managed,
account, or already-running-process precedence remains unchecked.

## Codex CLI

User config: `${CODEX_HOME:-~/.codex}/config.toml`.
Selected named profile files can also live next to it as
`${CODEX_HOME}/<profile-name>.config.toml`. Treat each file as a separate source
layer and keep its effective state `unknown` until the selected invocation is
known.

```toml
[analytics]
enabled = false

[feedback]
enabled = false

[otel]
exporter = "none"
metrics_exporter = "none"
trace_exporter = "none"
log_user_prompt = false
```

- `analytics.enabled` controls client analytics.
- `feedback.enabled` disables the `/feedback` submission surface and is adjacent
  to, not identical with, telemetry.
- Codex currently prevents project config from overriding telemetry routing.
- Source: [official Codex configuration reference](https://developers.openai.com/codex/config-reference/).

## Claude Code

User config: `~/.claude/settings.json`, under the `env` object.

```json
{
  "env": {
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_ENABLE_TELEMETRY": "0"
  }
}
```

- `DISABLE_TELEMETRY=1` opts out of Anthropic operational metrics.
- `DISABLE_ERROR_REPORTING=1` opts out of Sentry error reporting.
- `CLAUDE_CODE_ENABLE_TELEMETRY=1` enables user/organization OTel export; ensure
  it is not enabled when that export is unwanted.
- `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` is broader: it also disables
  updater, feedback, and other features. Do not apply it for a telemetry-only
  request without discussing those tradeoffs.
- Source: [Claude Code data usage](https://code.claude.com/docs/en/data-usage) and
  [monitoring](https://code.claude.com/docs/en/monitoring-usage).

## Gemini CLI

User config: `~/.gemini/settings.json`.

```json
{
  "telemetry": {
    "enabled": false,
    "logPrompts": false,
    "traces": false
  },
  "privacy": {
    "usageStatisticsEnabled": false
  }
}
```

- OTel and Google usage statistics are separate controls.
- Project, system, environment, and CLI layers can override user settings. Check
  the current precedence documentation.
- Source: [Gemini telemetry](https://geminicli.com/docs/cli/telemetry/),
  [privacy notice](https://geminicli.com/docs/resources/tos-privacy/), and
  [configuration](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md).

## OpenCode

User config: `${XDG_CONFIG_HOME:-~/.config}/opencode/opencode.json` or `.jsonc`.

```json
{
  "experimental": {
    "openTelemetry": false
  }
}
```

This prevents OpenCode's experimental AI SDK spans. Do not describe ordinary
provider requests, model metadata, MCP traffic, or update checks as telemetry.

Source: [official OpenCode config schema](https://opencode.ai/config.json).

## Oh My OpenCode / Oh My OpenAgent

Stable Oh My OpenAgent v4.6.0 has active user and project configuration files
named `oh-my-openagent.json[c]` and `oh-my-opencode.json[c]`. This skill does
**not** assert a native telemetry selector in those JSON/JSONC files for that
stable release. Do not write `telemetry: false`, and do not claim
`~/.omo/omo.jsonc` is a telemetry configuration route.

The main PostHog opt-out is process environment:

```text
OMO_SEND_ANONYMOUS_TELEMETRY=0
OMO_DISABLE_POSTHOG=1
```

Use either value as a prefix for one OMO/OpenCode invocation. They do not protect
the next ordinary launch. To protect ordinary future launches, inject the chosen
variable through a separately approved shell, launcher, terminal/IDE, CI, or
other launch context; do not add it automatically. Codex Light also accepts the
`OMO_CODEX_SEND_ANONYMOUS_TELEMETRY=0` and
`OMO_CODEX_DISABLE_POSTHOG=1` aliases.

The mutable development configuration documentation is useful only as version
drift evidence. It is not proof of a stable v4.6.0 selector. Reverify a later
stable release before offering a native config route.

Immutable stable-v4.6.0 sources:

- [main-plugin PostHog environment checks](https://github.com/code-yeongyu/oh-my-openagent/blob/733ba715ff150435bd1da8e0189edb3e5b427727/src/shared/posthog.ts);
- [active stable config-file loading](https://github.com/code-yeongyu/oh-my-openagent/blob/733ba715ff150435bd1da8e0189edb3e5b427727/src/plugin-config.ts);
- [Codex Light environment aliases](https://github.com/code-yeongyu/oh-my-openagent/blob/733ba715ff150435bd1da8e0189edb3e5b427727/packages/omo-codex/src/telemetry/env-flags.ts).

The mutable
[development configuration documentation](https://github.com/code-yeongyu/oh-my-openagent/blob/dev/docs/reference/configuration.md)
is version-drift evidence only.

## GitHub Copilot CLI

Copilot's user-configured OTel export is off by default but becomes active when
any documented trigger is present, including:

- `COPILOT_OTEL_ENABLED=true`;
- `OTEL_EXPORTER_OTLP_ENDPOINT`;
- `COPILOT_OTEL_FILE_EXPORTER_PATH`.

For a scoped launch, set `COPILOT_OTEL_ENABLED=false`, ensure content capture is
false, and remove inherited OTel endpoint/file-export variables only from that
process. Do not unset generic OTel variables globally.

`OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT=true` captures full prompts,
responses, tool inputs, and tool outputs when OTel is active. Its documented
default is false. OTel can also be configured by VS Code or enterprise
`managed-settings.json`; environment absence alone is not proof of effective
disablement.

Session/chronicle sync and GitHub model-training choices are separate controls.

Source: [GitHub Copilot CLI command reference](https://docs.github.com/en/copilot/reference/copilot-cli-reference/cli-command-reference).

## Grok Build

User config: `${GROK_HOME:-~/.grok}/config.toml`.

Grok Build versions expose distinct controls for product analytics, coding-data
sharing, trace upload, and user-owned OTel. Reverify the exact current keys using
the official settings reference and version-matched source before changing them;
do not reuse keys from an older binary merely because TOML accepts them.

As of the review date, the documented user-config selectors are:

```toml
[features]
telemetry = false

[telemetry]
trace_upload = false
otel_enabled = false
otel_metrics_exporter = "none"
otel_logs_exporter = "none"
```

- `[features] telemetry` is the product-analytics master switch.
- Coding-data sharing is a separate `/privacy` or Settings choice; do not change
  it as part of a telemetry-only request.
- `trace_upload` controls session/trace uploads.
- `otel_enabled` and the two `otel_*_exporter` selectors control the independent
  external OTel stream to a user-owned collector.
- `mixpanel_enabled`, `otel_log_user_prompts`, and `otel_log_tool_details` are
  subordinate/content controls. Do not add redundant selectors when their
  documented master is already disabled unless the user requests defense in
  depth and the installed version confirms them.

Useful primary sources:

- [Grok Build settings](https://docs.x.ai/build/settings)
- [xAI Grok Build source configuration guide](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/05-configuration.md)

## Cursor

Cursor's account Privacy Mode controls data retention/training behavior, but is
not a general local CLI telemetry kill switch. Do not infer a supported local
opt-out from Electron, VS Code, Sentry, Statsig, or OTel environment variables.

Inspect the live account setting when the user authorizes authenticated browser
work. Otherwise report `manual` or `unknown`; never claim full disablement from a
stale local cache.

Source: [Cursor privacy documentation](https://docs.cursor.com/account/privacy).

## GitHub CLI and skill installers

GitHub CLI:

```text
GH_TELEMETRY=false
DO_NOT_TRACK=true
```

or `gh config set telemetry disabled`. The native `gh config` setting protects
future `gh` launches without a shell-profile edit; running the `gh config` mutator
still needs explicit approval. When `GH_TELEMETRY` is present, GitHub CLI uses it
instead of `DO_NOT_TRACK`; do not report a conflicting `DO_NOT_TRACK=true` as
effective.

Source: [GitHub CLI telemetry](https://docs.github.com/en/enterprise-cloud/latest/github-cli/github-cli/github-cli-telemetry).

The `skills` installer sends anonymous install telemetry by default. Disable it
for each install:

```bash
DISABLE_TELEMETRY=1 npx skills@1.5.20 add OWNER/REPO
```

The official CLI repository also documents `DO_NOT_TRACK` as an alternative.
Prefer `DISABLE_TELEMETRY=1` in install examples because the public CLI reference
documents it directly.

Sources: [skills CLI documentation](https://skills.sh/docs/cli) and the
[official skills CLI repository](https://github.com/vercel-labs/skills#environment-variables).

These installer controls do not disable telemetry in installed agents.
They are one-shot only: the next plain installer command needs the prefix again.
Automatic protection for ordinary future installs needs a separately approved
launch-context change; no native installer config route is asserted here.
