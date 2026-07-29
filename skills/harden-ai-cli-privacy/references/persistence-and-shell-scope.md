# Persistence and shell scope by tool

Last reviewed: 2026-07-29.

Use this reference whenever presenting or applying privacy controls. A setting
that works once is not equivalent to a setting that protects ordinary future
launches.

## Scope vocabulary

- **Native user config**: the tool reads its own per-user config on future
  launches. This is persistent and does not require editing `.zshrc` or another
  shell startup file.
- **Tool-configured environment**: the tool stores environment-like values
  inside its own config. This is still native tool config, not a change to the
  parent shell. Claude Code's `settings.json` `env` object is the important
  example.
- **Account or GUI setting**: persistent outside the shell, but usually requires
  authenticated/manual interaction and separate approval.
- **Documented default off**: no write is needed while no higher-precedence
  source enables the channel. Verify overrides before calling it effective.
- **Invocation-only environment**: a prefix such as
  `DISABLE_TELEMETRY=1 command` affects that process and its children only. It
  does not edit `.zshrc`, and the user must repeat it on the next ordinary
  launch.
- **Launch-context persistence**: a shell profile, alias/function, wrapper,
  terminal/IDE launcher, OS service, CI environment, or other source injects an
  environment value on future launches. This is a separate scope. A wrapper
  under a new command name does not protect the original command.

Never describe an invocation-only prefix as “installed,” “configured
persistently,” or “done for future launches.”

## Per-tool matrix

| Tool | Persistent route without a shell-profile edit | Invocation-only or override route | When a persistent launch context is required |
| --- | --- | --- | --- |
| Codex CLI | Native user config in `${CODEX_HOME:-~/.codex}/config.toml` or the selected user profile. Future launches using that config inherit the selectors. | Selected profiles and launch arguments can change which user config is active. | Not required for the documented native selectors. Check the selected profile and managed/host context before claiming effective disablement. |
| Claude Code | Put the documented variables in the `env` object of `~/.claude/settings.json`. Claude Code applies them to every session; this does **not** edit the parent shell. | The same variables can be supplied by the launching process for one invocation. Higher-priority managed, CLI, local, or project settings may override user scope. | Not required for the normal user-config route. Change the real higher-priority source only when one is proven to re-enable a channel. |
| Gemini CLI | Native user config in `~/.gemini/settings.json`. Future launches read the telemetry and usage-statistics selectors. | `GEMINI_TELEMETRY_*` environment variables override file settings for that process. | Not required when no higher-precedence environment, project, system, or CLI layer overrides the user config. Otherwise change the proven override source separately. |
| OpenCode | Native global config in `~/.config/opencode/opencode.json(c)`. Future launches read `experimental.openTelemetry`. | Custom, project, inline, and environment-selected configs can override the global file. | Not required for the global-config route. A launch-context change is relevant only when an environment-selected or inline config is the proven override. |
| Oh My OpenCode / OpenAgent main plugin (stable v4.6.0) | No native telemetry selector is asserted. Active user/project `oh-my-openagent.json[c]` and `oh-my-opencode.json[c]` configs exist, but this does not make them telemetry-control routes. | `OMO_SEND_ANONYMOUS_TELEMETRY=0` or `OMO_DISABLE_POSTHOG=1` disables main PostHog telemetry for that process only. | Required for automatic protection of ordinary future launches. Ask before changing the exact shell, wrapper, launcher, terminal/IDE, CI, or managed launch source; never assume `.zshrc`. |
| Oh My OpenAgent Codex Light edition (stable v4.6.0) | No native per-user telemetry selector is asserted. | The main `OMO_SEND_ANONYMOUS_TELEMETRY=0` and `OMO_DISABLE_POSTHOG=1` flags apply; Codex Light also accepts `OMO_CODEX_SEND_ANONYMOUS_TELEMETRY=0` and `OMO_CODEX_DISABLE_POSTHOG=1`. All are one-shot unless injected by a launch context. | Required for automatic protection of ordinary future launches. Ask before changing the exact shell, Codex launcher/plugin environment, terminal/IDE, CI, or managed source; never assume `.zshrc`. |
| GitHub Copilot CLI OTel | OTel is documented off by default, so no write is needed when no activation trigger exists. VS Code and enterprise managed settings are separate non-shell sources. | `COPILOT_OTEL_ENABLED`, generic OTLP endpoint variables, and the file exporter can activate OTel in a process. | Source-dependent. If an inherited variable enables OTel, change the source that sets it. Do not globally unset generic `OTEL_*` variables because unrelated tools may need them. |
| Grok Build | Native user config in `${GROK_HOME:-~/.grok}/config.toml`. Project config cannot override the documented telemetry sections. | `GROK_TELEMETRY_*` and `GROK_EXTERNAL_OTEL` can override user config for a process. | Not required when no environment or managed/requirements layer overrides the user config. Change only a proven higher-priority source. |
| Cursor | Account Privacy Mode in Cursor Settings is persistent and does not use shell startup files. It is not a general local CLI telemetry kill switch. | No supported generic local environment-variable kill switch is asserted. | Not required for Privacy Mode. Account/GUI work remains manual or separately authorized. |
| GitHub CLI | `gh config set telemetry disabled` persists in GitHub CLI's own config and protects future `gh` launches without a shell edit. Running the vendor config mutator requires separate approval. | `GH_TELEMETRY=false` or `DO_NOT_TRACK=true` affects the process that receives it and takes precedence over config. `GH_TELEMETRY`, when present, also takes precedence over `DO_NOT_TRACK`. | Not required for the native CLI-config route. If an inherited environment value enables or changes behavior, modify its real source separately. |
| `skills` installer | No documented native persistent opt-out is currently asserted. | Prefix each invocation with `DISABLE_TELEMETRY=1` or `DO_NOT_TRACK=1`. This does not protect the next plain `npx skills ...` command. | A persistent launch-context change is required to make future ordinary invocations inherit an opt-out automatically. Treat a shell profile, alias/function, wrapper, terminal environment, or CI setting as a separate choice and approval. |

## Presentation and selection rules

For every selected tool, show these sections even when one is empty:

1. **No shell-profile change**: native config, account/GUI setting, or a verified
   default-off state that covers future ordinary launches.
2. **This invocation only**: process-environment prefixes that must be repeated.
3. **Persistent launch-context change**: shell profile, wrapper, launcher,
   terminal/IDE, OS service, CI, or managed environment changes.

Select only eligible section 1 controls in the recommended bundle; account/GUI
privacy settings remain separately selected. Leave section 3 unselected until
the user separately chooses the exact tool, exact launch context, exact file or
setting, and exact variable. If section 1 is unavailable, say plainly that the
recommended no-shell bundle cannot make future ordinary launches automatic for
that tool.

At handoff, state for each tool whether a normal future launch is:

- protected by native/account config;
- protected only while no enabling override exists;
- protected only for a shown one-shot command; or
- still awaiting a separately approved launch-context change.
