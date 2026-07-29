"""Read-only, redacted audit of known AI CLI privacy controls.

When launched with the required isolated no-bytecode flags, this script never
executes discovered binaries, uses the network, writes files, or prints raw
configuration or environment values.
"""

from __future__ import annotations

import sys

if __name__ == "__main__":
    if (
        not sys.flags.isolated
        or not sys.flags.no_site
        or not sys.flags.dont_write_bytecode
    ):
        print(
            "audit refused: use a provenance-checked absolute Python with -I -S -B",
            file=sys.stderr,
        )
        raise SystemExit(2)

import argparse
import hashlib
import json
import os
import shutil
import stat
import types
from collections.abc import Iterable
from pathlib import Path
from typing import Any

if __name__ == "__main__" and not os.path.isabs(sys.executable):
    print("audit refused: Python interpreter path is not absolute", file=sys.stderr)
    raise SystemExit(2)

try:
    import tomllib as toml_parser
except ModuleNotFoundError:
    toml_parser = None  # type: ignore[assignment]


def load_bundled_safe_fs() -> types.ModuleType:
    """Load the reviewed sibling by descriptor without ambient import search."""

    try:
        script_directory = Path(__file__).resolve().parent
        required = ("O_NOFOLLOW", "O_CLOEXEC", "O_DIRECTORY")
        if os.name != "posix" or not all(hasattr(os, name) for name in required):
            raise OSError
        directory_descriptor = os.open(
            script_directory,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_DIRECTORY,
        )
    except OSError:
        raise RuntimeError("bundled helper directory is unsafe") from None
    try:
        directory_info = os.fstat(directory_descriptor)
        if (
            not stat.S_ISDIR(directory_info.st_mode)
            or directory_info.st_uid != os.getuid()
            or directory_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        ):
            raise RuntimeError("bundled helper directory is unsafe")
        try:
            descriptor = os.open(
                "safe_fs.py",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=directory_descriptor,
            )
        except OSError:
            raise RuntimeError("bundled helper file is unsafe") from None
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_uid != os.getuid()
                or before.st_nlink != 1
                or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
                or before.st_size > 256 * 1024
            ):
                raise RuntimeError("bundled helper file is unsafe")
            chunks: list[bytes] = []
            remaining = before.st_size
            while remaining:
                chunk = os.read(descriptor, min(65536, remaining))
                if not chunk:
                    raise RuntimeError("bundled helper changed during read")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise RuntimeError("bundled helper changed during read")
            after = os.fstat(descriptor)
            named = os.stat(
                "safe_fs.py",
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
            stable_fields = (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_gid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            if any(
                getattr(before, field) != getattr(after, field)
                or getattr(before, field) != getattr(named, field)
                for field in stable_fields
            ):
                raise RuntimeError("bundled helper changed during read")
        finally:
            os.close(descriptor)
    except OSError:
        raise RuntimeError("bundled helper file is unsafe") from None
    finally:
        os.close(directory_descriptor)

    try:
        source_bytes = b"".join(chunks)
        expected_sha256 = (
            "3b2384828503cf76644a1376c76526be1fa863d8ebbe78c2af3e8721f1b4350a"
        )
        if hashlib.sha256(source_bytes).hexdigest() != expected_sha256:
            raise RuntimeError("bundled helper digest mismatch")
        module_name = "_harden_ai_cli_privacy_safe_fs_audit"
        module = types.ModuleType(module_name)
        module.__file__ = "<SHA-pinned bundled safe_fs>"
        module.__package__ = ""
        sys.modules[module_name] = module
        compiled = compile(
            source_bytes,
            "<SHA-pinned bundled safe_fs>",
            "exec",
        )
        # This executes only the descriptor-read bytes matched to the reviewed
        # release digest above; it never reopens a pathname or evaluates input.
        exec(compiled, module.__dict__)  # noqa: S102
        return module
    except (
        AttributeError,
        ImportError,
        OSError,
        RuntimeError,
        SyntaxError,
        TypeError,
        UnicodeError,
        ValueError,
    ):
        sys.modules.pop(
            "_harden_ai_cli_privacy_safe_fs_audit",
            None,
        )
        raise RuntimeError("bundled helper could not be loaded safely") from None


try:
    _safe_fs = load_bundled_safe_fs()
except RuntimeError:
    if __name__ == "__main__":
        print(
            "audit refused: bundled helper failed safety verification", file=sys.stderr
        )
        raise SystemExit(2) from None
    raise
SafeFSError = _safe_fs.SafeFSError
normalized_absolute = _safe_fs.normalized_absolute
secure_list_entries = _safe_fs.secure_list_entries
secure_read_text = _safe_fs.secure_read_text
trusted_home = _safe_fs.trusted_home
validate_root = _safe_fs.validate_root

MAX_CONFIG_BYTES = 2 * 1024 * 1024
MISSING = object()
INVALID = object()

SUPPORTED_TOOLS = (
    "codex",
    "claude-code",
    "opencode",
    "oh-my-openagent",
    "gemini-cli",
    "copilot-cli",
    "grok-build",
    "cursor",
    "github-cli",
    "skills-cli",
)

# This is fixed guidance, not a claim about a particular source-layer finding.
# Keep it separate so callers can distinguish a currently observed one-shot
# environment value from the route that protects an ordinary future launch.
SCOPE_GUIDANCE: dict[str, dict[str, str]] = {
    "codex": {
        "no_shell_route": "native-user-config",
        "future_normal_launches": "can-be-covered-by-native-user-config",
        "persistent_launch_context": "not-required",
    },
    "claude-code": {
        "no_shell_route": "tool-configured-environment",
        "future_normal_launches": "can-be-covered-by-tool-configured-environment",
        "persistent_launch_context": "not-required",
    },
    "opencode": {
        "no_shell_route": "native-user-config",
        "future_normal_launches": "can-be-covered-by-native-user-config",
        "persistent_launch_context": "not-required",
    },
    "oh-my-openagent": {
        "no_shell_route": "none",
        "future_normal_launches": "not-covered-by-process-flags",
        "persistent_launch_context": "required-for-main-and-codex-light",
    },
    "gemini-cli": {
        "no_shell_route": "native-user-config",
        "future_normal_launches": "can-be-covered-by-native-user-config",
        "persistent_launch_context": "not-required",
    },
    "copilot-cli": {
        "no_shell_route": "documented-default-off",
        "future_normal_launches": "default-off-if-no-activation-trigger-exists",
        "persistent_launch_context": "source-dependent",
    },
    "grok-build": {
        "no_shell_route": "native-user-config",
        "future_normal_launches": "can-be-covered-by-native-user-config",
        "persistent_launch_context": "not-required",
    },
    "cursor": {
        "no_shell_route": "account-or-gui-setting",
        "future_normal_launches": "can-be-covered-by-account-or-gui-setting",
        "persistent_launch_context": "not-required",
    },
    "github-cli": {
        "no_shell_route": "native-cli-config",
        "future_normal_launches": "can-be-covered-by-native-cli-config",
        "persistent_launch_context": "not-required",
    },
    "skills-cli": {
        "no_shell_route": "none",
        "future_normal_launches": "not-covered-by-one-shot",
        "persistent_launch_context": "required",
    },
}


def scope_guidance() -> dict[str, dict[str, str]]:
    """Return a report-owned copy of the fixed per-tool scope guidance."""

    return {tool: dict(SCOPE_GUIDANCE[tool]) for tool in SUPPORTED_TOOLS}


def display_path(path: Path, home: Path) -> str:
    if path == home:
        return "~"
    try:
        shown = "~/" + str(path.relative_to(home))
    except ValueError:
        shown = str(path)
    return "".join(ch if ch.isprintable() else "?" for ch in shown)


def read_config(path: Path, home: Path) -> tuple[str | None, str | None]:
    try:
        text, _ = secure_read_text(
            path,
            home,
            maximum_bytes=MAX_CONFIG_BYTES,
        )
        return text, None
    except SafeFSError as exc:
        return None, str(exc)


def strip_json_comments(text: str) -> str:
    output: list[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue
        if char == "/" and index + 1 < len(text):
            nxt = text[index + 1]
            if nxt == "/":
                output.extend((" ", " "))
                index += 2
                while index < len(text) and text[index] not in "\r\n":
                    output.append(" ")
                    index += 1
                continue
            if nxt == "*":
                output.extend((" ", " "))
                index += 2
                closed = False
                while index < len(text):
                    if (
                        text[index] == "*"
                        and index + 1 < len(text)
                        and text[index + 1] == "/"
                    ):
                        output.extend((" ", " "))
                        index += 2
                        closed = True
                        break
                    output.append("\n" if text[index] == "\n" else " ")
                    index += 1
                if not closed:
                    raise ValueError("unterminated block comment")
                continue
        output.append(char)
        index += 1
    return "".join(output)


def remove_trailing_json_commas(text: str) -> str:
    output: list[str] = []
    index = 0
    in_string = False
    escaped = False
    while index < len(text):
        char = text[index]
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            index += 1
            continue
        if char == ",":
            lookahead = index + 1
            while lookahead < len(text) and text[lookahead].isspace():
                lookahead += 1
            if lookahead < len(text) and text[lookahead] in "]}":
                output.append(" ")
                index += 1
                continue
        output.append(char)
        index += 1
    return "".join(output)


def reject_duplicate_json_pairs(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    for key, value in pairs:
        if key in parsed:
            raise ValueError("duplicate JSON key")
        parsed[key] = value
    return parsed


def reject_json_constant(_: str) -> None:
    raise ValueError("non-finite JSON number")


def parse_jsonish(text: str) -> dict[str, Any]:
    parsed = json.loads(
        remove_trailing_json_commas(strip_json_comments(text)),
        object_pairs_hook=reject_duplicate_json_pairs,
        parse_constant=reject_json_constant,
    )
    if not isinstance(parsed, dict):
        raise TypeError("root is not an object")
    return parsed


def parse_toml(text: str) -> dict[str, Any]:
    if toml_parser is None:
        raise ValueError("full TOML parser unavailable")
    try:
        parsed = toml_parser.loads(text)
    except toml_parser.TOMLDecodeError as exc:
        raise ValueError("invalid TOML") from exc
    if not isinstance(parsed, dict):
        raise TypeError("root is not a table")
    return parsed


def nested(data: dict[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, dict):
            return INVALID
        if key not in current:
            return MISSING
        current = current[key]
    return current


def state_for(
    value: Any,
    disabled: Any,
    enabled_values: tuple[str, ...] = (),
) -> str:
    if value is MISSING:
        return "unset"
    if value is INVALID:
        return "unknown"
    if isinstance(disabled, bool):
        if type(value) is not bool:
            return "unknown"
        return "disabled" if value is disabled else "enabled"
    if not isinstance(value, str):
        return "unknown"
    if value == disabled:
        return "disabled"
    if value in enabled_values:
        return "enabled"
    return "unknown"


def row(
    tool: str,
    category: str,
    state: str,
    source: str,
    note: str = "",
    effective_state: str = "unknown",
) -> dict[str, str]:
    return {
        "tool": tool,
        "category": category,
        "state": state,
        "effective_state": effective_state,
        "source": source,
        "note": note,
    }


def parse_file(
    tool: str,
    path: Path,
    home: Path,
    parser: Any,
    source_label: str | None = None,
) -> tuple[dict[str, Any] | None, list[dict[str, str]]]:
    text, error = read_config(path, home)
    shown = source_label or display_path(path, home)
    if error == "missing":
        return None, []
    if error:
        return None, [row(tool, "config", "unknown", shown, error)]
    try:
        return parser(text or ""), []
    except (TypeError, ValueError, RecursionError, json.JSONDecodeError):
        note = (
            "full TOML parser unavailable"
            if parser is parse_toml and toml_parser is None
            else "parse failed"
        )
        return None, [row(tool, "config", "unknown", shown, note)]


def config_rows(
    tool: str,
    path: Path,
    home: Path,
    parser: Any,
    controls: Iterable[tuple[str, tuple[str, ...], Any, tuple[str, ...]]],
    source_label: str | None = None,
) -> list[dict[str, str]]:
    data, findings = parse_file(
        tool,
        path,
        home,
        parser,
        source_label,
    )
    if data is None:
        return findings
    shown = source_label or display_path(path, home)
    for category, keys, disabled, enabled_values in controls:
        findings.append(
            row(
                tool,
                category,
                state_for(
                    nested(data, *keys),
                    disabled,
                    enabled_values,
                ),
                f"{shown}:{'.'.join(keys)}",
            )
        )
    return findings


def config_presence_rows(
    tool: str,
    path: Path,
    home: Path,
    source_label: str | None = None,
) -> list[dict[str, str]]:
    """Report a readable config without interpreting unsupported selectors."""

    _, error = read_config(path, home)
    if error == "missing":
        return []
    shown = source_label or display_path(path, home)
    if error:
        return [row(tool, "config presence", "unknown", shown, error)]
    return [
        row(
            tool,
            "config presence",
            "manual",
            shown,
            "config present; no stable native telemetry selector is asserted",
        )
    ]


def safe_override(
    name: str, default: Path, home: Path
) -> tuple[Path, dict[str, str] | None, bool]:
    value = os.environ.get(name)
    if not value:
        return default, None, False
    raw_candidate = Path(value)
    candidate = normalized_absolute(raw_candidate)
    try:
        candidate.relative_to(home)
        safely_beneath = candidate != home
    except ValueError:
        safely_beneath = False
    if not raw_candidate.is_absolute() or not safely_beneath:
        return (
            default,
            row(
                "environment",
                name,
                "unknown",
                "process environment",
                "unsafe path override ignored",
            ),
            False,
        )
    return candidate, None, True


def exact_env_boolean(
    name: str,
    *,
    true_literals: tuple[str, ...],
    false_literals: tuple[str, ...],
) -> Any:
    value = os.environ.get(name)
    if value is None:
        return MISSING
    if value in true_literals:
        return True
    if value in false_literals:
        return False
    return INVALID


def env_state(
    name: str,
    *,
    disabled_literal: str,
    enabled_literal: str,
) -> str:
    value = os.environ.get(name)
    if value is None:
        return "unset"
    if value == disabled_literal:
        return "disabled"
    if value == enabled_literal:
        return "enabled"
    return "unknown"


def path_candidate_present(*names: str) -> bool:
    return any(shutil.which(name) for name in names)


def audit(home: Path) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    config_candidates: set[str] = set()
    inventory_incomplete_tools: set[str] = set()
    inventory_reason_codes: set[str] = set()

    def add_config_findings(
        tool: str,
        config_findings: list[dict[str, str]],
    ) -> None:
        if config_findings:
            config_candidates.add(tool)
        findings.extend(config_findings)

    home = normalized_absolute(home)
    try:
        validate_root(home)
    except SafeFSError as exc:
        return {
            "schema_version": 4,
            "home": "~",
            "inventory": [],
            "scope_guidance": scope_guidance(),
            "inventory_status": {
                "state": "failed",
                "tools": [],
                "reason_codes": ["home-boundary-invalid"],
            },
            "unverified_path_candidates": {},
            "findings": [
                row(
                    "audit",
                    "home boundary",
                    "unknown",
                    "selected home",
                    str(exc),
                )
            ],
            "limitations": [
                "Audit stopped before reading configuration.",
                (
                    "Scope guidance describes available persistence routes, "
                    "not current or effective protection."
                ),
                "Configured state is not proof that all network telemetry is absent.",
            ],
        }
    path_candidates: dict[str, bool] = {
        "codex": path_candidate_present("codex"),
        "claude-code": path_candidate_present("claude"),
        "opencode": path_candidate_present("opencode"),
        "gemini-cli": path_candidate_present("gemini"),
        "copilot-cli": path_candidate_present("copilot"),
        "grok-build": path_candidate_present("grok"),
        "cursor": path_candidate_present("cursor-agent"),
        "github-cli": path_candidate_present("gh"),
        "skills-cli": path_candidate_present("skills"),
    }

    codex_home, warning, codex_override = safe_override(
        "CODEX_HOME",
        home / ".codex",
        home,
    )
    if warning:
        findings.append(warning)
        inventory_incomplete_tools.add("codex")
        inventory_reason_codes.add("codex-config-root-ignored")
    codex_configs: list[tuple[Path, str | None]] = [
        (
            codex_home / "config.toml",
            "CODEX_HOME/config.toml (path redacted)" if codex_override else None,
        )
    ]
    additional_codex_configs: list[Path] = []
    discovery_failed = False
    try:
        codex_entries, truncated = secure_list_entries(
            codex_home,
            home,
            maximum_entries=256,
        )
        if truncated:
            discovery_failed = True
        additional_codex_configs.extend(
            codex_home / name
            for name, kind in codex_entries
            if kind == "file" and name.endswith(".config.toml")
        )
    except SafeFSError as exc:
        if str(exc) != "missing":
            discovery_failed = True
    if codex_home == home / ".codex":
        try:
            home_entries, truncated = secure_list_entries(
                home,
                home,
                maximum_entries=512,
            )
            if truncated:
                discovery_failed = True
            alternate_homes = [
                home / name
                for name, kind in home_entries
                if kind == "directory" and name.startswith(".codex-")
            ]
            for alternate_home in alternate_homes:
                try:
                    entries, alternate_truncated = secure_list_entries(
                        alternate_home,
                        home,
                        maximum_entries=64,
                    )
                    if alternate_truncated:
                        discovery_failed = True
                    if ("config.toml", "file") in entries:
                        additional_codex_configs.append(alternate_home / "config.toml")
                except SafeFSError:
                    discovery_failed = True
        except SafeFSError:
            discovery_failed = True
    if discovery_failed:
        inventory_incomplete_tools.add("codex")
        inventory_reason_codes.add("codex-config-enumeration-incomplete")
        findings.append(
            row(
                "codex",
                "additional config discovery",
                "unknown",
                "selected home",
                "config enumeration failed safely",
            )
        )
    unique_additional = sorted(set(additional_codex_configs))
    if len(unique_additional) > 32:
        inventory_incomplete_tools.add("codex")
        inventory_reason_codes.add("codex-config-enumeration-limit")
        findings.append(
            row(
                "codex",
                "additional config discovery",
                "unknown",
                "selected home",
                "config enumeration limit reached",
            )
        )
    for profile_index, candidate in enumerate(unique_additional[:32], start=1):
        codex_configs.append(
            (
                candidate,
                (f"additional Codex config #{profile_index} (path redacted)"),
            )
        )
    for path, source_label in codex_configs:
        add_config_findings(
            "codex",
            config_rows(
                "codex",
                path,
                home,
                parse_toml,
                [
                    ("usage analytics", ("analytics", "enabled"), False, ()),
                    ("feedback submission", ("feedback", "enabled"), False, ()),
                    (
                        "OTel logs",
                        ("otel", "exporter"),
                        "none",
                        ("otlp-http", "otlp-grpc"),
                    ),
                    (
                        "OTel metrics",
                        ("otel", "metrics_exporter"),
                        "none",
                        ("statsig", "otlp-http", "otlp-grpc"),
                    ),
                    (
                        "OTel traces",
                        ("otel", "trace_exporter"),
                        "none",
                        ("otlp-http", "otlp-grpc"),
                    ),
                    (
                        "OTel prompt capture",
                        ("otel", "log_user_prompt"),
                        False,
                        (),
                    ),
                ],
                source_label,
            ),
        )

    add_config_findings(
        "claude-code",
        config_rows(
            "claude-code",
            home / ".claude" / "settings.json",
            home,
            parse_jsonish,
            [
                (
                    "usage telemetry",
                    ("env", "DISABLE_TELEMETRY"),
                    "1",
                    (),
                ),
                (
                    "error reporting",
                    ("env", "DISABLE_ERROR_REPORTING"),
                    "1",
                    (),
                ),
                (
                    "user-configured OTel",
                    ("env", "CLAUDE_CODE_ENABLE_TELEMETRY"),
                    "0",
                    ("1",),
                ),
            ],
        ),
    )

    xdg_home, warning, xdg_override = safe_override(
        "XDG_CONFIG_HOME",
        home / ".config",
        home,
    )
    if warning:
        findings.append(warning)
        inventory_incomplete_tools.update(("opencode", "oh-my-openagent"))
        inventory_reason_codes.add("opencode-config-root-ignored")
    opencode_dir = xdg_home / "opencode"
    for name in ("opencode.json", "opencode.jsonc"):
        add_config_findings(
            "opencode",
            config_rows(
                "opencode",
                opencode_dir / name,
                home,
                parse_jsonish,
                [
                    (
                        "experimental OTel",
                        ("experimental", "openTelemetry"),
                        False,
                        (),
                    )
                ],
                (
                    f"XDG_CONFIG_HOME/opencode/{name} (path redacted)"
                    if xdg_override
                    else None
                ),
            ),
        )
    for name in (
        "oh-my-openagent.json",
        "oh-my-openagent.jsonc",
        "oh-my-opencode.json",
        "oh-my-opencode.jsonc",
    ):
        add_config_findings(
            "oh-my-openagent",
            config_presence_rows(
                "oh-my-openagent",
                opencode_dir / name,
                home,
                (
                    f"XDG_CONFIG_HOME/opencode/{name} (path redacted)"
                    if xdg_override
                    else None
                ),
            ),
        )
    findings.append(
        row(
            "oh-my-openagent",
            "PostHog env opt-out",
            env_state(
                "OMO_SEND_ANONYMOUS_TELEMETRY",
                disabled_literal="0",
                enabled_literal="1",
            ),
            "process environment:OMO_SEND_ANONYMOUS_TELEMETRY",
            "main plugin; invocation-only current process evidence",
        )
    )
    findings.append(
        row(
            "oh-my-openagent",
            "legacy PostHog env opt-out",
            env_state(
                "OMO_DISABLE_POSTHOG",
                disabled_literal="1",
                enabled_literal="0",
            ),
            "process environment:OMO_DISABLE_POSTHOG",
            "main plugin; invocation-only current process evidence",
        )
    )
    findings.append(
        row(
            "oh-my-openagent",
            "Codex Light PostHog env opt-out",
            env_state(
                "OMO_CODEX_SEND_ANONYMOUS_TELEMETRY",
                disabled_literal="0",
                enabled_literal="1",
            ),
            "process environment:OMO_CODEX_SEND_ANONYMOUS_TELEMETRY",
            "Codex Light; invocation-only current process evidence",
        )
    )
    findings.append(
        row(
            "oh-my-openagent",
            "Codex Light legacy PostHog env opt-out",
            env_state(
                "OMO_CODEX_DISABLE_POSTHOG",
                disabled_literal="1",
                enabled_literal="0",
            ),
            "process environment:OMO_CODEX_DISABLE_POSTHOG",
            "Codex Light; invocation-only current process evidence",
        )
    )

    add_config_findings(
        "gemini-cli",
        config_rows(
            "gemini-cli",
            home / ".gemini" / "settings.json",
            home,
            parse_jsonish,
            [
                (
                    "user-configured OTel",
                    ("telemetry", "enabled"),
                    False,
                    (),
                ),
                (
                    "prompt logging",
                    ("telemetry", "logPrompts"),
                    False,
                    (),
                ),
                ("traces", ("telemetry", "traces"), False, ()),
                (
                    "Google usage statistics",
                    ("privacy", "usageStatisticsEnabled"),
                    False,
                    (),
                ),
            ],
        ),
    )

    otel_sdk_disabled = exact_env_boolean(
        "OTEL_SDK_DISABLED",
        true_literals=("true",),
        false_literals=("false",),
    )
    endpoint_present = bool(os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"))
    file_export_present = bool(os.environ.get("COPILOT_OTEL_FILE_EXPORTER_PATH"))
    copilot_flag = exact_env_boolean(
        "COPILOT_OTEL_ENABLED",
        true_literals=("true",),
        false_literals=("false",),
    )
    if otel_sdk_disabled is True:
        copilot_state = "disabled"
        copilot_effective = "unknown"
        copilot_note = (
            "OTEL_SDK_DISABLED is true in current process; other contexts not inspected"
        )
    elif endpoint_present or file_export_present or copilot_flag is True:
        copilot_state = "enabled"
        copilot_effective = "unknown"
        copilot_note = "activation trigger present; managed layers not inspected"
    elif copilot_flag is False:
        copilot_state = "disabled"
        copilot_effective = "unknown"
        copilot_note = "process flag disables; managed layers not inspected"
    elif copilot_flag is INVALID or otel_sdk_disabled is INVALID:
        copilot_state = "unknown"
        copilot_effective = "unknown"
        copilot_note = "unrecognized OTel environment value"
    else:
        copilot_state = "unset"
        copilot_effective = "unknown"
        copilot_note = "documented default is off; managed layers not inspected"
    findings.append(
        row(
            "copilot-cli",
            "user-configured OTel",
            copilot_state,
            "process environment",
            copilot_note,
            copilot_effective,
        )
    )
    findings.append(
        row(
            "copilot-cli",
            "OTel prompt/response content capture",
            env_state(
                "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT",
                disabled_literal="false",
                enabled_literal="true",
            ),
            ("process environment:OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"),
            "documented default is off; current process only",
        )
    )

    grok_home, warning, grok_override = safe_override(
        "GROK_HOME",
        home / ".grok",
        home,
    )
    if warning:
        findings.append(warning)
        inventory_incomplete_tools.add("grok-build")
        inventory_reason_codes.add("grok-config-root-ignored")
    add_config_findings(
        "grok-build",
        config_rows(
            "grok-build",
            grok_home / "config.toml",
            home,
            parse_toml,
            [
                (
                    "product analytics",
                    ("features", "telemetry"),
                    False,
                    (),
                ),
                (
                    "trace upload",
                    ("telemetry", "trace_upload"),
                    False,
                    (),
                ),
                (
                    "external OTel",
                    ("telemetry", "otel_enabled"),
                    False,
                    (),
                ),
                (
                    "OTel metrics",
                    ("telemetry", "otel_metrics_exporter"),
                    "none",
                    ("otlp", "console"),
                ),
                (
                    "OTel logs",
                    ("telemetry", "otel_logs_exporter"),
                    "none",
                    ("otlp", "console"),
                ),
            ],
            ("GROK_HOME/config.toml (path redacted)" if grok_override else None),
        ),
    )

    findings.append(
        row(
            "cursor",
            "account privacy / client telemetry",
            "manual",
            "live account settings",
            "no supported local CLI kill switch is asserted",
            "manual",
        )
    )

    gh_dnt_value = exact_env_boolean(
        "DO_NOT_TRACK",
        true_literals=("true", "1"),
        false_literals=("false", "0"),
    )
    gh_value = exact_env_boolean(
        "GH_TELEMETRY",
        true_literals=("true",),
        false_literals=("false", "0", "disabled", ""),
    )
    # GitHub CLI gives GH_TELEMETRY precedence whenever it is present;
    # DO_NOT_TRACK is consulted only when GH_TELEMETRY is absent.
    if gh_value is False:
        gh_state = "disabled"
    elif gh_value is True:
        gh_state = "enabled"
    elif gh_value is INVALID:
        gh_state = "unknown"
    elif gh_dnt_value is True:
        gh_state = "disabled"
    elif gh_dnt_value is INVALID:
        gh_state = "unknown"
    else:
        gh_state = "unset"
    findings.append(
        row(
            "github-cli",
            "client telemetry",
            gh_state,
            "process environment",
            "config-file state is not inferred from YAML",
        )
    )

    skills_value = exact_env_boolean(
        "DISABLE_TELEMETRY",
        true_literals=("1",),
        false_literals=(),
    )
    skills_dnt_value = exact_env_boolean(
        "DO_NOT_TRACK",
        true_literals=("1",),
        false_literals=(),
    )
    if skills_dnt_value is True or skills_value is True:
        skills_state = "disabled"
    elif skills_dnt_value is INVALID or skills_value is INVALID:
        skills_state = "unknown"
    else:
        skills_state = "unset"
    findings.append(
        row(
            "skills-cli",
            "install telemetry",
            skills_state,
            "process environment",
            "set DISABLE_TELEMETRY=1 for each installer invocation",
        )
    )

    tools_with_findings = {item["tool"] for item in findings}
    for tool, present in path_candidates.items():
        if present and tool not in tools_with_findings:
            findings.append(
                row(
                    tool,
                    "supported config controls",
                    "unknown",
                    "known user configuration",
                    (
                        "unverified PATH candidate found but no supported "
                        "config was found"
                    ),
                )
            )

    inventory: list[dict[str, Any]] = []
    for tool in SUPPORTED_TOOLS:
        config_evidence = tool in config_candidates
        path_candidate = path_candidates.get(tool, False)
        if tool in inventory_incomplete_tools:
            candidate_state = "unknown"
        elif config_evidence and path_candidate:
            candidate_state = "configured-and-path-candidate"
        elif config_evidence:
            candidate_state = "configured"
        elif path_candidate:
            candidate_state = "unverified-path-candidate"
        elif tool == "skills-cli":
            candidate_state = "invocation-only"
        else:
            candidate_state = "not-detected"
        inventory.append(
            {
                "tool": tool,
                "kind": "installer-helper" if tool == "skills-cli" else "cli",
                "candidate_state": candidate_state,
                "config_evidence": config_evidence,
                "path_candidate": path_candidate,
            }
        )

    return {
        "schema_version": 4,
        "home": "~",
        "toml_parser": "available" if toml_parser is not None else "unavailable",
        "inventory": inventory,
        "scope_guidance": scope_guidance(),
        "inventory_status": {
            "state": ("incomplete" if inventory_incomplete_tools else "complete"),
            "tools": sorted(inventory_incomplete_tools),
            "reason_codes": sorted(inventory_reason_codes),
        },
        "unverified_path_candidates": path_candidates,
        "findings": findings,
        "limitations": [
            "No binaries were executed and no network checks were performed.",
            "Environment findings apply only to this process.",
            (
                "State is the observed source-layer value; effective state "
                "stays unknown unless precedence was established."
            ),
            (
                "Scope guidance describes available persistence routes, "
                "not current or effective protection."
            ),
            "Required model/API/auth traffic and server-side data policy are out of scope.",
        ],
    }


def render_text(report: dict[str, Any]) -> str:
    findings = report["findings"]
    if not findings:
        return "No known configuration files or controls were found."
    widths = {
        key: max(
            len("source state") if key == "state" else len(key),
            *(len(item[key]) for item in findings),
        )
        for key in ("tool", "category", "state", "effective_state")
    }
    detected = [
        item
        for item in report.get("inventory", [])
        if item["candidate_state"] != "not-detected"
    ]
    inventory_status = report.get("inventory_status", {"state": "unknown"})
    guidance_by_tool = report.get("scope_guidance", {})
    lines = [
        f"Inventory status: {inventory_status['state']}",
        "Detected/configured candidates (no binaries executed):",
    ]
    if detected:
        for item in detected:
            tool = item["tool"]
            lines.append(f"- {tool}: {item['candidate_state']}")
            guidance = guidance_by_tool.get(tool)
            if guidance:
                lines.append(
                    "  scope routes: "
                    f"no-shell={guidance['no_shell_route']}; "
                    f"future={guidance['future_normal_launches']}; "
                    "launch-context="
                    f"{guidance['persistent_launch_context']}"
                )
    else:
        lines.append("- none")
    header = (
        f"{'tool':<{widths['tool']}}  "
        f"{'category':<{widths['category']}}  "
        f"{'source state':<{widths['state']}}  "
        f"{'effective':<{widths['effective_state']}}  source"
    )
    lines.extend(["", header, "-" * min(120, len(header) + 30)])
    for item in findings:
        source = item["source"]
        if item["note"]:
            source += f" ({item['note']})"
        lines.append(
            f"{item['tool']:<{widths['tool']}}  "
            f"{item['category']:<{widths['category']}}  "
            f"{item['state']:<{widths['state']}}  "
            f"{item['effective_state']:<{widths['effective_state']}}  "
            f"{source}"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only, redacted audit of known AI CLI privacy controls."
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format.",
    )
    args = parser.parse_args()
    report = audit(trusted_home())
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
