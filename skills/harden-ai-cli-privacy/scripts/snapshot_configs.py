"""Create private byte-exact snapshots of explicitly named config files."""

from __future__ import annotations

import sys

if __name__ == "__main__":
    if (
        not sys.flags.isolated
        or not sys.flags.no_site
        or not sys.flags.dont_write_bytecode
    ):
        print(
            "snapshot refused: use a provenance-checked absolute Python with -I -S -B",
            file=sys.stderr,
        )
        raise SystemExit(2)

import argparse
import hashlib
import json
import os
import secrets
import stat
import types
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

if __name__ == "__main__" and not os.path.isabs(sys.executable):
    print("snapshot refused: Python interpreter path is not absolute", file=sys.stderr)
    raise SystemExit(2)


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
        module_name = "_harden_ai_cli_privacy_safe_fs_snapshot"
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
            "_harden_ai_cli_privacy_safe_fs_snapshot",
            None,
        )
        raise RuntimeError("bundled helper could not be loaded safely") from None


try:
    _safe_fs = load_bundled_safe_fs()
except RuntimeError:
    if __name__ == "__main__":
        print(
            "snapshot refused: bundled helper failed safety verification",
            file=sys.stderr,
        )
        raise SystemExit(2) from None
    raise
SafeFSError = _safe_fs.SafeFSError
normalized_absolute = _safe_fs.normalized_absolute
open_root = _safe_fs.open_root
relative_parts = _safe_fs.relative_parts
required_open_flags = _safe_fs.required_open_flags
secure_read_bytes = _safe_fs.secure_read_bytes
trusted_home = _safe_fs.trusted_home
validate_no_extended_acl = _safe_fs.validate_no_extended_acl
validate_owned_directory = _safe_fs.validate_owned_directory

MAX_CONFIG_BYTES = 10 * 1024 * 1024


class SnapshotError(Exception):
    """A redacted refusal or snapshot failure."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fsync_directory_descriptor(descriptor: int) -> None:
    os.fsync(descriptor)


def open_or_create_private_state_dir(
    state_dir: Path,
    home: Path,
) -> tuple[list[int], int]:
    if normalized_absolute(state_dir) == normalized_absolute(home):
        raise SnapshotError("state directory cannot be the selected home")
    parts = relative_parts(state_dir, home)
    if len(parts) < 2 or parts[-2:] != (
        "harden-ai-cli-privacy",
        "backups",
    ):
        raise SnapshotError("state directory must end in harden-ai-cli-privacy/backups")

    descriptors = [open_root(home)]
    try:
        for index, part in enumerate(parts):
            parent_descriptor = descriptors[-1]
            created = False
            try:
                descriptor = os.open(
                    part,
                    required_open_flags(directory=True),
                    dir_fd=parent_descriptor,
                )
            except FileNotFoundError:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=parent_descriptor)
                    created = True
                    fsync_directory_descriptor(parent_descriptor)
                    descriptor = os.open(
                        part,
                        required_open_flags(directory=True),
                        dir_fd=parent_descriptor,
                    )
                except OSError:
                    raise SnapshotError(
                        "state directory cannot be created safely"
                    ) from None
            except OSError:
                raise SnapshotError("state directory cannot be opened safely") from None

            try:
                validate_owned_directory(
                    os.fstat(descriptor),
                    private=index == len(parts) - 1,
                )
                validate_no_extended_acl(descriptor)
                if created and stat.S_IMODE(os.fstat(descriptor).st_mode) != 0o700:
                    raise SnapshotError("new state directory did not receive mode 0700")
            except (OSError, SafeFSError, SnapshotError):
                os.close(descriptor)
                raise
            descriptors.append(descriptor)
        return descriptors, descriptors[-1]
    except (OSError, SafeFSError, SnapshotError):
        for descriptor in reversed(descriptors):
            os.close(descriptor)
        raise


def create_transaction_directory(
    state_descriptor: int,
) -> tuple[str, int]:
    for _ in range(8):
        transaction_id = (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            + "-"
            + secrets.token_hex(8)
        )
        try:
            os.mkdir(
                transaction_id,
                mode=0o700,
                dir_fd=state_descriptor,
            )
        except FileExistsError:
            continue
        except OSError:
            raise SnapshotError(
                "transaction directory cannot be created safely"
            ) from None
        fsync_directory_descriptor(state_descriptor)
        descriptor: int | None = None
        try:
            descriptor = os.open(
                transaction_id,
                required_open_flags(directory=True),
                dir_fd=state_descriptor,
            )
            validate_owned_directory(os.fstat(descriptor), private=True)
            validate_no_extended_acl(descriptor)
        except (OSError, SafeFSError):
            if descriptor is not None:
                os.close(descriptor)
            raise SnapshotError(
                "transaction directory cannot be opened safely"
            ) from None
        assert descriptor is not None
        return transaction_id, descriptor
    raise SnapshotError("could not allocate a unique transaction")


def write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise SnapshotError("short write while creating snapshot")
        view = view[written:]


def write_new_private_file(
    parent_descriptor: int,
    name: str,
    data: bytes,
) -> None:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        descriptor = os.open(
            name,
            flags,
            0o600,
            dir_fd=parent_descriptor,
        )
    except OSError:
        raise SnapshotError("snapshot file cannot be created safely") from None
    try:
        os.fchmod(descriptor, 0o600)
        write_all(descriptor, data)
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size != len(data)
        ):
            raise SnapshotError("snapshot file verification failed")
        try:
            validate_no_extended_acl(descriptor)
        except SafeFSError:
            raise SnapshotError("snapshot file inherited an extended ACL") from None
        os.lseek(descriptor, 0, os.SEEK_SET)
        verified = bytearray()
        while len(verified) < len(data):
            chunk = os.read(descriptor, min(65536, len(data) - len(verified)))
            if not chunk:
                break
            verified.extend(chunk)
        if bytes(verified) != data:
            raise SnapshotError("snapshot byte verification failed")
    finally:
        os.close(descriptor)


def snapshot(
    targets: list[Path],
    home: Path,
    state_dir: Path,
) -> dict[str, Any]:
    if not targets:
        raise SnapshotError("at least one target is required")

    home = normalized_absolute(home)
    state_dir = normalized_absolute(state_dir)
    normalized: list[tuple[Path, os.stat_result, bytes]] = []
    seen: set[Path] = set()
    try:
        for raw in targets:
            if not raw.is_absolute():
                raise SnapshotError("target must be an absolute path")
            path = normalized_absolute(raw)
            if path in seen:
                raise SnapshotError("duplicate target")
            seen.add(path)
            result = secure_read_bytes(
                path,
                home,
                maximum_bytes=MAX_CONFIG_BYTES,
            )
            normalized.append((path, result.stat, result.data))
    except SafeFSError as exc:
        raise SnapshotError(str(exc)) from None

    try:
        state_descriptors, state_descriptor = open_or_create_private_state_dir(
            state_dir,
            home,
        )
    except SafeFSError as exc:
        raise SnapshotError(str(exc)) from None
    except OSError:
        raise SnapshotError("state directory operation failed safely") from None

    transaction_descriptor: int | None = None
    transaction_id: str | None = None
    try:
        transaction_id, transaction_descriptor = create_transaction_directory(
            state_descriptor
        )
        entries: list[dict[str, Any]] = []
        for index, (path, info, data) in enumerate(normalized):
            backup_name = f"{index:03d}.bin"
            write_new_private_file(
                transaction_descriptor,
                backup_name,
                data,
            )
            entries.append(
                {
                    "original_path": str(path),
                    "backup_file": backup_name,
                    "sha256": sha256_bytes(data),
                    "size": len(data),
                    "mode": stat.S_IMODE(info.st_mode),
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                }
            )

        manifest = {
            "schema_version": 1,
            "transaction_id": transaction_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "state": "snapshotted",
            "entries": entries,
            "warning": (
                "Preimage backups may contain secrets. This helper does not "
                "perform writes, record postimages, or automate rollback."
            ),
        }
        manifest_data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        )
        write_new_private_file(
            transaction_descriptor,
            "manifest.json",
            manifest_data,
        )
        fsync_directory_descriptor(transaction_descriptor)
        fsync_directory_descriptor(state_descriptor)
        return {
            "transaction_id": transaction_id,
            "snapshot_dir": str(state_dir / transaction_id),
            "manifest": str(state_dir / transaction_id / "manifest.json"),
            "files": len(entries),
        }
    except (OSError, SafeFSError, SnapshotError) as exc:
        if transaction_id is not None:
            raise SnapshotError(
                "snapshot failed; incomplete private transaction retained: "
                f"{transaction_id}"
            ) from exc
        raise SnapshotError("snapshot failed safely") from exc
    finally:
        if transaction_descriptor is not None:
            os.close(transaction_descriptor)
        for descriptor in reversed(state_descriptors):
            os.close(descriptor)


def default_state_dir(home: Path) -> Path:
    return home / ".local" / "state" / "harden-ai-cli-privacy" / "backups"


def public_result(result: dict[str, Any]) -> dict[str, Any]:
    transaction_id = result["transaction_id"]
    relative = f"~/.local/state/harden-ai-cli-privacy/backups/{transaction_id}"
    return {
        "transaction_id": transaction_id,
        "snapshot_dir": relative,
        "manifest": f"{relative}/manifest.json",
        "files": result["files"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create private byte-exact snapshots of AI CLI config files."
    )
    parser.add_argument("targets", nargs="+", type=Path)
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
    )
    args = parser.parse_args()

    home = trusted_home()
    try:
        result = snapshot(
            args.targets,
            home,
            default_state_dir(home),
        )
    except SnapshotError as exc:
        print(f"snapshot refused: {exc}", file=sys.stderr)
        return 2

    shown = public_result(result)
    if args.format == "json":
        print(json.dumps(shown, indent=2, sort_keys=True))
    else:
        print(f"snapshot created: {shown['snapshot_dir']}")
        print(f"files: {shown['files']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
