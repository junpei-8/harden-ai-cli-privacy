"""Race-resistant local filesystem helpers for the bundled privacy scripts."""

from __future__ import annotations

import ctypes
import errno
import os
import stat
import sys
from dataclasses import dataclass
from pathlib import Path


class SafeFSError(Exception):
    """A redacted filesystem safety error."""


@dataclass(frozen=True)
class SecureRead:
    data: bytes
    stat: os.stat_result


def trusted_home() -> Path:
    """Return the account database home on POSIX, ignoring an ambient HOME."""

    if os.name == "posix":
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir).absolute()
    return Path.home().absolute()


def normalized_absolute(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def check_control_characters(path: Path) -> None:
    if any(ord(char) < 32 or ord(char) == 127 for char in str(path)):
        raise SafeFSError("path contains control characters")


def relative_parts(path: Path, root: Path) -> tuple[str, ...]:
    normalized_path = normalized_absolute(path)
    normalized_root = normalized_absolute(root)
    check_control_characters(normalized_path)
    check_control_characters(normalized_root)
    if normalized_root == normalized_root.parent:
        raise SafeFSError("selected home is a filesystem root")
    try:
        parts = normalized_path.relative_to(normalized_root).parts
    except ValueError:
        raise SafeFSError("path is outside the selected home") from None
    if not parts:
        raise SafeFSError("target cannot be the selected home")
    return parts


def required_open_flags(*, directory: bool) -> int:
    if os.name != "posix" or not all(
        hasattr(os, name) for name in ("O_NOFOLLOW", "O_CLOEXEC")
    ):
        raise SafeFSError("secure descriptor operations are unavailable")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    if directory:
        if not hasattr(os, "O_DIRECTORY"):
            raise SafeFSError("secure directory operations are unavailable")
        flags |= os.O_DIRECTORY
    elif hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    return flags


def validate_owned_directory(
    info: os.stat_result,
    *,
    private: bool,
) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise SafeFSError("path component is not a directory")
    if info.st_uid != os.getuid():
        raise SafeFSError("directory is not owned by the current user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise SafeFSError("directory is group/world-writable")
    if private and info.st_mode & (
        stat.S_IRGRP
        | stat.S_IWGRP
        | stat.S_IXGRP
        | stat.S_IROTH
        | stat.S_IWOTH
        | stat.S_IXOTH
    ):
        raise SafeFSError("directory is not private")


def darwin_has_extended_acl(descriptor: int) -> bool:
    libc = ctypes.CDLL(None, use_errno=True)
    acl_get_fd_np = libc.acl_get_fd_np
    acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
    acl_get_fd_np.restype = ctypes.c_void_p
    acl_get_entry = libc.acl_get_entry
    acl_get_entry.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    acl_get_entry.restype = ctypes.c_int
    acl_free = libc.acl_free
    acl_free.argtypes = [ctypes.c_void_p]
    acl_free.restype = ctypes.c_int

    acl_type_extended = 0x00000100
    acl_first_entry = 0
    ctypes.set_errno(0)
    acl = acl_get_fd_np(descriptor, acl_type_extended)
    if not acl:
        acl_errno = ctypes.get_errno()
        if acl_errno == errno.ENOENT:
            return False
        raise SafeFSError("extended ACL inspection failed")

    entry = ctypes.c_void_p()
    ctypes.set_errno(0)
    result = acl_get_entry(acl, acl_first_entry, ctypes.byref(entry))
    entry_errno = ctypes.get_errno()
    free_result = acl_free(acl)
    if free_result != 0:
        raise SafeFSError("extended ACL inspection failed")
    if result == 0:
        return True
    if result == -1 and entry_errno in (errno.EINVAL, errno.ENOENT):
        return False
    raise SafeFSError("extended ACL inspection failed")


def linux_has_extended_acl(descriptor: int) -> bool:
    try:
        attributes = os.listxattr(descriptor)
    except AttributeError:
        raise SafeFSError("extended ACL inspection is unavailable") from None
    except OSError:
        raise SafeFSError("extended ACL inspection failed") from None
    return any("acl" in os.fsdecode(name).casefold() for name in attributes)


def validate_no_extended_acl(descriptor: int) -> None:
    if sys.platform == "darwin":
        present = darwin_has_extended_acl(descriptor)
    elif sys.platform.startswith("linux"):
        present = linux_has_extended_acl(descriptor)
    else:
        raise SafeFSError("extended ACL inspection is unavailable")
    if present:
        raise SafeFSError("extended ACL present")


def open_root(root: Path) -> int:
    normalized_root = normalized_absolute(root)
    check_control_characters(normalized_root)
    if normalized_root == normalized_root.parent:
        raise SafeFSError("selected home is a filesystem root")
    try:
        descriptor = os.open(
            normalized_root,
            required_open_flags(directory=True),
        )
    except FileNotFoundError:
        raise SafeFSError("selected home is missing") from None
    except OSError:
        raise SafeFSError("selected home cannot be opened safely") from None
    try:
        validate_owned_directory(os.fstat(descriptor), private=False)
    except (OSError, SafeFSError):
        os.close(descriptor)
        raise
    return descriptor


def validate_root(root: Path) -> None:
    descriptor = open_root(root)
    os.close(descriptor)


def open_child_directory(parent_descriptor: int, name: str) -> int:
    try:
        descriptor = os.open(
            name,
            required_open_flags(directory=True),
            dir_fd=parent_descriptor,
        )
    except FileNotFoundError:
        raise SafeFSError("missing") from None
    except OSError:
        raise SafeFSError("directory cannot be opened safely") from None
    try:
        validate_owned_directory(os.fstat(descriptor), private=False)
        validate_no_extended_acl(descriptor)
    except (OSError, SafeFSError):
        os.close(descriptor)
        raise
    return descriptor


def secure_list_entries(
    directory: Path,
    root: Path,
    *,
    maximum_entries: int,
) -> tuple[list[tuple[str, str]], bool]:
    normalized_directory = normalized_absolute(directory)
    normalized_root = normalized_absolute(root)
    descriptors = [open_root(normalized_root)]
    try:
        if normalized_directory != normalized_root:
            for part in relative_parts(normalized_directory, normalized_root):
                descriptors.append(open_child_directory(descriptors[-1], part))
        entries: list[tuple[str, str]] = []
        truncated = False
        try:
            with os.scandir(descriptors[-1]) as iterator:
                for entry in iterator:
                    if len(entries) >= maximum_entries:
                        truncated = True
                        break
                    check_control_characters(Path(entry.name))
                    try:
                        if entry.is_file(follow_symlinks=False):
                            kind = "file"
                        elif entry.is_dir(follow_symlinks=False):
                            kind = "directory"
                        else:
                            kind = "other"
                    except OSError:
                        raise SafeFSError("directory entry inspection failed") from None
                    entries.append((entry.name, kind))
        except OSError:
            raise SafeFSError("directory enumeration failed") from None
        return entries, truncated
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def secure_read_bytes(
    path: Path,
    root: Path,
    *,
    maximum_bytes: int,
) -> SecureRead:
    parts = relative_parts(path, root)
    descriptors = [open_root(root)]
    try:
        for part in parts[:-1]:
            descriptors.append(open_child_directory(descriptors[-1], part))
        parent_descriptor = descriptors[-1]
        try:
            file_descriptor = os.open(
                parts[-1],
                required_open_flags(directory=False),
                dir_fd=parent_descriptor,
            )
        except FileNotFoundError:
            raise SafeFSError("missing") from None
        except OSError:
            raise SafeFSError("file cannot be opened safely") from None
        try:
            before = os.fstat(file_descriptor)
            if not stat.S_ISREG(before.st_mode):
                raise SafeFSError("not a regular file")
            if before.st_uid != os.getuid():
                raise SafeFSError("not owned by the current user")
            if before.st_nlink != 1:
                raise SafeFSError("hard-linked file")
            if before.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise SafeFSError("file is group/world-writable")
            validate_no_extended_acl(file_descriptor)
            if before.st_size > maximum_bytes:
                raise SafeFSError("file too large")

            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(
                    file_descriptor,
                    min(65536, maximum_bytes + 1 - total),
                )
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > maximum_bytes:
                    raise SafeFSError("file too large")

            after = os.fstat(file_descriptor)
            try:
                named = os.stat(
                    parts[-1],
                    dir_fd=parent_descriptor,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                raise SafeFSError("file changed during read") from None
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
                raise SafeFSError("file changed during read")
            return SecureRead(b"".join(chunks), after)
        finally:
            os.close(file_descriptor)
    except OSError:
        raise SafeFSError("file could not be read safely") from None
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def secure_read_text(
    path: Path,
    root: Path,
    *,
    maximum_bytes: int,
) -> tuple[str, os.stat_result]:
    result = secure_read_bytes(path, root, maximum_bytes=maximum_bytes)
    try:
        text = result.data.decode("utf-8")
    except UnicodeError:
        raise SafeFSError("unreadable UTF-8") from None
    return text, result.stat
