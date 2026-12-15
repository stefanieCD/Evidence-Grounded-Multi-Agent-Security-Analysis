"""Bounded, local-only file tailing with caller-committed cursors.

No file is modified, no directory is watched, and no network or subprocess is
used. ``read_batch`` returns a proposed cursor; commit it only after processing
the whole returned batch and its notices. Reusing the old cursor replays a
failed batch. LF and CRLF are supported; an unterminated normal line is retained.

The anchor detects common copytruncate/rewrite cases, not arbitrary replacement
that reproduces the same anchor. An inode switch cannot prove that the old file
had no unread tail. Notices deliberately disclose those coverage limitations.
POSIX opens use directory descriptors and O_NOFOLLOW. Windows uses reparse-point
and identity checks; this is not a native Windows sandbox and has not yet been
validated on a Windows host.
"""

from dataclasses import asdict, dataclass
import codecs
import errno
import hashlib
import os
from pathlib import Path
import re
import stat


MAX_BYTES = 256 * 1024
MAX_LINES = 500
MAX_LINE_CHARS = 4096
MAX_ALLOWED_LINE_CHARS = 65536
ANCHOR_BYTES = 256
_EMPTY_ANCHOR = hashlib.sha256(b"").hexdigest()
_EXTENSIONS = {".log", ".json", ".jsonl", ".ndjson"}
_NAMES = {"auth.log", "syslog", "messages", "secure"}
_PRIVATE_DIRS = {".data", ".ssh", ".aws", ".azure", ".kube", ".gnupg", ".git", ".config", ".codex", ".docker"}
_PRIVATE_FILES = {"auth.json", "cookies.json", "session.json"}
_PRIVATE_NAME = re.compile(r"(^|[._-])(settings?|configs?|credentials?|secrets?|tokens?|api[_-]?keys?|private[_-]?keys?|service[_-]?accounts?)([._-]|$)", re.I)


class CollectorError(ValueError):
    """A failed poll supplies no next cursor and never changes its input cursor."""

    def __init__(self, code, message, *, byte_offset=None):
        super().__init__(message)
        self.code = code
        self.byte_offset = byte_offset


@dataclass(frozen=True)
class SourceCursor:
    dev: int
    inode: int
    offset: int
    last_anchor: str
    observed_size: int
    line: object = 0
    generation: int = 0
    skip_until_newline: bool = False
    version: int = 1

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, value):
        if isinstance(value, cls):
            value = value.to_dict()
        allowed = {"dev", "inode", "offset", "last_anchor", "observed_size", "line", "generation", "skip_until_newline", "version"}
        if not isinstance(value, dict) or set(value) != allowed:
            raise CollectorError("invalid_cursor", "游标字段不完整或不受支持")
        for key in ("dev", "inode", "offset", "observed_size", "generation"):
            if type(value[key]) is not int or value[key] < 0:
                raise CollectorError("invalid_cursor", "游标数字字段无效")
        if (value["offset"] > 2 ** 63 - 1 or value["observed_size"] < value["offset"]
                or value["version"] != 1 or type(value["version"]) is not int
                or type(value["skip_until_newline"]) is not bool
                or (value["line"] is not None and (type(value["line"]) is not int or value["line"] < 0))
                or not isinstance(value["last_anchor"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", value["last_anchor"])
                or (value["offset"] == 0 and value["last_anchor"] != _EMPTY_ANCHOR)):
            raise CollectorError("invalid_cursor", "游标边界或锚点无效")
        return cls(**value)


def _path(path, forbidden_roots):
    if not isinstance(path, (str, os.PathLike)):
        raise CollectorError("invalid_path", "请显式选择绝对日志文件路径")
    value = os.fspath(path)
    if not isinstance(value, str) or not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise CollectorError("invalid_path", "日志路径包含无效字符")
    if value.startswith(("\\\\", "//")):
        raise CollectorError("network_path", "仅支持本机普通文件，不接受 UNC、网络共享或设备命名空间")
    candidate = Path(value)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise CollectorError("invalid_path", "日志路径必须为不含上级跳转的绝对路径")
    if os.name == "nt":
        # A mapped network drive looks like C:\\ to pathlib. Query only the
        # drive type; never open a remote share or enumerate any directory.
        import ctypes
        try:
            get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
            get_drive_type.argtypes = [ctypes.c_wchar_p]
            get_drive_type.restype = ctypes.c_uint
            drive_type = get_drive_type(candidate.anchor)
        except (AttributeError, OSError):
            raise CollectorError("unsafe_file", "无法确认此 Windows 驱动器属于本机，请选择本地文件") from None
        if drive_type not in (2, 3, 5, 6):
            raise CollectorError("network_path", "仅支持本机驱动器，不接受映射网络驱动器")
    name = candidate.name.casefold()
    if candidate.suffix.casefold() not in _EXTENSIONS and name not in _NAMES:
        raise CollectorError("unsupported_file", "仅支持 .log/.json/.jsonl/.ndjson 或 auth.log/syslog/messages/secure")
    if any(part.casefold() in _PRIVATE_DIRS for part in candidate.parts) or _PRIVATE_NAME.search(name) or name in _PRIVATE_FILES or name.startswith(".env"):
        raise CollectorError("private_path", "不能采集私有设置、凭据或密钥目录中的文件")
    normalized = os.path.abspath(value)
    for root in forbidden_roots:
        root_value = os.fspath(root)
        if not Path(root_value).is_absolute():
            raise CollectorError("invalid_path", "禁止读取的根目录必须为绝对路径")
        # Conservative case folding also protects private directories on
        # case-insensitive filesystems; no symlink is resolved or followed.
        left, right = normalized.casefold(), os.path.abspath(root_value).casefold()
        try:
            if os.path.commonpath((left, right)) == right:
                raise CollectorError("private_path", "此目录属于应用私有存储，不能用作日志源")
        except ValueError as error:
            if isinstance(error, CollectorError):
                raise
            # Distinct Windows drives cannot contain one another.
    return normalized


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def _regular(info):
    if _reparse(info) or not stat.S_ISREG(info.st_mode):
        raise CollectorError("unsafe_file", "日志源必须是非符号链接、非重解析点的常规文件")
    if info.st_nlink != 1:
        raise CollectorError("unsafe_file", "不接受硬链接日志源，避免绕过私有路径限制")


def _identity(info):
    return info.st_dev, info.st_ino


def _open(path):
    """Open once without following symlinks; caller owns the returned fd."""
    descriptors = []
    fd = None
    try:
        if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and os.open in os.supports_dir_fd:
            parts = Path(path).parts
            directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            parent = os.open(parts[0], directory_flags)
            descriptors.append(parent)
            for component in parts[1:-1]:
                parent = os.open(component, directory_flags, dir_fd=parent)
                descriptors.append(parent)
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            _regular(os.fstat(fd))
        else:
            # pathlib/lstat detect Windows junctions through FILE_ATTRIBUTE_REPARSE_POINT.
            candidate = Path(path)
            for component in list(reversed(candidate.parents)) + [candidate]:
                if _reparse(os.lstat(str(component))):
                    raise CollectorError("unsafe_file", "日志路径不能经过符号链接或重解析点")
            before = os.lstat(path)
            _regular(before)
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
            opened, after = os.fstat(fd), os.lstat(path)
            _regular(opened)
            if _reparse(after) or _identity(before) != _identity(opened) or _identity(after) != _identity(opened):
                raise CollectorError("source_changed", "打开期间日志源发生变化，请重试")
        return fd
    except OSError as error:
        if fd is not None:
            os.close(fd)
        code = "file_missing" if error.errno == errno.ENOENT else "access_denied" if error.errno in (errno.EACCES, errno.EPERM) else "unsafe_file" if error.errno in (errno.ELOOP, errno.ENOTDIR) else "read_error"
        raise CollectorError(code, "无法安全打开指定日志文件（" + code + "）") from None
    except BaseException:
        if fd is not None:
            os.close(fd)
        raise
    finally:
        for directory in reversed(descriptors):
            os.close(directory)


def _read(fd, offset, count):
    os.lseek(fd, offset, os.SEEK_SET)
    chunks = []
    remaining = count
    while remaining:
        part = os.read(fd, remaining)
        if not part:
            break
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _anchor(fd, offset):
    count = min(ANCHOR_BYTES, offset)
    value = _read(fd, offset - count, count)
    if len(value) != count:
        raise CollectorError("source_changed", "读取锚点期间日志文件被截断，请重试")
    return hashlib.sha256(value).hexdigest()


def _cursor(info, offset=0, line=0, generation=0, anchor=_EMPTY_ANCHOR, skip=False):
    return SourceCursor(info.st_dev, info.st_ino, offset, anchor, info.st_size, line, generation, skip)


def _notice(code, message, **extra):
    return {"code": code, "severity": "warning", "message": message, **extra}


def initial_cursor(path, start_position="beginning", *, forbidden_roots=()):
    """Capture a start point without scanning history.

    ``end`` intentionally omits existing data. If EOF is within a partial line,
    its future continuation is skipped through LF, with an explicit notice.
    Physical line numbers remain unknown (None) for this generation.
    """
    if start_position not in ("beginning", "end"):
        raise CollectorError("invalid_start", "起点应为 beginning 或 end")
    target = _path(path, forbidden_roots)
    fd = _open(target)
    try:
        info = os.fstat(fd)
        if start_position == "beginning":
            return _cursor(info).to_dict()
        size = info.st_size
        anchor = _anchor(fd, size)
        skip = bool(size and _read(fd, size - 1, 1) != b"\n")
        final = os.fstat(fd)
        if final.st_size < size or _anchor(fd, size) != anchor:
            raise CollectorError("source_changed", "建立日志起点期间文件发生重写，请重试")
        return _cursor(info, size, None, anchor=anchor, skip=skip).to_dict()
    except OSError:
        raise CollectorError("read_error", "无法读取日志起点") from None
    finally:
        os.close(fd)


def _decode(value, offset, complete, max_line_chars):
    try:
        decoded = codecs.getincrementaldecoder("utf-8")("strict").decode(value, final=complete)
    except UnicodeDecodeError as error:
        raise CollectorError("invalid_utf8", "日志包含非法 UTF-8；未推进本次游标", byte_offset=offset + error.start) from None
    if len(decoded) > max_line_chars:
        raise CollectorError("line_too_long", "单行超过配置的字符上限；未推进本次游标", byte_offset=offset)
    return decoded


def read_batch(path, cursor=None, *, max_bytes=MAX_BYTES, max_lines=MAX_LINES, max_line_chars=MAX_LINE_CHARS, forbidden_roots=()):
    """Return complete lines and a proposed JSON cursor, without saving it.

    ``bytes_read`` counts the bounded forward payload (anchor checks read at
    most 256 bytes each). ``pending_bytes`` is snapshot_size - cursor.offset;
    it includes both unread complete lines and a possible trailing partial.
    ``has_more`` signals a batch limit, not a guarantee of a complete next line.
    max_line_chars defaults to 4096 and may be raised to 65536 for Windows JSONL.
    A single complete line, including its delimiter, must fit max_bytes. If an
    unterminated line fills that budget, it fails explicitly rather than getting
    stuck forever. A partial caused by preceding complete lines remains pending.
    """
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES or type(max_lines) is not int or not 1 <= max_lines <= MAX_LINES:
        raise CollectorError("invalid_limit", "每轮读取上限为 256 KiB、500 行，限制必须为正整数")
    if type(max_line_chars) is not int or not 1 <= max_line_chars <= MAX_ALLOWED_LINE_CHARS:
        raise CollectorError("invalid_limit", "每行字符上限必须为 1—65536 的整数")
    previous = SourceCursor.from_dict(cursor) if cursor is not None else None
    target = _path(path, forbidden_roots)
    fd = _open(target)
    try:
        info = os.fstat(fd)
        current = previous or _cursor(info)
        notices = []
        if _identity(info) != (current.dev, current.inode):
            notices.append(_notice("rotation", "文件身份已变化，从新文件起点读取；旧文件可能仍有未读取尾部，不能声明无损接续。", known_unread_bytes=max(0, current.observed_size - current.offset), coverage_gap_possible=True))
            current = _cursor(info, generation=current.generation + 1)
        elif info.st_size < current.observed_size:
            notices.append(_notice("truncated", "文件短于上轮已观测长度，从起点重读；截断前的未读内容可能丢失，也可能重复已读内容。", coverage_gap_possible=True))
            current = _cursor(info, generation=current.generation + 1)
        elif _anchor(fd, current.offset) != current.last_anchor:
            notices.append(_notice("rewritten", "已提交位置前的锚点变化，可能发生 copytruncate 或覆盖；从起点重读，可能重复或缺失。", coverage_gap_possible=True))
            current = _cursor(info, generation=current.generation + 1)
        start = current.offset
        amount = min(max_bytes, info.st_size - start)
        data = _read(fd, start, amount)
        if len(data) != amount:
            raise CollectorError("source_changed", "读取期间日志文件被截断，请重试")
        position, line, skip = 0, current.line, current.skip_until_newline
        lines = []
        if skip and data:
            newline = data.find(b"\n")
            position = len(data) if newline < 0 else newline + 1
            skip = newline < 0
            notices.append(_notice("initial_partial_skipped", "end 起点位于旧半行内；明确跳过其续写，直到换行才开始采集新记录。", byte_start=start, byte_end=start + position, awaiting_newline=skip))
        while not skip and len(lines) < max_lines:
            newline = data.find(b"\n", position)
            if newline < 0:
                break
            raw_bytes = data[position:newline]
            if raw_bytes.endswith(b"\r"):
                raw_bytes = raw_bytes[:-1]
            raw = _decode(raw_bytes, start + position, True, max_line_chars)
            line = None if line is None else line + 1
            lines.append({"raw": raw, "line": line, "byte_start": start + position, "byte_end": start + newline + 1})
            position = newline + 1
        partial = data[position:]
        if not skip and len(lines) < max_lines and partial:
            _decode(partial[:-1] if partial.endswith(b"\r") else partial, start + position, False, max_line_chars)
            if len(partial) >= max_bytes:
                raise CollectorError("line_too_long", "完整行（含换行）超出本轮字节上限；未推进本次游标", byte_offset=start + position)
            limited = start + len(data) < info.st_size
            notices.append(_notice("batch_limit_partial" if limited else "partial_line", "本轮字节上限落在半行内；未推进该行，请使用足够大的读取上限。" if limited else "尾部半行尚未换行，保留原位置等待追加。", byte_start=start + position, buffered_bytes=len(partial)))
        next_offset = start + position
        final = os.fstat(fd)
        if final.st_size < info.st_size or (final.st_size == info.st_size and final.st_mtime_ns != info.st_mtime_ns):
            raise CollectorError("source_changed", "读取期间日志文件发生截断或重写，请重试")
        # Recheck the committed prefix and the prospective end, keeping anchor
        # bytes bounded. Concurrent append is permitted; concurrent rewrite is
        # best-effort detectable and is not treated as authenticated history.
        if _anchor(fd, start) != current.last_anchor:
            raise CollectorError("source_changed", "读取期间原游标锚点变化，请重试")
        before_end = _read(fd, max(0, start - ANCHOR_BYTES), min(start, ANCHOR_BYTES)) + data[:position]
        expected_anchor = hashlib.sha256(before_end[-min(next_offset, ANCHOR_BYTES):] if next_offset else b"").hexdigest()
        if _anchor(fd, next_offset) != expected_anchor:
            raise CollectorError("source_changed", "读取期间新游标锚点变化，请重试")
        proposed = _cursor(info, next_offset, line, current.generation, expected_anchor, skip)
        return {"lines": lines, "cursor": proposed.to_dict(), "notices": notices,
                "bytes_read": len(data), "pending_bytes": info.st_size - next_offset,
                "file_size": info.st_size, "has_more": next_offset < info.st_size and (len(lines) >= max_lines or start + len(data) < info.st_size),
                "generation": proposed.generation, "coverage_gap_possible": any(n.get("coverage_gap_possible") for n in notices)}
    except OSError:
        raise CollectorError("read_error", "日志读取失败；未推进本次游标") from None
    finally:
        os.close(fd)
