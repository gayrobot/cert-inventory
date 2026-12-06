"""Read an input file once, bounded, and only if it is a regular file.

Every file the tool reads (certificate files, osquery JSON, rules, the root
store snapshot) goes through here. The file is opened once and checked on the
open descriptor, so a FIFO, a device or a file that grows after the size check
can't make the tool block or read without limit. Standard library only.
"""

import os
import stat
from pathlib import Path

_CHUNK = 1024 * 1024


class ReadError(ValueError):
    """The path isn't a regular file, or it is larger than allowed."""


def read_bounded(path: Path, max_bytes: int) -> bytes:
    """Return the file's bytes. OSError for an open or read failure."""
    # O_NONBLOCK: opening a FIFO with no writer would otherwise wait forever.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ReadError("not a regular file")
        if info.st_size > max_bytes:
            raise ReadError(f"larger than {_size(max_bytes)}")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, min(_CHUNK, max_bytes + 1 - total)):
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ReadError(f"larger than {_size(max_bytes)}")
        return b"".join(chunks)
    finally:
        os.close(fd)


def _size(n: int) -> str:
    return f"{n // (1024 * 1024)} MB" if n >= 1024 * 1024 else f"{n} bytes"
