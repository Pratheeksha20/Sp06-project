"""Non-blocking, exclusive file lock for Windows, Linux and macOS."""
from __future__ import annotations

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import fcntl


def acquire(f) -> None:
    """Raises OSError at once when someone else holds the lock."""
    if msvcrt:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def release(f) -> None:
    if msvcrt:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(f, fcntl.LOCK_UN)
