"""Storage shared by legacy model cleanup and the inference implementation."""
import fcntl
import os
from pathlib import Path
import time

# One model runtime per user, whichever BoxCop process asks. RUNTIME_LOCK is held by
# the engine that owns the runtime. SERVER_LOCK is inherited by llama-server itself,
# so a runtime that outlives its engine is still seen, and is stopped before another starts.
RUNTIME_LOCK, SERVER_LOCK, INSTALL_LOCK = 'runtime.lock', 'server.lock', 'install.lock'


def model_directory():
    return Path.home() / 'Library/Application Support/BoxCop/models/workflow'


def _lock(path):
    """An exclusive lock on `path` without waiting: the open descriptor, or None when held elsewhere."""
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def remove_model(directory=None, *, patience=3):
    """Delete the downloaded model. Returns the bytes freed, or None when it is in use.

    Nothing is deleted while any process runs the model or is installing it. A
    runtime this process has just stopped gets `patience` seconds to let go.
    """
    directory = Path(directory) if directory else model_directory()
    if directory.is_symlink() or not directory.is_dir():
        return 0
    held, deadline = [], time.monotonic() + patience
    try:
        for name in (RUNTIME_LOCK, SERVER_LOCK, INSTALL_LOCK):
            while (fd := _lock(directory / name)) is None:
                if time.monotonic() >= deadline:
                    return None
                time.sleep(.05)
            held.append(fd)
        freed = 0
        for path in directory.iterdir():
            if (path.suffix in ('.gguf', '.part')) and not path.is_dir():
                size = path.lstat().st_size
                path.unlink()
                freed += size
        return freed
    finally:
        for fd in held:
            os.close(fd)
