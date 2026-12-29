"""Process, subprocess process-group, signal, POSIX lock, dir_fd deletion, and crash-safe atomic I/O primitives.

Single source of truth for:
- Trusted binary resolution (rejects relative and group/world-writable PATH directories).
- Private directory enforcement (ensure_private_dir via O_DIRECTORY|O_NOFOLLOW + fchmod).
- Atomic O_EXCL|O_NOFOLLOW file writes & streaming copies with fsync, umask-respecting modes,
  and BaseException cleanup.
- dir_fd-anchored safe_unlink_under() and safe_rmtree_under() (immune to symlink TOCTOU).
- Re-entrancy-safe, inode-verified ExclusiveLock with non-intrusive LOCK_SH probing & status inspection.
- Bounded flock acquisition (never blocks forever on SIGSTOP'd peers).
- Process-group managed subprocesses (stdin=DEVNULL, own PGID, bounded select+os.read, guaranteed
  killpg SIGTERM->SIGKILL + wait in finally) with lock-free copy-on-write PGID snapshots for signal safety.
- Hardened non-interactive Git/SSH environment stripping all ambient GIT_* overrides.
"""

from __future__ import annotations

import errno
import fcntl
import os
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_REGISTRY_LOCK = threading.Lock()
_ACTIVE_PGIDS: Set[int] = set()
# Copy-on-write snapshot read lock-free from POSIX signal handlers (eliminates signal self-deadlock)
_ACTIVE_PGIDS_SNAP: FrozenSet[int] = frozenset()
_TELEMETRY_HOOK: Optional[Callable[[Dict[str, Any]], None]] = None

_TRUSTED_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/opt/homebrew/bin", "/usr/local/bin", "/bin", "/sbin")

_DANGEROUS_GIT_ENV_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
)


def set_subprocess_telemetry_hook(hook: Optional[Callable[[Dict[str, Any]], None]]) -> None:
    """Register an optional per-process callback receiving child execution metrics."""
    global _TELEMETRY_HOOK
    _TELEMETRY_HOOK = hook


def _record_child_metric(metric: Dict[str, Any]) -> None:
    hook = _TELEMETRY_HOOK
    if hook is not None:
        try:
            hook(metric)
        except Exception:
            pass


def resolve_trusted_binary(name: str) -> Optional[str]:
    """Resolve an executable strictly from trusted absolute, non-world/group-writable directories."""
    if not name or os.sep in name or "/" in name:
        return None
    candidates: List[str] = list(_TRUSTED_BIN_DIRS)
    for pdir in os.environ.get("PATH", "").split(os.pathsep):
        if not pdir or not os.path.isabs(pdir):
            continue
        if pdir not in candidates:
            candidates.append(pdir)
    uid = os.getuid()
    for d in candidates:
        try:
            st_d = os.stat(d)
            if not stat.S_ISDIR(st_d.st_mode):
                continue
            # Unconditionally reject group- or world-writable directories (including sticky /tmp)
            if st_d.st_mode & 0o022:
                continue
            cand = os.path.join(d, name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                st_f = os.stat(cand)
                if (
                    stat.S_ISREG(st_f.st_mode)
                    and (st_f.st_mode & 0o022) == 0
                    and st_f.st_uid in (0, uid)
                ):
                    return cand
        except OSError:
            continue
    return None


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def ensure_private_dir(path: str, mode: int = 0o700) -> str:
    """Create directory if missing, reject symlinks, and tighten mode via O_DIRECTORY|O_NOFOLLOW + fchmod."""
    target = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(target):
        raise RuntimeError(f"Refusing symlinked private directory: {target}")
    os.makedirs(target, mode=mode, exist_ok=True)
    if os.path.islink(target):
        raise RuntimeError(f"Refusing symlinked private directory: {target}")
    dfd = os.open(target, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        os.fchmod(dfd, mode)
    finally:
        os.close(dfd)
    return target


def fsync_directory(dir_path: str) -> None:
    """Best-effort fsync of a parent directory for rename durability."""
    fd = -1
    try:
        fd = os.open(dir_path, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        os.fsync(fd)
    except OSError:
        pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def open_atomic_tmp(dest_path: str, mode: Optional[int] = None) -> tuple[int, str]:
    """Create a unique sibling temp file strictly with O_EXCL|O_NOFOLLOW.

    If mode is None, creates with 0o666 so the caller's umask is respected (never weakening umask 0077).
    If mode is explicitly provided (e.g. 0o600), enforces it strictly via os.fchmod(fd, mode).
    """
    parent = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(parent, exist_ok=True)
    create_mode = 0o666 if mode is None else (mode & 0o777)
    for _ in range(16):
        tmp_path = f"{dest_path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW
        try:
            fd = os.open(tmp_path, flags, create_mode)
            if mode is not None:
                try:
                    os.fchmod(fd, create_mode)
                except BaseException:
                    try:
                        os.close(fd)
                    finally:
                        try:
                            os.unlink(tmp_path)
                        except OSError:
                            pass
                    raise
            return fd, tmp_path
        except FileExistsError:
            continue
    raise RuntimeError(f"Could not allocate unique temp file for {dest_path}")


def atomic_write_text(
    path: str,
    content: str,
    mode: Optional[int] = None,
    fsync: bool = True,
    fsync_dir: bool = False,
) -> None:
    """Atomically write UTF-8 text with O_EXCL|O_NOFOLLOW, fsync, umask safety, and BaseException cleanup."""
    dest = os.path.expanduser(path)
    parent = os.path.dirname(os.path.abspath(dest))
    os.makedirs(parent, exist_ok=True)
    eff_mode = mode
    if eff_mode is None and os.path.exists(dest) and not os.path.islink(dest):
        try:
            # Mask with 0o777 so special bits (setuid/setgid/sticky) are never copied
            eff_mode = stat.S_IMODE(os.lstat(dest).st_mode) & 0o777
        except OSError:
            pass

    fd, tmp_path = open_atomic_tmp(dest, eff_mode)
    try:
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with f:
            f.write(content)
            f.flush()
            if fsync:
                os.fsync(f.fileno())
        os.replace(tmp_path, dest)
        if fsync_dir:
            fsync_directory(parent)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def atomic_copy_file(
    src_path: str,
    dest_path: str,
    mode: int = 0o600,
    chunk_bytes: int = 65536,
    fsync_dir: bool = False,
) -> None:
    """Stream-copy src_path to dest_path atomically in 64 KiB chunks (O(1) RAM, 0600-on-create)."""
    src = os.path.expanduser(src_path)
    dest = os.path.expanduser(dest_path)
    src_fd = os.open(src, os.O_RDONLY | _O_NOFOLLOW)
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to copy non-regular file: {src}")
        src_f = os.fdopen(src_fd, "rb")
    except BaseException:
        os.close(src_fd)
        raise

    dst_fd, tmp_path = open_atomic_tmp(dest, mode)
    try:
        try:
            dst_f = os.fdopen(dst_fd, "wb")
        except BaseException:
            os.close(dst_fd)
            raise
        with src_f, dst_f:
            shutil.copyfileobj(src_f, dst_f, chunk_bytes)
            dst_f.flush()
            os.fsync(dst_f.fileno())
        os.replace(tmp_path, dest)
        if fsync_dir:
            fsync_directory(os.path.dirname(os.path.abspath(dest)))
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _open_dir_chain_nofollow(base_dir: str, rel_parts: List[str]) -> Optional[int]:
    """Walk rel_parts strictly from base_dir using O_DIRECTORY|O_NOFOLLOW dir_fds."""
    real_base = os.path.realpath(os.path.expanduser(base_dir))
    try:
        cur_fd = os.open(real_base, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    except OSError:
        return None
    for seg in rel_parts:
        if not seg or seg in (".", "..") or "/" in seg or "\\" in seg or "\x00" in seg:
            os.close(cur_fd)
            raise ValueError(f"Unsafe directory segment: {seg!r}")
        try:
            nxt_fd = os.open(seg, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=cur_fd)
        except OSError:
            os.close(cur_fd)
            return None
        os.close(cur_fd)
        cur_fd = nxt_fd
    return cur_fd


def safe_unlink_under(base_dir: str, *parts: str) -> bool:
    """TOCTOU-safe unlink strictly under base_dir via O_DIRECTORY|O_NOFOLLOW dir_fd (rejects symlinks)."""
    segs: List[str] = []
    for part in parts:
        if not part or os.path.isabs(part) or "\x00" in part or "\\" in part:
            raise ValueError(f"Unsafe path component: {part!r}")
        for s in part.split("/"):
            if not s or s in (".", ".."):
                raise ValueError(f"Unsafe path segment in {part!r}")
            segs.append(s)
    if not segs:
        raise ValueError("Cannot unlink base directory")
    parent_fd = _open_dir_chain_nofollow(base_dir, segs[:-1])
    if parent_fd is None:
        return False
    leaf = segs[-1]
    try:
        st = os.lstat(leaf, dir_fd=parent_fd)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to unlink non-regular or symlinked target: {leaf!r}")
        os.unlink(leaf, dir_fd=parent_fd)
        return True
    except FileNotFoundError:
        return False
    finally:
        os.close(parent_fd)


def _rmtree_dir_fd(dfd: int) -> None:
    """Recursively remove contents of an already-opened O_DIRECTORY|O_NOFOLLOW fd without following symlinks."""
    with os.scandir(dfd) as it:
        entries = list(it)
    for e in entries:
        try:
            if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                os.unlink(e.name, dir_fd=dfd)
            else:
                sub_fd = os.open(e.name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=dfd)
                try:
                    _rmtree_dir_fd(sub_fd)
                finally:
                    os.close(sub_fd)
                os.rmdir(e.name, dir_fd=dfd)
        except FileNotFoundError:
            continue


def safe_rmtree_under(base_dir: str, *parts: str) -> bool:
    """TOCTOU-safe recursive directory delete strictly under base_dir via dir_fd (never follows symlinks)."""
    segs: List[str] = []
    for part in parts:
        if not part or os.path.isabs(part) or "\x00" in part or "\\" in part:
            raise ValueError(f"Unsafe path component: {part!r}")
        for s in part.split("/"):
            if not s or s in (".", ".."):
                raise ValueError(f"Unsafe path segment in {part!r}")
            segs.append(s)
    if not segs:
        raise ValueError("Cannot rmtree base directory itself")
    parent_fd = _open_dir_chain_nofollow(base_dir, segs[:-1])
    if parent_fd is None:
        return False
    leaf = segs[-1]
    try:
        try:
            target_fd = os.open(leaf, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW, dir_fd=parent_fd)
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError(f"Refusing to rmtree symlink or non-directory: {leaf!r}") from exc
            raise
        try:
            _rmtree_dir_fd(target_fd)
        finally:
            os.close(target_fd)
        os.rmdir(leaf, dir_fd=parent_fd)
        return True
    finally:
        os.close(parent_fd)


def sweep_stale_tmp_files(directory: str, prefix: Optional[str] = None, max_age_sec: float = 10.0) -> int:
    """Remove orphaned *.tmp files belonging to dead PIDs under directory."""
    d = os.path.expanduser(directory)
    if not os.path.isdir(d) or os.path.islink(d):
        return 0
    removed = 0
    now = time.time()
    try:
        with os.scandir(d) as it:
            for e in it:
                if e.is_symlink() or not e.is_file(follow_symlinks=False):
                    continue
                if not e.name.endswith(".tmp"):
                    continue
                if prefix and not e.name.startswith(prefix):
                    continue
                parts = e.name[:-4].split(".")
                pid: Optional[int] = None
                if len(parts) >= 2 and parts[-2].isdigit() and len(parts[-1]) == 8:
                    pid = int(parts[-2])
                elif len(parts) >= 1 and parts[-1].isdigit():
                    pid = int(parts[-1])
                if pid is None:
                    continue
                if is_pid_alive(pid):
                    continue
                try:
                    if now - e.stat(follow_symlinks=False).st_mtime < max_age_sec:
                        continue
                    os.unlink(e.path)
                    removed += 1
                except OSError:
                    continue
    except OSError:
        pass
    return removed


def bounded_flock(fd: int, timeout: float = 15.0, shared: bool = False) -> bool:
    """Acquire flock without hanging indefinitely on a stalled/SIGSTOP'd holder."""
    op = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB
    deadline = time.monotonic() + max(0.05, timeout)
    sleep_s = 0.01
    while True:
        try:
            fcntl.flock(fd, op)
            return True
        except BlockingIOError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(sleep_s)
            sleep_s = min(sleep_s * 1.5, 0.25)


class ExclusiveLock:
    """Safe POSIX flock: O_NOFOLLOW, fchmod 0600, inode verification, BaseException cleanup, LOCK_SH probe."""

    def __init__(self, lock_path: str) -> None:
        self.lock_path = os.path.expanduser(lock_path)
        self._fd: Optional[int] = None

    def try_acquire(self, retries: int = 3) -> bool:
        if self._fd is not None:
            return True
        ensure_private_dir(os.path.dirname(os.path.abspath(self.lock_path)), mode=0o700)
        for attempt in range(max(1, retries)):
            fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
            locked = False
            try:
                os.fchmod(fd, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                st_fd = os.fstat(fd)
                st_p = os.lstat(self.lock_path)
                if st_fd.st_ino != st_p.st_ino or st_fd.st_dev != st_p.st_dev:
                    raise BlockingIOError("lockfile rotated")
                os.ftruncate(fd, 0)
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, f"{os.getpid()}\n".encode("utf-8"))
                self._fd = fd
                return True
            except BlockingIOError:
                try:
                    if locked:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
                if attempt + 1 < retries:
                    time.sleep(0.01)
                    continue
                return False
            except BaseException:
                try:
                    if locked:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        except OSError:
                            pass
                finally:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise
        return False

    def is_locked_by_other(self) -> bool:
        """Non-intrusive LOCK_SH probe (never blocks readers or causes spurious LOCK_EX aborts)."""
        if not os.path.exists(self.lock_path) or os.path.islink(self.lock_path):
            return False
        fd = -1
        locked = False
        try:
            fd = os.open(self.lock_path, os.O_RDONLY | _O_NOFOLLOW)
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            locked = True
            return False
        except BlockingIOError:
            return True
        except OSError:
            return False
        finally:
            if locked and fd >= 0:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def inspect(self) -> Dict[str, Any]:
        """Inspect lock state, holder PID, liveness, and age for status telemetry."""
        info: Dict[str, Any] = {"locked": False, "pid": None, "alive": False, "age_sec": None}
        if not os.path.exists(self.lock_path) or os.path.islink(self.lock_path):
            return info
        info["locked"] = self.is_locked_by_other()
        try:
            fd = os.open(self.lock_path, os.O_RDONLY | _O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                info["age_sec"] = round(max(0.0, time.time() - st.st_mtime), 1)
                raw = os.read(fd, 64).decode("utf-8", errors="replace").strip()
            finally:
                os.close(fd)
            if raw.isdigit():
                pid = int(raw)
                info["pid"] = pid
                info["alive"] = is_pid_alive(pid)
        except OSError:
            pass
        return info

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass


def non_interactive_git_env(base_env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Build a hardened Git/SSH env that strips all ambient GIT_* overrides and cannot hang interactively."""
    env = dict(os.environ if base_env is None else base_env)
    for k in _DANGEROUS_GIT_ENV_KEYS:
        env.pop(k, None)
    for k in list(env.keys()):
        if k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")):
            env.pop(k, None)

    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = ""
    env["SSH_ASKPASS"] = ""
    env["SSH_ASKPASS_REQUIRE"] = "never"
    env["GCM_INTERACTIVE"] = "never"
    ssh_bin = resolve_trusted_binary("ssh") or "/usr/bin/ssh"
    # Unconditionally pin GIT_SSH_COMMAND (never inherit untrusted shell string from ambient env)
    env["GIT_SSH_COMMAND"] = (
        f"{ssh_bin} -o BatchMode=yes -o ConnectTimeout=15 "
        f"-o ServerAliveInterval=15 -o ServerAliveCountMax=3 "
        f"-o ClearAllForwardings=yes -o StrictHostKeyChecking=yes"
    )
    return env


def kill_process_group(pgid: int, grace_sec: float = 0.5) -> None:
    """Terminate an entire child process group cleanly (SIGTERM -> grace -> SIGKILL)."""
    if pgid <= 0:
        return
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        pass
    end = time.monotonic() + max(0.05, grace_sec)
    while time.monotonic() < end:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return
        except OSError:
            break
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass


def kill_all_active_children() -> None:
    """Lock-free signal-safe termination of all registered child process groups."""
    for pgid in _ACTIVE_PGIDS_SNAP:
        kill_process_group(pgid, grace_sec=0.3)


def _register_pgid(pgid: int) -> None:
    global _ACTIVE_PGIDS_SNAP
    with _REGISTRY_LOCK:
        _ACTIVE_PGIDS.add(pgid)
        _ACTIVE_PGIDS_SNAP = frozenset(_ACTIVE_PGIDS)


def _unregister_pgid(pgid: int) -> None:
    global _ACTIVE_PGIDS_SNAP
    with _REGISTRY_LOCK:
        _ACTIVE_PGIDS.discard(pgid)
        _ACTIVE_PGIDS_SNAP = frozenset(_ACTIVE_PGIDS)


@dataclass
class BoundedResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    truncated: bool = False
    elapsed_ms: int = 0


def run_bounded_subprocess(
    cmd: List[str],
    timeout: float = 60.0,
    max_output_bytes: int = 262144,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
    label: Optional[str] = None,
    stdin_bytes: Optional[bytes] = None,
) -> BoundedResult:
    """Run a child in its own PGID with optional stdin bytes, hard byte cap, hard deadline, and killpg cleanup."""
    t0 = time.monotonic()
    deadline = t0 + max(0.2, float(timeout))
    out_buf = bytearray()
    err_buf = bytearray()
    timed_out = False
    truncated = False

    proc: Optional[subprocess.Popen[bytes]] = None
    pgid: Optional[int] = None
    stdin_fd: Optional[int] = None
    stdin_view = memoryview(stdin_bytes) if stdin_bytes is not None else None
    stdin_off = 0

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            start_new_session=True,
            close_fds=True,
            bufsize=0,
        )
        pgid = proc.pid
        _register_pgid(pgid)

        assert proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)
        if stdin_view is not None and proc.stdin is not None:
            if len(stdin_view) == 0:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            else:
                stdin_fd = proc.stdin.fileno()
                os.set_blocking(stdin_fd, False)

        open_fds: Dict[int, tuple[bytearray, int]] = {
            proc.stdout.fileno(): (out_buf, max_output_bytes),
            proc.stderr.fileno(): (err_buf, min(max_output_bytes, 65536)),
        }
        while open_fds or stdin_fd is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            wlist = [stdin_fd] if stdin_fd is not None else []
            try:
                ready_r, ready_w, _ = select.select(list(open_fds.keys()), wlist, [], min(remaining, 0.5))
            except InterruptedError:
                continue
            if not ready_r and not ready_w:
                if proc.poll() is not None:
                    if stdin_fd is not None and proc.stdin is not None:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                        stdin_fd = None
                    for fd in list(open_fds.keys()):
                        try:
                            r2, _, _ = select.select([fd], [], [], 0)
                            if not r2:
                                del open_fds[fd]
                        except OSError:
                            del open_fds[fd]
                continue
            if stdin_fd is not None and stdin_fd in ready_w and stdin_view is not None:
                try:
                    written = os.write(stdin_fd, stdin_view[stdin_off : stdin_off + 8192])
                    if written <= 0:
                        if proc.stdin is not None:
                            proc.stdin.close()
                        stdin_fd = None
                    else:
                        stdin_off += written
                        if stdin_off >= len(stdin_view):
                            if proc.stdin is not None:
                                proc.stdin.close()
                            stdin_fd = None
                except (BlockingIOError, InterruptedError):
                    pass
                except OSError:
                    if proc.stdin is not None:
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                    stdin_fd = None
            for fd in ready_r:
                buf, cap = open_fds[fd]
                try:
                    chunk = os.read(fd, 8192)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    chunk = b""
                if not chunk:
                    del open_fds[fd]
                    continue
                if len(buf) < cap:
                    take = cap - len(buf)
                    buf.extend(chunk[:take])
                    if len(chunk) > take:
                        truncated = True
                else:
                    truncated = True

        if not timed_out:
            rem_wait = max(0.1, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem_wait)
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        if stdin_view is not None:
            try:
                stdin_view.release()
            except Exception:
                pass
        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.stderr is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
            if proc.poll() is None and pgid is not None:
                kill_process_group(pgid, grace_sec=0.4)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        pass
        if pgid is not None:
            _unregister_pgid(pgid)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    rc = -1 if (timed_out or proc is None or proc.returncode is None) else int(proc.returncode)
    _record_child_metric(
        {
            "cmd": label or (os.path.basename(cmd[0]) if cmd else "child"),
            "rc": rc,
            "ms": elapsed_ms,
            "timed_out": timed_out,
        }
    )
    return BoundedResult(
        returncode=rc,
        stdout=out_buf.decode("utf-8", errors="replace"),
        stderr=err_buf.decode("utf-8", errors="replace"),
        timed_out=timed_out,
        truncated=truncated,
        elapsed_ms=elapsed_ms,
    )


class SignalAborted(BaseException):
    """Raised cooperatively when SIGTERM/SIGINT/SIGHUP/SIGALRM interrupts a sync run."""

    def __init__(self, sig_name: str) -> None:
        super().__init__(f"aborted by {sig_name}")
        self.sig_name = sig_name


class SignalGuard:
    """Context manager installing cooperative SIGTERM/SIGINT/SIGHUP (+ optional SIGALRM watchdog)."""

    def __init__(self, watchdog_seconds: Optional[int] = None) -> None:
        self.watchdog_seconds = watchdog_seconds
        self.aborted_signal: Optional[str] = None
        self._prev_handlers: Dict[int, Any] = {}
        self._installed = False

    def check(self) -> None:
        if self.aborted_signal is not None:
            raise SignalAborted(self.aborted_signal)

    def _handle(self, signum: int, _frame: Any) -> None:
        try:
            name = signal.Signals(signum).name
        except Exception:
            name = f"SIG{signum}"
        self.aborted_signal = name
        kill_all_active_children()
        raise SignalAborted(name)

    def __enter__(self) -> "SignalGuard":
        if threading.current_thread() is not threading.main_thread():
            return self
        sigs = [signal.SIGTERM, signal.SIGINT]
        if hasattr(signal, "SIGHUP"):
            sigs.append(signal.SIGHUP)
        if self.watchdog_seconds and self.watchdog_seconds > 0 and hasattr(signal, "SIGALRM"):
            sigs.append(signal.SIGALRM)
        for s in sigs:
            try:
                self._prev_handlers[s] = signal.signal(s, self._handle)
            except (ValueError, OSError):
                pass
        if self.watchdog_seconds and self.watchdog_seconds > 0 and hasattr(signal, "alarm"):
            signal.alarm(int(self.watchdog_seconds))
        self._installed = True
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._installed:
            return
        if self.watchdog_seconds and hasattr(signal, "alarm"):
            signal.alarm(0)
        for s, prev in self._prev_handlers.items():
            try:
                signal.signal(s, prev)
            except (ValueError, OSError):
                pass
        self._prev_handlers.clear()
        self._installed = False
