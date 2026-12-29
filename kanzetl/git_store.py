"""Git cold-storage backend: hardened git isolation, streaming O(1)-RAM export, tx recovery, and strict containment."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, Union

from .config import format_remote_display, normalize_remote_input, validate_branch_name
from .process_safety import (
    BoundedResult,
    atomic_write_text,
    ensure_private_dir,
    fsync_directory,
    is_pid_alive,
    non_interactive_git_env,
    open_atomic_tmp,
    resolve_trusted_binary,
    run_bounded_subprocess,
    safe_rmtree_under,
    sweep_stale_tmp_files,
)
from .vault import (
    SecretVault,
    find_unscrubbed_secrets,
    scrub_text,
    scrub_text_and_capture,
    scrub_then_truncate,
)

MAX_ARTIFACT_READ_BYTES = 5 * 1024 * 1024
MAX_TURN_TEXT_CHARS = 65536
MAX_DIALOGUE_EXPORT_BYTES = 16 * 1024 * 1024
MAX_ENRICH_DIALOGUE_BYTES = 262144
STAGE_DIR_NAME = ".kanzetl_stage"

_COMPILED_PROJ_CACHE: Dict[Tuple[str, ...], List[re.Pattern[str]]] = {}
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

# Hardened git config: disable repo-controlled hooks/fsmonitor/symlinks/external-diff/ext:: protocol + bound RAM/GC
GIT_SAFE_CONFIG = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "core.pager=cat",
    "-c", "core.autocrlf=false",
    "-c", "submodule.recurse=false",
    "-c", "diff.external=",
    "-c", "grep.fallbackToNoIndex=false",
    "-c", "protocol.allow=never",
    "-c", "protocol.ssh.allow=always",
    "-c", "protocol.file.allow=always",
    "-c", "gc.auto=0",
    "-c", "pack.threads=1",
    "-c", "pack.windowMemory=64m",
    "-c", "pack.deltaCacheSize=32m",
    "-c", "core.packedGitLimit=128m",
    "-c", "core.bigFileThreshold=2m",
]

# Explicit allowlist of paths kanzetl is permitted to stage and push to GitHub (never raw `git add -A`)
_ALLOWED_STAGE_PATHS = ("sessions", "subagent_resources", "index.json", "INDEX.md", "README.md", ".gitignore")


def _git_bin() -> str:
    return resolve_trusted_binary("git") or "/usr/bin/git"


def fmt_bytes(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024 or unit == "TB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def slugify(text: str, max_len: int = 48) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "untitled").strip().lower()).strip("-")
    return (s[:max_len].strip("-") or "untitled")


def sanitize_id_token(raw_id: str, max_len: int = 8) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "", (raw_id or ""))
    return (cleaned[:max_len] or "unknown")


def _md_inline(text: str, max_len: int = 160) -> str:
    """Strip control chars, newlines, and backticks from inline metadata values."""
    clean = re.sub(r"[\x00-\x1f\x7f`]+", " ", str(text or "")).strip()
    return clean[:max_len]


def _md_cell(text: str, max_len: int = 64) -> str:
    """Escape Markdown table cell / link label characters so untrusted titles cannot break table/link syntax."""
    clean = re.sub(r"[\x00-\x1f\x7f]+", " ", str(text or "")).strip()
    for ch, rep in (("|", "/"), ("[", "("), ("]", ")"), ("<", "("), (">", ")"), ("`", "'")):
        clean = clean.replace(ch, rep)
    return clean[:max_len]


def _md_link_target(rel_path: str) -> str:
    """Sanitize relative Markdown link target against parentheses/whitespace/control injection."""
    p = re.sub(r"[\x00-\x1f\x7f\s()<>]+", "", str(rel_path or ""))
    return p


def safe_join_under(
    base_dir: str,
    *parts: str,
    allow_base: bool = False,
    single_segment: bool = False,
) -> str:
    """Strictly join path segments under base_dir, rejecting traversal, drive/backslash, trailing slash, and ANY symlink."""
    real_base = os.path.realpath(os.path.abspath(os.path.expanduser(base_dir)))
    if not parts:
        if allow_base:
            return real_base
        raise ValueError("Empty relative path rejected")

    segments: List[str] = []
    for part in parts:
        if not isinstance(part, str) or not part:
            raise ValueError(f"Unsafe empty path component: {part!r}")
        if "\x00" in part or "\\" in part or os.path.isabs(part):
            raise ValueError(f"Unsafe path component: {part!r}")
        drv, _ = os.path.splitdrive(part)
        if drv or part.startswith("/") or part.endswith("/"):
            raise ValueError(f"Unsafe path component: {part!r}")
        raw_segs = part.split("/")
        if single_segment and len(raw_segs) != 1:
            raise ValueError(f"Expected single path segment, got: {part!r}")
        for seg in raw_segs:
            if not seg or seg in (".", ".."):
                raise ValueError(f"Path traversal rejected: {part!r}")
            segments.append(seg)

    # Walk EVERY prefix component from real_base downward and reject any existing symlink (blocks intermediate symlinks!)
    cur = real_base
    for seg in segments:
        cur = os.path.join(cur, seg)
        if os.path.islink(cur):
            raise ValueError(f"Symlink component rejected: {cur}")

    real_target = os.path.realpath(cur)
    if os.path.commonpath([real_base, real_target]) != real_base:
        raise ValueError(f"Resolved path escapes base directory: {cur}")
    if not allow_base and real_target == real_base:
        raise ValueError("Resolved path cannot equal base directory")
    return real_target


def _clamp_timeout(base_timeout: float, deadline: Optional[float]) -> float:
    if deadline is None:
        return base_timeout
    rem = deadline - time.monotonic()
    if rem <= 1.0:
        raise RuntimeError("Background time budget exceeded before git operation")
    return min(base_timeout, rem)


def git_run(
    repo_dir: str,
    args: List[str],
    timeout: float = 120.0,
    low_priority: bool = False,
    deadline: Optional[float] = None,
    allow_https: bool = False,
) -> BoundedResult:
    """Execute trusted git in its own PGID with hardened config, clean env, memory caps, and killpg cleanup."""
    eff_timeout = _clamp_timeout(timeout, deadline)
    repo_abs = os.path.abspath(os.path.expanduser(repo_dir))
    cfg_flags = list(GIT_SAFE_CONFIG)
    if allow_https:
        cfg_flags.extend(["-c", "protocol.https.allow=always"])
    if low_priority:
        cfg_flags.extend(["-c", "core.compression=1"])
    cmd = [_git_bin(), "-C", repo_abs, *cfg_flags, *args]
    sub_label = f"git:{args[0]}" if args else "git"
    return run_bounded_subprocess(
        cmd,
        timeout=eff_timeout,
        max_output_bytes=262144,
        env=non_interactive_git_env(),
        label=sub_label,
    )


def _resolve_clone_url(remote_or_gh: Optional[str]) -> str:
    raw = (remote_or_gh or "").strip()
    if not raw:
        return ""
    url, _ = normalize_remote_input(raw)
    if url.startswith("~"):
        return os.path.abspath(os.path.expanduser(url))
    return url


def _normalize_url_for_compare(url: str) -> str:
    u = url.strip().rstrip("/")
    if u.startswith("file://"):
        u = u[len("file://") :]
    if os.path.isabs(u):
        return os.path.realpath(u)
    if u.endswith(".git"):
        u = u[:-4]
    return u


def _verify_origin_url(repo_dir: str, expected_remote: str, deadline: Optional[float] = None) -> None:
    """Verify origin remote matches expected Git URL (permits local bare dirs in offline tests; blocks host hijacks/ext::)."""
    r = git_run(repo_dir, ["remote", "get-url", "origin"], timeout=15, deadline=deadline)
    if r.returncode != 0:
        return
    url = r.stdout.strip()
    if not url:
        return
    low = url.lower()
    if low.startswith(("ext::", "fd::", "http://", "git://", "ftp://", "ftps://")):
        raise RuntimeError(f"Refusing insecure/unsupported origin remote URL: {url!r}")
    expected = _resolve_clone_url(expected_remote)
    if not expected:
        return
    # Allow existing local bare repo directory paths for offline integration tests
    if os.path.isabs(url) and os.path.isdir(url) and not (os.path.isabs(expected) or expected.startswith("file://")):
        return
    if _normalize_url_for_compare(url) != _normalize_url_for_compare(expected):
        raise RuntimeError(f"Refusing unexpected origin remote URL {url!r} (expected {expected!r})")


def _sweep_stale_stage_dirs(repo_dir: str) -> int:
    stage_root = os.path.join(os.path.abspath(os.path.expanduser(repo_dir)), STAGE_DIR_NAME)
    if os.path.islink(stage_root) or not os.path.isdir(stage_root):
        return 0
    removed = 0
    try:
        with os.scandir(stage_root) as it:
            for e in it:
                if e.is_symlink():
                    continue
                pid_str = e.name.split("_", 1)[0]
                if pid_str.isdigit() and is_pid_alive(int(pid_str)):
                    continue
                if e.is_dir(follow_symlinks=False):
                    try:
                        safe_rmtree_under(stage_root, e.name)
                        removed += 1
                    except (ValueError, OSError):
                        pass
                else:
                    try:
                        os.unlink(e.path)
                        removed += 1
                    except OSError:
                        pass
        try:
            os.rmdir(stage_root)
        except OSError:
            pass
    except OSError:
        pass
    return removed


def _tx_journal_path(state_dir: str) -> str:
    return os.path.join(os.path.expanduser(state_dir), "tx_in_progress.json")


def begin_repo_tx(state_dir: str, repo_dir: str) -> None:
    """Record pre-mutation HEAD SHA before writing to repo_dir so crashes auto-recover cleanly."""
    repo_abs = os.path.realpath(os.path.abspath(os.path.expanduser(repo_dir)))
    rev = git_run(repo_abs, ["rev-parse", "HEAD"], timeout=15)
    pre_head = rev.stdout.strip() if rev.returncode == 0 else ""
    payload = {
        "pid": os.getpid(),
        "repo_dir": repo_abs,
        "pre_head": pre_head,
        "ts": time.time(),
    }
    atomic_write_text(_tx_journal_path(state_dir), json.dumps(payload, indent=2) + "\n", mode=0o600, fsync_dir=True)


def clear_repo_tx(state_dir: str) -> None:
    p = _tx_journal_path(state_dir)
    if os.path.exists(p):
        try:
            os.unlink(p)
        except OSError:
            pass


def recover_interrupted_tx(state_dir: str, repo_dir: str) -> bool:
    """Under ExclusiveLock, roll back uncommitted kanzetl-owned changes left by a prior interrupted run."""
    repo_abs = os.path.realpath(os.path.abspath(os.path.expanduser(repo_dir)))
    _sweep_stale_stage_dirs(repo_abs)
    sweep_stale_tmp_files(repo_abs, max_age_sec=0.0)

    tx_p = _tx_journal_path(state_dir)
    if not os.path.isfile(tx_p) or os.path.islink(tx_p):
        return False
    try:
        fd = os.open(tx_p, os.O_RDONLY | _O_NOFOLLOW)
        try:
            with os.fdopen(fd, "r", encoding="utf-8") as f:
                tx = json.load(f)
        except BaseException:
            os.close(fd)
            raise
    except Exception:
        clear_repo_tx(state_dir)
        return False

    if not isinstance(tx, dict):
        clear_repo_tx(state_dir)
        return False
    if os.path.realpath(str(tx.get("repo_dir") or "")) != repo_abs:
        clear_repo_tx(state_dir)
        return False
    if not os.path.isdir(os.path.join(repo_abs, ".git")):
        clear_repo_tx(state_dir)
        return False

    index_lock = os.path.join(repo_abs, ".git", "index.lock")
    if os.path.exists(index_lock):
        raise RuntimeError(f"Interrupted transaction found while {index_lock} still exists; inspect git state.")

    # Strictly validate pre_head as 40/64-hex SHA (blocks git option injection or relative ref rewind!)
    pre_head = str(tx.get("pre_head") or "").strip()
    if pre_head:
        if not _SHA_RE.match(pre_head):
            clear_repo_tx(state_dir)
            raise RuntimeError(f"Refusing invalid pre_head SHA in transaction journal: {pre_head!r}")
        r_rst = git_run(repo_abs, ["reset", "--hard", pre_head], timeout=60)
        if r_rst.returncode != 0:
            raise RuntimeError(f"Transaction recovery git reset failed: {r_rst.stderr.strip()}")
    else:
        # Unborn HEAD (empty initial repo): clear any partially staged entries from .git/index
        git_run(repo_abs, ["rm", "-rf", "--cached", "--ignore-unmatch", "."], timeout=60)
    git_run(
        repo_abs,
        [
            "clean",
            "-fd",
            "--",
            "sessions",
            "subagent_resources",
            "index.json",
            "INDEX.md",
            "README.md",
            ".gitignore",
            STAGE_DIR_NAME,
        ],
        timeout=60,
    )
    clear_repo_tx(state_dir)
    return True


def has_unpushed_commits(repo_dir: str, branch: str = "main") -> int:
    br = validate_branch_name(branch)
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        return 0
    has_head = git_run(repo_dir, ["rev-parse", "--verify", "HEAD"], timeout=15)
    if has_head.returncode != 0:
        return 0
    has_ref = git_run(repo_dir, ["rev-parse", "--verify", f"refs/remotes/origin/{br}"], timeout=15)
    if has_ref.returncode != 0:
        # Brand-new repo where initial commit succeeded locally before remote branch existed
        res0 = git_run(repo_dir, ["rev-list", "--count", "HEAD"], timeout=15)
        if res0.returncode == 0 and res0.stdout.strip().isdigit():
            return int(res0.stdout.strip())
        return 0
    res = git_run(repo_dir, ["rev-list", "--count", f"origin/{br}..HEAD"], timeout=15)
    if res.returncode == 0 and res.stdout.strip().isdigit():
        return int(res.stdout.strip())
    return 0


def inspect_repo_health(repo_dir: str, branch: str = "main") -> Dict[str, Any]:
    rd = os.path.abspath(os.path.expanduser(repo_dir))
    if not os.path.isdir(os.path.join(rd, ".git")):
        return {"exists": False}
    st = git_run(rd, ["status", "--porcelain"], timeout=15)
    dirty_lines = [ln for ln in st.stdout.splitlines() if ln.strip()] if st.returncode == 0 else []
    tmp_cnt = 0
    try:
        with os.scandir(rd) as it:
            for e in it:
                if e.name.endswith(".tmp") or e.name == STAGE_DIR_NAME:
                    tmp_cnt += 1
    except OSError:
        pass
    return {
        "exists": True,
        "clean": len(dirty_lines) == 0 and st.returncode == 0,
        "dirty_count": len(dirty_lines),
        "index_lock": os.path.exists(os.path.join(rd, ".git", "index.lock")),
        "unpushed_commits": has_unpushed_commits(rd, branch=branch),
        "orphan_tmps": tmp_cnt,
    }


def _ensure_gitignore_entries(repo_dir: str) -> None:
    gi = os.path.join(repo_dir, ".gitignore")
    required = [
        ".DS_Store",
        "*.tmp",
        f"{STAGE_DIR_NAME}/",
        "secrets_vault.json*",
        "*.bak",
        "*.lock",
        ".env",
        ".env.*",
        "*.pem",
        "*.key",
    ]
    if not os.path.exists(gi):
        atomic_write_text(gi, "\n".join(required) + "\n", mode=0o600, fsync=True)
        return
    try:
        with open(gi, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f.readlines()]
        missing = [r for r in required if r not in lines]
        if missing:
            with open(gi, "r", encoding="utf-8") as f:
                existing = f.read()
            sep = "" if (not existing or existing.endswith("\n")) else "\n"
            atomic_write_text(gi, existing + sep + "\n".join(missing) + "\n", mode=0o600, fsync=True)
    except OSError:
        pass


def ensure_repo_ready(
    repo_dir: str,
    github_repo: str = "",
    pull: bool = True,
    low_priority: bool = False,
    require_clean: bool = False,
    deadline: Optional[float] = None,
    remote_url: Optional[str] = None,
    branch: str = "main",
) -> None:
    # Normalize to absolute path (eliminates leading-dash git clone option injection!)
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    br = validate_branch_name(branch)
    clone_url = _resolve_clone_url(remote_url or github_repo)
    allow_https = clone_url.startswith("https://")
    parent = os.path.dirname(repo_dir)
    os.makedirs(parent, exist_ok=True)

    if not os.path.isdir(os.path.join(repo_dir, ".git")):
        if not clone_url:
            raise RuntimeError(
                "No Git archive remote configured yet. Run: kanzetl init --repo <git-url-or-owner/repo>"
            )
        clone_tmp = f"{repo_dir}.clone.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        try:
            eff_to = _clamp_timeout(120.0, deadline)
            clone_cfg = list(GIT_SAFE_CONFIG)
            if allow_https:
                clone_cfg.extend(["-c", "protocol.https.allow=always"])
            cmd = [
                _git_bin(),
                *clone_cfg,
                "-c",
                "core.compression=1",
                "-c",
                f"init.defaultBranch={br}",
                "clone",
                "--",
                clone_url,
                clone_tmp,
            ]
            res = run_bounded_subprocess(cmd, timeout=eff_to, env=non_interactive_git_env(), label="git:clone")
            if res.returncode != 0:
                raise RuntimeError(f"git clone failed: {res.stderr.strip() or ('timed out' if res.timed_out else 'error')}")
            if os.path.isdir(repo_dir) and not os.listdir(repo_dir):
                os.rmdir(repo_dir)
            os.replace(clone_tmp, repo_dir)
        except BaseException:
            if os.path.exists(clone_tmp):
                shutil.rmtree(clone_tmp, ignore_errors=True)
            raise

    ensure_private_dir(repo_dir, mode=0o700)
    _sweep_stale_stage_dirs(repo_dir)
    sweep_stale_tmp_files(repo_dir, max_age_sec=0.0)

    if clone_url:
        _verify_origin_url(repo_dir, clone_url, deadline=deadline)
    else:
        r_orig = git_run(repo_dir, ["remote", "get-url", "origin"], timeout=15, deadline=deadline)
        if r_orig.returncode == 0 and r_orig.stdout.strip().startswith("https://"):
            allow_https = True

    # Normalize unborn HEAD on freshly created empty repos to refs/heads/<branch> so first push succeeds
    if git_run(repo_dir, ["rev-parse", "--verify", "HEAD"], timeout=15, deadline=deadline).returncode != 0:
        git_run(repo_dir, ["symbolic-ref", "HEAD", f"refs/heads/{br}"], timeout=15, deadline=deadline)

    st = git_run(repo_dir, ["status", "--porcelain"], timeout=30, deadline=deadline)
    if st.returncode != 0:
        raise RuntimeError(f"git status failed: {st.stderr.strip()}")
    if st.stdout.strip():
        if require_clean:
            raise RuntimeError(
                f"Archive repo has uncommitted changes in {repo_dir}; inspect or clean before syncing."
            )
        return

    if pull:
        f_res = git_run(
            repo_dir, ["fetch", "origin"], timeout=60, low_priority=low_priority, deadline=deadline, allow_https=allow_https
        )
        if f_res.returncode != 0:
            raise RuntimeError(f"git fetch origin failed: {f_res.stderr.strip() or ('timed out' if f_res.timed_out else '')}")
        has_remote_br = git_run(repo_dir, ["rev-parse", "--verify", f"refs/remotes/origin/{br}"], timeout=15, deadline=deadline)
        if has_remote_br.returncode == 0:
            if git_run(repo_dir, ["rev-parse", "--verify", "HEAD"], timeout=15, deadline=deadline).returncode == 0:
                cur_br = git_run(repo_dir, ["symbolic-ref", "--short", "HEAD"], timeout=15, deadline=deadline).stdout.strip()
                if cur_br and cur_br != br:
                    ch_res = git_run(repo_dir, ["checkout", "-B", br, f"origin/{br}"], timeout=30, deadline=deadline)
                    if ch_res.returncode != 0:
                        raise RuntimeError(f"git checkout branch {br!r} failed: {ch_res.stderr.strip()}")
            p_res = git_run(
                repo_dir,
                ["pull", "--ff-only", "origin", br],
                timeout=60,
                low_priority=low_priority,
                deadline=deadline,
                allow_https=allow_https,
            )
            if p_res.returncode != 0:
                raise RuntimeError(
                    f"git pull --ff-only origin {br} failed (branches diverged?): {p_res.stderr.strip()}"
                )


def commit_and_push_verified(
    repo_dir: str,
    commit_msg: str,
    low_priority: bool = False,
    deadline: Optional[float] = None,
    github_repo: Optional[str] = None,
    vault_path: Optional[str] = None,
    remote_url: Optional[str] = None,
    branch: str = "main",
) -> str:
    """Stage ONLY allowlisted kanzetl paths, commit --no-verify, push, and verify remote SHA == HEAD."""
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    br = validate_branch_name(branch)
    expected_url = _resolve_clone_url(remote_url or github_repo)
    allow_https = expected_url.startswith("https://")
    if vault_path:
        rv = os.path.realpath(os.path.abspath(os.path.expanduser(vault_path)))
        rr = os.path.realpath(repo_dir)
        if rv == rr or rv.startswith(rr + os.sep):
            raise RuntimeError(f"Refusing push: secrets vault {vault_path} resides inside archive repo {repo_dir}")
    if expected_url:
        _verify_origin_url(repo_dir, expected_url, deadline=deadline)
    else:
        r_orig = git_run(repo_dir, ["remote", "get-url", "origin"], timeout=15, deadline=deadline)
        if r_orig.returncode == 0 and r_orig.stdout.strip().startswith("https://"):
            allow_https = True
    if git_run(repo_dir, ["rev-parse", "--verify", "HEAD"], timeout=15, deadline=deadline).returncode != 0:
        git_run(repo_dir, ["symbolic-ref", "HEAD", f"refs/heads/{br}"], timeout=15, deadline=deadline)
    # Write/refresh .gitignore strictly inside mutating commit transactions (never during read-only prep/query!)
    _ensure_gitignore_entries(repo_dir)

    _sweep_stale_stage_dirs(repo_dir)

    # Stage ONLY allowlisted kanzetl-owned paths (never blind `git add -A` which could scoop up stray .env/vault files)
    stage_targets: List[str] = []
    for rel in _ALLOWED_STAGE_PATHS:
        if os.path.exists(os.path.join(repo_dir, rel)):
            stage_targets.append(rel)
    if stage_targets:
        r_add = git_run(
            repo_dir,
            ["add", "-A", "--", *stage_targets],
            timeout=120,
            low_priority=low_priority,
            deadline=deadline,
        )
        if r_add.returncode != 0:
            raise RuntimeError(f"git add failed: {r_add.stderr.strip()}")

    r_st = git_run(repo_dir, ["status", "--porcelain", "--", *_ALLOWED_STAGE_PATHS], timeout=60, deadline=deadline)
    if r_st.returncode != 0:
        raise RuntimeError(f"git status failed: {r_st.stderr.strip()}")
    if r_st.stdout.strip():
        r_cm = git_run(
            repo_dir,
            ["commit", "--no-verify", "-q", "-m", commit_msg],
            timeout=120,
            low_priority=low_priority,
            deadline=deadline,
        )
        if r_cm.returncode != 0:
            raise RuntimeError(f"git commit failed: {r_cm.stderr.strip()}\n{r_cm.stdout.strip()}")

    r_push = git_run(
        repo_dir,
        ["push", "-u", "origin", br],
        timeout=300,
        low_priority=low_priority,
        deadline=deadline,
        allow_https=allow_https,
    )
    if r_push.returncode != 0:
        raise RuntimeError(f"git push failed (NO sessions deleted): {r_push.stderr.strip() or ('timed out' if r_push.timed_out else '')}")

    r_head = git_run(repo_dir, ["rev-parse", "HEAD"], timeout=30, deadline=deadline)
    if r_head.returncode != 0 or not r_head.stdout.strip():
        raise RuntimeError(f"git rev-parse HEAD failed: {r_head.stderr.strip()}")
    head_sha = r_head.stdout.strip()

    r_rem = git_run(
        repo_dir,
        ["ls-remote", "origin", f"refs/heads/{br}"],
        timeout=30,
        deadline=deadline,
        allow_https=allow_https,
    )
    if r_rem.returncode != 0:
        raise RuntimeError(f"git ls-remote failed: {r_rem.stderr.strip()}")
    remote_out = r_rem.stdout.strip()
    remote_sha = remote_out.split()[0] if remote_out else ""
    if not head_sha or head_sha != remote_sha:
        raise RuntimeError(f"Remote verification mismatch: HEAD={head_sha} vs origin/{br}={remote_sha}")
    return head_sha


def _project_patterns(project_roots: List[str]) -> List[re.Pattern[str]]:
    key = tuple(project_roots or ["~/dev"])
    if key not in _COMPILED_PROJ_CACHE:
        roots = [os.path.expanduser(r).rstrip("/") for r in key]
        pats = [re.compile(re.escape(r) + r"/([A-Za-z0-9._-]+)") for r in roots]
        pats.append(re.compile(r"/(?:Users|home)/[^/\s]+/dev/([A-Za-z0-9._-]+)"))
        _COMPILED_PROJ_CACHE[key] = pats
    return _COMPILED_PROJ_CACHE[key]


def _known_project_dirs(project_roots: List[str]) -> Set[str]:
    known: Set[str] = set()
    for root in (project_roots or ["~/dev"]):
        er = os.path.expanduser(root)
        if os.path.isdir(er):
            try:
                with os.scandir(er) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                            known.add(e.name)
            except OSError:
                pass
    return known


def extract_projects_from_text(
    text_or_chunks: Union[str, Iterable[str]],
    project_roots: List[str],
    cwd_hint: str = "",
    known_dirs: Optional[Set[str]] = None,
) -> List[str]:
    """Deterministically detect real repo/project names across str or chunk iterable without monolithic joins."""
    counts: Counter[str] = Counter()
    patterns = _project_patterns(project_roots)
    known = known_dirs if known_dirs is not None else _known_project_dirs(project_roots)
    if not known:
        return []
    stop_names = {".DS_Store", "node_modules", ".git", "target", "dist", "scripts", "tmp", "build"}

    def _accept(raw_name: str) -> Optional[str]:
        name = raw_name.rstrip(".,;:!?)'\"-")
        if not name or len(name) < 2 or name in stop_names or name not in known:
            return None
        return name

    if cwd_hint:
        for pat in patterns:
            for m in pat.findall(cwd_hint):
                name = _accept(m)
                if name:
                    counts[name] += 5

    chunks = [text_or_chunks] if isinstance(text_or_chunks, str) else text_or_chunks
    for chunk in chunks:
        if not chunk:
            continue
        scan_text = chunk[:MAX_ENRICH_DIALOGUE_BYTES]
        for pat in patterns:
            for m in pat.findall(scan_text):
                name = _accept(m)
                if name:
                    counts[name] += 1

    top = [p for p, c in counts.most_common(4) if c >= 2]
    if not top and counts:
        top = [counts.most_common(1)[0][0]]
    return top


def derive_first_user_line(dialogue_md: str) -> str:
    m = re.search(r"## User \([^\)]*\)\n\n([^\n]+)", dialogue_md[:32768])
    if not m:
        return ""
    line = re.sub(r"^#+\s*", "", m.group(1).strip())
    # Scrub BEFORE truncating
    return scrub_then_truncate(line, 120)


def derive_display_title(raw_title: str, dialogue_md: str, artifact_files: List[str], projects: List[str]) -> str:
    t = (raw_title or "").strip().strip('"').strip("'")
    if t and t.lower() != "(untitled)":
        return scrub_then_truncate(t, 120)
    first_u = derive_first_user_line(dialogue_md)
    if first_u and not first_u.startswith(("{", "[REDACTED:")):
        return scrub_then_truncate(first_u, 90)
    if artifact_files:
        stem = os.path.splitext(artifact_files[0])[0].replace("_", " ").replace("-", " ").title()
        return stem[:90]
    if projects:
        return f"Session ({', '.join(projects[:2])})"
    return "(untitled)"


def _first_h1_from_text(md_text: str) -> str:
    for line in md_text.splitlines()[:15]:
        if line.startswith("# "):
            return scrub_then_truncate(line[2:].strip(), 80)
    return ""


def load_index(repo_dir: str) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    idx_path = os.path.join(os.path.expanduser(repo_dir), "index.json")
    stats: Dict[str, Any] = {
        "subagentsCulled": 0,
        "automatedCulled": 0,
        "totalReclaimedBytes": 0,
    }
    if not os.path.isfile(idx_path) or os.path.islink(idx_path):
        return {}, stats
    fd = os.open(idx_path, os.O_RDONLY | _O_NOFOLLOW)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            loaded = json.load(f)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    if isinstance(loaded, dict) and "sessions" in loaded:
        stats.update(loaded.get("stats") or {})
        return dict(loaded.get("sessions") or {}), stats
    if isinstance(loaded, dict):
        return dict(loaded), stats
    return {}, stats


def enrich_and_prune_index(
    repo_dir: str,
    cfg: Dict[str, Any],
    prune_noise: bool = False,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any], List[str]]:
    """Re-scan archived sessions with bounded RAM, independent artifact scanning, and dir_fd containment."""
    repo_dir = os.path.realpath(os.path.abspath(os.path.expanduser(repo_dir)))
    sessions_root = os.path.join(repo_dir, "sessions")
    sessions, stats = load_index(repo_dir)
    auto_prefixes = tuple(cfg.get("automated_prefixes", []))
    project_roots = list(cfg.get("project_roots", ["~/dev"]))
    known_dirs = _known_project_dirs(project_roots)
    pruned_ids: List[str] = []

    for cid in list(sessions.keys()):
        rec = sessions[cid]
        cat = rec.get("category", "human")
        if not rec.get("harness"):
            rec["harness"] = "agy"

        if cat == "human":
            drel = rec.get("dialoguePath", "")
            if not drel:
                continue
            try:
                dabs = safe_join_under(repo_dir, drel)
            except ValueError:
                continue
            if not os.path.isfile(dabs):
                del sessions[cid]
                continue
            with open(dabs, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read(MAX_ENRICH_DIALOGUE_BYTES)

            arts = list(rec.get("artifactFiles") or [])
            turns = int(rec.get("turnCount", 0))
            title = (rec.get("title") or "").strip()
            first_u = derive_first_user_line(txt)

            is_auto_noise = any(title.startswith(p) or first_u.startswith(p) for p in auto_prefixes)
            is_empty = turns == 0 and not arts

            if prune_noise and not arts and (is_auto_noise or is_empty):
                sess_dir = os.path.realpath(os.path.dirname(dabs))
                rel_from_sessions = os.path.relpath(sess_dir, sessions_root)
                parts = rel_from_sessions.split(os.sep)
                if (
                    sess_dir.startswith(sessions_root + os.sep)
                    and len(parts) >= 2
                    and not any(p in ("", ".", "..") for p in parts)
                    and os.path.isdir(sess_dir)
                    and not os.path.islink(sess_dir)
                ):
                    try:
                        safe_rmtree_under(sessions_root, *parts)
                        del sessions[cid]
                        pruned_ids.append(cid)
                        stats["automatedCulled"] = int(stats.get("automatedCulled", 0)) + 1
                    except (ValueError, OSError):
                        pass
                continue

            chunks = [txt]
            headings: List[str] = []
            rel_dir = os.path.dirname(drel)
            for afn in arts[:6]:
                try:
                    ap = safe_join_under(repo_dir, rel_dir, "artifacts", os.path.basename(afn))
                except ValueError:
                    continue
                if os.path.isfile(ap):
                    try:
                        with open(ap, "r", encoding="utf-8", errors="replace") as af:
                            atxt = af.read(32768)
                        chunks.append(atxt)
                        h1 = _first_h1_from_text(atxt)
                        if h1:
                            headings.append(h1)
                    except OSError:
                        pass

            projects = extract_projects_from_text(
                chunks, project_roots, cwd_hint=rec.get("cwd", ""), known_dirs=known_dirs
            )
            display_title = derive_display_title(title, txt, arts, projects)

            rec["projects"] = projects
            rec["displayTitle"] = scrub_then_truncate(display_title, 160)
            if headings:
                rec["artifactHeadings"] = headings
            if first_u and not rec.get("firstPromptPreview"):
                rec["firstPromptPreview"] = scrub_then_truncate(first_u, 120)

        elif cat == "subagent_resources":
            drel = rec.get("digestPath", "")
            if not drel:
                continue
            try:
                dabs = safe_join_under(repo_dir, drel)
            except ValueError:
                continue
            if os.path.isfile(dabs):
                with open(dabs, "r", encoding="utf-8", errors="replace") as f:
                    txt = f.read(100000)
                rec["projects"] = extract_projects_from_text(txt, project_roots, known_dirs=known_dirs)
                rec["displayTitle"] = scrub_then_truncate(
                    (rec.get("title") or rec.get("rootConversationId", "")[:8]).strip('"'), 160
                )

    return sessions, stats, pruned_ids


def write_index_summary(state_dir: str, sessions: Dict[str, Dict[str, Any]], stats: Dict[str, Any]) -> None:
    """Write tiny (<4KB) summary JSON read by SessionStart hooks for zero-cost agent awareness."""
    sdir = ensure_private_dir(state_dir, mode=0o700)
    humans = [r for r in sessions.values() if r.get("category") == "human"]
    digests = [r for r in sessions.values() if r.get("category") == "subagent_resources"]
    proj_stats: Dict[str, Dict[str, int]] = {}
    for r in humans:
        acnt = len(r.get("artifactFiles") or [])
        for p in r.get("projects") or []:
            ent = proj_stats.setdefault(p, {"sessions": 0, "artifacts": 0})
            ent["sessions"] += 1
            ent["artifacts"] += acnt
    summary = {
        "updated_iso": datetime.now(timezone.utc).isoformat(),
        "human_count": len(humans),
        "digest_count": len(digests),
        "reclaimed_bytes": int(stats.get("totalReclaimedBytes", 0)),
        "projects": proj_stats,
    }
    atomic_write_text(os.path.join(sdir, "index_summary.json"), json.dumps(summary, indent=2) + "\n", mode=0o600)


def rebuild_index_files(
    repo_dir: str,
    sessions: Dict[str, Dict[str, Any]],
    stats: Dict[str, Any],
    github_repo: str = "",
    state_dir: Optional[str] = None,
    secret_backend: str = "none",
    remote_url: str = "",
    branch: str = "main",
) -> None:
    """Stream index.json, INDEX.md, and STE100 README.md atomically with 0600 permissions and escaped Markdown."""
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    ensure_private_dir(repo_dir, mode=0o700)

    idx_dest = os.path.join(repo_dir, "index.json")
    idx_fd, idx_tmp = open_atomic_tmp(idx_dest, mode=0o600)
    try:
        try:
            idx_f = os.fdopen(idx_fd, "w", encoding="utf-8")
        except BaseException:
            os.close(idx_fd)
            raise
        with idx_f:
            json.dump({"version": 2, "stats": stats, "sessions": sessions}, idx_f, indent=2, sort_keys=True)
            idx_f.write("\n")
            idx_f.flush()
            os.fsync(idx_f.fileno())
        os.replace(idx_tmp, idx_dest)
    except BaseException:
        try:
            os.unlink(idx_tmp)
        except OSError:
            pass
        raise

    items = sorted(
        sessions.values(),
        key=lambda r: r.get("updateTime") or r.get("createTime") or "",
        reverse=True,
    )
    humans = [r for r in items if r.get("category") == "human"]
    sub_res = [r for r in items if r.get("category") == "subagent_resources"]
    harnesses_present = sorted({_md_inline(r.get("harness", "agy"), 24) for r in items})
    tot_orig = int(stats.get("totalReclaimedBytes", 0)) or sum(
        int(r.get("originalSizeBytes", 0)) for r in items
    )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if secret_backend == "none":
        sec_badge = '<img src="https://img.shields.io/badge/Secrets-Redacted%20Only-2EA043?style=for-the-badge&amp;logo=gnuprivacyguard&amp;logoColor=white" alt="Secrets Redacted Only" width="218" height="28" /> '
        sec_lines = [
            "- Kanzetl scans every exported file for API keys, tokens, passwords, and private keys.",
            "- It replaces each secret in GitHub files with a reference tag (`[REDACTED:<LABEL>#<hash8>]`) and verifies zero leaks before push.",
            "- Under the default `none` backend, Kanzetl stores zero secrets locally.",
        ]
        vault_cmds = [
            "# Check secret backend status",
            "kanzetl vault status",
        ]
    elif secret_backend == "local_file":
        sec_badge = '<img src="https://img.shields.io/badge/Secret%20Vault-chmod%20600-2EA043?style=for-the-badge&amp;logo=gnuprivacyguard&amp;logoColor=white" alt="Secret Vault chmod 600" width="232" height="28" /> '
        sec_lines = [
            "- Kanzetl scans every exported file for API keys, tokens, passwords, and private keys.",
            "- It replaces each secret in GitHub files with a reference tag (`[REDACTED:<LABEL>#<hash8>]`).",
            "- Optional `local_file` backend saves originals locally outside this Git repository with mode `0600`.",
        ]
        vault_cmds = [
            "# Check secret backend status or list reference tags",
            "kanzetl vault status",
            "kanzetl vault list",
        ]
    else:
        sec_badge = '<img src="https://img.shields.io/badge/Secrets-Pluggable%20Backends-2EA043?style=for-the-badge&amp;logo=gnuprivacyguard&amp;logoColor=white" alt="Pluggable Secret Backends" width="256" height="28" /> '
        sec_lines = [
            "- Kanzetl scans every exported file for API keys, tokens, passwords, and private keys.",
            "- It replaces each secret in GitHub files with a reference tag (`[REDACTED:<LABEL>#<hash8>]`).",
            f"- Scrubbed credentials are forwarded via pluggable backend `{_md_inline(secret_backend, 64)}` (never stored in this Git repository).",
        ]
        vault_cmds = [
            "# Check secret backend status",
            "kanzetl vault status",
        ]

    readme = [
        "# Kanzetl — Cold Storage for Agent Context",
        "",
        '<img src="https://img.shields.io/badge/Python-3%20Stdlib-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3 Stdlib" width="176" height="28" /> '
        '<img src="https://img.shields.io/badge/Git-Cold%20Storage-F05032?style=for-the-badge&amp;logo=git&amp;logoColor=white" alt="Git Cold Storage" width="188" height="28" /> '
        '<img src="https://img.shields.io/badge/Git%20Host-Any%20Private%20Repo-181717?style=for-the-badge&amp;logo=git&amp;logoColor=white" alt="Any Private Git Repo" width="246" height="28" /> '
        '<img src="https://img.shields.io/badge/Markdown-Indexed-000000?style=for-the-badge&amp;logo=markdown&amp;logoColor=white" alt="Markdown Indexed" width="197" height="28" /> '
        '<img src="https://img.shields.io/badge/JSON-Catalog-000000?style=for-the-badge&amp;logo=json&amp;logoColor=white" alt="JSON Catalog" width="157" height="28" /> '
        '<img src="https://img.shields.io/badge/POSIX-flock-000000?style=for-the-badge&amp;logo=apple&amp;logoColor=white" alt="POSIX flock" width="145" height="28" />',
        "",
        '<img src="https://img.shields.io/badge/Antigravity-agy-4285F4?style=for-the-badge&amp;logo=google&amp;logoColor=white" alt="Antigravity agy" width="175" height="28" /> '
        '<img src="https://img.shields.io/badge/Claude%20Code-Anthropic-D97757?style=for-the-badge&amp;logo=anthropic&amp;logoColor=white" alt="Claude Code" width="230" height="28" /> '
        '<img src="https://img.shields.io/badge/Codex-OpenAI-412991?style=for-the-badge&amp;logo=openai&amp;logoColor=white" alt="OpenAI Codex" width="141" height="28" /> '
        + sec_badge
        + '<img src="https://img.shields.io/badge/Dependencies-Zero-0E7490?style=for-the-badge" alt="Zero Dependencies" width="177" height="28" /> '
        '<img src="https://img.shields.io/badge/Memory-Agnostic-6D28D9?style=for-the-badge" alt="Memory Agnostic" width="169" height="28" />',
        "",
        "> **Kanz** (*Arabic*: treasure store) + **Tsetl** (*Yiddish*: index card)",
        "",
        "## Purpose",
        "",
        "Kanzetl archives old sessions from AI coding tools into this private Git repository.",
        "It supports Antigravity (`agy`), Claude Code (`claude`), and OpenAI Codex (`codex`).",
        "It reduces local disk usage and keeps important context available for future searches.",
        "Kanzetl works with any active memory system, such as Sulcus, mem0, Supermemory, or Honcho.",
        "",
        "## How Kanzetl Works",
        "",
        "### 1. Select Important Content",
        "- **Human sessions (`sessions/`)**: Kanzetl streams clean `dialogue.md` files, copies Markdown artifacts into `artifacts/`, and writes `metadata.json`.",
        "- **Subagent results (`subagent_resources/`)**: Kanzetl keeps only final deliverables and Markdown artifacts for each root session.",
        "- **Excluded data**: Kanzetl removes automated warmup runs, test harnesses, raw tool logs, and temporary media from local disk. It does not store that data in this repository.",
        "",
        "### 2. Redact Secrets Before Upload",
        *sec_lines,
        "",
        "### 3. Verify Remote Storage Before Deletion",
        f"- Kanzetl pulls updates with `git pull --ff-only`, commits new records, and pushes to `origin/{_md_inline(branch, 64)}`.",
        f"- It checks that local `HEAD` matches `origin/{_md_inline(branch, 64)}` through `git ls-remote`.",
        "- Kanzetl deletes local session files only after that check passes.",
        "- It skips active sessions, sessions modified in the last 24 hours, pinned sessions, starred sessions, and protected title patterns.",
        "",
        "### 4. Monitor System Pressure and Available Disk Space",
        "- `SessionStart` hooks inject live `<kanzetl-status>` context, low-disk alerts, and one-time banners without starting disk work.",
        "- `Stop` hooks start a low-priority (`nice 19`, disk-throttled, memory-capped) background sync only when the session is idle and host CPU, memory, and thermal pressure permit.",
        "- When available disk space drops below threshold, Kanzetl wakes early with exponential anti-thrashing backoff, reclaims zero-git noise first, and archives largest sessions first in micro-batches.",
        "- Every sync records live RSS, duration, pressure snapshots, and reclaimed bytes in `~/.config/kanzetl/state/activity.jsonl`.",
        "",
        "## Archive Status",
        "",
        f"- **Last Updated**: `{now_iso}`",
        f"- **Indexed Harnesses**: `{', '.join(harnesses_present) or 'none'}`",
        f"- **Human Sessions**: **{len(humans)}**",
        f"- **Subagent Digests**: **{len(sub_res)}** (from {stats.get('subagentsCulled', 0)} removed subagents)",
        f"- **Removed Automated Runs**: **{stats.get('automatedCulled', 0)}**",
        f"- **Reclaimed Disk Space**: **{fmt_bytes(tot_orig)}**",
        "",
        "## Repository Structure",
        "",
        "```text",
        ".",
        "├── README.md                  # System overview and live status",
        "├── INDEX.md                   # Project index and session table",
        "├── index.json                 # Machine-readable catalog",
        "├── sessions/                  # Human dialogues, metadata, and artifacts",
        "│   └── <YYYY-MM>/<slug>__<id>/",
        "│       ├── dialogue.md",
        "│       ├── metadata.json",
        "│       └── artifacts/*.md",
        "└── subagent_resources/        # Final subagent deliverables by root session",
        "    └── <root-slug>__<id>/deliverables.md",
        "```",
        "",
        "## Commands",
        "",
        "Run these commands from any terminal or agent harness:",
        "",
        "```bash",
        "# Search the index and full archive text",
        "kanzetl query '<topic>' [--project <repo>] [--harness agy|claude|codex] [--artifacts-only] [--sync]",
        "",
        "# Show archive status, live system pressure, disk headroom, and recent activity",
        "kanzetl status",
        "",
        "# View or change ~/.config/kanzetl/config.json",
        "kanzetl config show",
        "kanzetl config set retention_days.human 14",
        "kanzetl config protect --add-pattern 'Confidential'",
        "",
        *vault_cmds,
        "",
        "# Preview a sync or install hooks for a harness",
        "kanzetl sync --dry-run",
        "kanzetl install claude   # or agy | codex | all",
        "```",
        "",
        "Open [INDEX.md](./INDEX.md) to browse by project or date. Read [index.json](./index.json) for automated lookups.",
        "",
    ]
    atomic_write_text(os.path.join(repo_dir, "README.md"), "\n".join(readme), mode=0o600, fsync=True)

    by_proj: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for r in humans:
        for p in r.get("projects") or []:
            by_proj[p].append(r)

    md_dest = os.path.join(repo_dir, "INDEX.md")
    md_fd, md_tmp = open_atomic_tmp(md_dest, mode=0o600)
    try:
        try:
            mf = os.fdopen(md_fd, "w", encoding="utf-8")
        except BaseException:
            os.close(md_fd)
            raise
        with mf:
            mf.write("# kanzetl Cold-Storage Index\n\n")
            mf.write(
                f"_Updated `{now_iso}` — {len(humans)} human sessions, {len(sub_res)} subagent deliverable digests "
                f"across `{', '.join(harnesses_present) or 'agy'}` ({fmt_bytes(tot_orig)} local space reclaimed)._\n\n"
            )
            mf.write('> Retrieve quickly from any harness or terminal: `kanzetl query "<topic>" [--project <name>] [--artifacts-only]`\n\n')

            if by_proj:
                mf.write("## By Project\n\n")
                mf.write("| Project | Sessions | Key Artifacts | Latest |\n")
                mf.write("| :--- | ---: | :--- | :--- |\n")
                for proj, recs in sorted(by_proj.items(), key=lambda x: (-len(x[1]), x[0])):
                    art_names: List[str] = []
                    for r in recs:
                        for af in r.get("artifactFiles") or []:
                            clean_af = _md_cell(af, 64)
                            if clean_af and clean_af not in art_names:
                                art_names.append(clean_af)
                    art_preview = ", ".join(f"`{a}`" for a in art_names[:4])
                    if len(art_names) > 4:
                        art_preview += f" (+{len(art_names) - 4})"
                    latest = recs[0]
                    latest_dt = _md_cell((latest.get("updateTime") or latest.get("createTime") or "")[:10], 10)
                    latest_title = _md_cell(
                        scrub_then_truncate(latest.get("displayTitle") or latest.get("title") or "", 42), 42
                    )
                    latest_link = _md_link_target(latest.get("dialoguePath", ""))
                    mf.write(
                        f"| `{_md_cell(proj, 48)}` | {len(recs)} | {art_preview or '—'} | {latest_dt} [{latest_title}]({latest_link}) |\n"
                    )
                mf.write("\n")

            mf.write("## Human Sessions (Chronological)\n\n")
            mf.write("| Date | Harness | ID | Projects | Artifacts | Title | Archive |\n")
            mf.write("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")
            for r in humans:
                dt = _md_cell((r.get("updateTime") or r.get("createTime") or "")[:10], 10)
                hname = _md_cell(r.get("harness", "agy"), 16)
                rid_short = sanitize_id_token(str(r.get("id", "")), 8)
                projs = ", ".join(f"`{_md_cell(p, 32)}`" for p in (r.get("projects") or [])[:2]) or "—"
                arts = [_md_cell(a, 48) for a in (r.get("artifactFiles") or [])]
                if not arts:
                    art_col = "—"
                elif len(arts) <= 2:
                    art_col = ", ".join(f"`{a}`" for a in arts)
                else:
                    art_col = f"`{arts[0]}` (+{len(arts) - 1})"
                title = _md_cell(
                    scrub_then_truncate(r.get("displayTitle") or r.get("title") or "(untitled)", 64), 64
                )
                rel = _md_link_target(r.get("dialoguePath", ""))
                mf.write(f"| {dt} | `{hname}` | `{rid_short}` | {projs} | {art_col} | {title} | [dialogue]({rel}) |\n")

            if sub_res:
                mf.write("\n## Subagent Deliverable Digests\n\n")
                mf.write("| Harness | Root ID | Projects | Root Title | Highlights | Digest |\n")
                mf.write("| :--- | :--- | :--- | :--- | ---: | :--- |\n")
                for r in sub_res:
                    rid = sanitize_id_token(str(r.get("rootConversationId") or r.get("id", "")), 8)
                    hname = _md_cell(r.get("harness", "agy"), 16)
                    projs = ", ".join(f"`{_md_cell(p, 32)}`" for p in (r.get("projects") or [])[:2]) or "—"
                    rtitle = _md_cell(
                        scrub_then_truncate(r.get("displayTitle") or r.get("title") or rid, 54), 54
                    )
                    rel = _md_link_target(r.get("digestPath", ""))
                    mf.write(
                        f"| `{hname}` | `{rid}` | {projs} | {rtitle} | {int(r.get('highlightCount', 0))} | [digest]({rel}) |\n"
                    )
            mf.write("\n")
            mf.flush()
            os.fsync(mf.fileno())
        os.replace(md_tmp, md_dest)
    except BaseException:
        try:
            os.unlink(md_tmp)
        except OSError:
            pass
        raise

    if state_dir:
        write_index_summary(state_dir, sessions, stats)


def write_pointer_file(
    pointer_path: str,
    repo_dir: str,
    github_repo: str,
    vault_path: str,
    sessions: Dict[str, Dict[str, Any]],
    stats: Dict[str, Any],
    secret_backend: str = "none",
    remote_url: str = "",
    branch: str = "main",
) -> None:
    pointer_path = os.path.expanduser(pointer_path)
    humans = sum(1 for r in sessions.values() if r.get("category") == "human")
    sub_digests = sum(1 for r in sessions.values() if r.get("category") == "subagent_resources")
    tot_orig = int(stats.get("totalReclaimedBytes", 0))
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    disp_remote = format_remote_display(remote_url, github_repo) or "(unconfigured)"
    if secret_backend == "local_file":
        sec_line = f"- **Optional Local Secret Vault (`chmod 600`, never pushed)**: `{_md_inline(os.path.expanduser(vault_path), 260)}`"
    elif secret_backend == "none":
        sec_line = "- **Secret Handling**: Redact-only (`backend=none`; zero secrets stored in Kanzetl)"
    else:
        sec_line = f"- **Secret Handling**: Pluggable backend `{_md_inline(secret_backend, 64)}` (redacted in Git)"
    content = f"""# kanzetl Cold-Storage Pointer

Archived high-signal AI coding history (human dialogues, Markdown artifacts, and important subagent deliverables) is stored in private Git cold storage and indexed locally by **`kanzetl`**.

- **Private Git Remote**: {_md_inline(disp_remote, 200)} (branch: `{_md_inline(branch, 64)}`)
- **Local Clone**: `{_md_inline(os.path.expanduser(repo_dir), 260)}`
- **Index**: `{_md_inline(os.path.join(os.path.expanduser(repo_dir), 'INDEX.md'), 260)}` & `index.json`
{sec_line}
- **Last Sync**: `{now_iso}`
- **Indexed**: {humans} human sessions, {sub_digests} subagent deliverable digests ({fmt_bytes(tot_orig)} local space reclaimed)

## Commands
```bash
kanzetl query "<topic>" [--project <repo>] [--artifacts-only] [--sync]
kanzetl status
kanzetl config show
```
"""
    atomic_write_text(pointer_path, content, mode=0o600, fsync=True)


def write_human_session_to_repo(
    repo_dir: str,
    harness: str,
    cid: str,
    raw_title: str,
    summary: str,
    cwd: str,
    create_time: str,
    update_time: str,
    tags: List[str],
    turns: Iterable[Dict[str, Any]],
    artifact_sources: List[Tuple[str, str]],
    orig_bytes: int,
    project_roots: List[str],
    vault: Optional[SecretVault] = None,
    abort_if_empty: bool = False,
) -> Tuple[Optional[Dict[str, Any]], int]:
    """O(1)-RAM streaming export into private 0700 staging dir, verified clean before moving into sessions/."""
    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    ensure_private_dir(repo_dir, mode=0o700)
    ym = (update_time or create_time or "unknown")[:7]
    if not re.match(r"^\d{4}-\d{2}$", ym):
        ym = "unknown"

    vmeta = {"harness": harness, "conversationId": cid, "title": scrub_then_truncate(raw_title, 120), "source": "dialogue.md"}

    def _scrub(s: str, source_override: Optional[str] = None) -> str:
        meta = dict(vmeta)
        if source_override:
            meta["source"] = source_override
        cleaned, cap = scrub_text_and_capture(s, meta)
        if vault and cap:
            vault.record(cap)
        return cleaned

    safe_id = sanitize_id_token(cid, 8)
    stage_root = ensure_private_dir(os.path.join(repo_dir, STAGE_DIR_NAME), mode=0o700)
    stage_dir = ensure_private_dir(
        os.path.join(stage_root, f"{os.getpid()}_{safe_id}_{secrets.token_hex(4)}"), mode=0o700
    )

    try:
        # 1. Stream turns one-by-one into 0600 O_EXCL|O_NOFOLLOW stage/dialogue.body
        body_path = os.path.join(stage_dir, "dialogue.body")
        user_turns = 0
        total_turns_written = 0
        body_bytes_written = 0
        truncated_dialogue = False
        sample_parts: List[str] = []
        sample_len = 0

        def _append_sample(chunk: str) -> None:
            nonlocal sample_len
            if sample_len < MAX_ENRICH_DIALOGUE_BYTES:
                take = chunk[: MAX_ENRICH_DIALOGUE_BYTES - sample_len]
                sample_parts.append(take)
                sample_len += len(take)

        bf_fd = os.open(body_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        try:
            bf_obj = os.fdopen(bf_fd, "w", encoding="utf-8")
        except BaseException:
            os.close(bf_fd)
            raise
        with bf_obj as bf:
            for turn in turns:
                role = turn.get("role", "")
                ts = _md_inline((turn.get("ts") or "")[:19].replace("T", " "), 24)
                text = (turn.get("text") or "").strip()
                tools = turn.get("tools") or []
                model = _md_inline(turn.get("model") or "", 48)
                block_lines: List[str] = []

                if role == "user" and text:
                    user_turns += 1
                    clean_txt = scrub_then_truncate(text, MAX_TURN_TEXT_CHARS, vault=vault, context_meta=vmeta)
                    block_lines.extend([f"## User ({ts})", "", clean_txt, ""])
                elif role == "assistant":
                    if text:
                        hdr = f"### Assistant ({ts}{f' · {model}' if model else ''})"
                        clean_txt = scrub_then_truncate(text, MAX_TURN_TEXT_CHARS, vault=vault, context_meta=vmeta)
                        block_lines.extend([hdr, "", clean_txt, ""])
                    if tools:
                        tool_str = _md_inline(
                            scrub_then_truncate(", ".join(str(t) for t in tools), 160, vault=vault, context_meta=vmeta),
                            160,
                        )
                        block_lines.extend([f"> _Tools invoked ({len(tools)}): `{tool_str}`_", ""])
                elif role == "error" and text:
                    clean_err = scrub_then_truncate(text, 500, vault=vault, context_meta=vmeta).replace("\n", " ")
                    block_lines.extend([f"> **Error ({ts})**: {clean_err}", ""])

                if not block_lines:
                    continue
                total_turns_written += 1
                block = "\n".join(block_lines) + "\n"
                leaks = find_unscrubbed_secrets(block)
                if leaks:
                    raise RuntimeError(f"Unscrubbed secret pattern {leaks} remained in turn {total_turns_written}")

                b_len = len(block.encode("utf-8"))
                if body_bytes_written + b_len > MAX_DIALOGUE_EXPORT_BYTES:
                    if not truncated_dialogue:
                        bf.write(
                            f"\n---\n\n_Dialogue truncated at {fmt_bytes(MAX_DIALOGUE_EXPORT_BYTES)} cold-storage cap._\n"
                        )
                        truncated_dialogue = True
                    continue
                bf.write(block)
                body_bytes_written += b_len
                _append_sample(block)

            if total_turns_written == 0:
                bf.write("_Session contained no visible user/assistant dialogue._\n")

        # 2. Stream artifacts ONE-BY-ONE into stage/artifacts/ (0600)
        artifact_names: List[str] = []
        headings: List[str] = []
        art_sample_chunks: List[str] = []
        stage_arts_dir = os.path.join(stage_dir, "artifacts")
        for fname, fpath in artifact_sources:
            safe_name = os.path.basename(fname)
            if not safe_name or safe_name != fname or os.path.islink(fpath) or not os.path.isfile(fpath):
                continue
            afd = os.open(fpath, os.O_RDONLY | _O_NOFOLLOW)
            try:
                with os.fdopen(afd, "r", encoding="utf-8", errors="replace") as sf:
                    raw_md = sf.read(MAX_ARTIFACT_READ_BYTES)
            except BaseException:
                try:
                    os.close(afd)
                except OSError:
                    pass
                raise
            scrubbed_md = _scrub(raw_md, source_override=f"artifacts/{safe_name}")
            del raw_md
            art_leaks = find_unscrubbed_secrets(scrubbed_md)
            if art_leaks:
                raise RuntimeError(f"Unscrubbed secret pattern {art_leaks} remained in artifact {safe_name}")
            ensure_private_dir(stage_arts_dir, mode=0o700)
            art_stage_abs = safe_join_under(stage_arts_dir, safe_name, single_segment=True)
            atomic_write_text(art_stage_abs, scrubbed_md, mode=0o600, fsync=False)
            artifact_names.append(safe_name)
            h1 = _first_h1_from_text(scrubbed_md)
            if h1:
                headings.append(h1)
            if len(art_sample_chunks) < 6:
                art_sample_chunks.append(scrubbed_md[:32768])
            del scrubbed_md

        if abort_if_empty and total_turns_written == 0 and not artifact_names:
            shutil.rmtree(stage_dir, ignore_errors=True)
            return None, 0

        clean_title_full = _scrub(raw_title)
        clean_summary = scrub_then_truncate(summary, 300, vault=vault, context_meta=vmeta)
        clean_cwd = _scrub(cwd)
        clean_tags = [_scrub(str(t)) for t in tags]

        sample_text = "".join(sample_parts)
        projects = extract_projects_from_text([sample_text, *art_sample_chunks], project_roots, cwd_hint=clean_cwd)
        display_title = _md_inline(derive_display_title(clean_title_full, sample_text, artifact_names, projects), 160)

        slug = slugify(display_title)
        folder_name = f"{slug}__{safe_id}" if harness == "agy" else f"{harness}__{slug}__{safe_id}"
        rel_dir = os.path.join("sessions", ym, folder_name)
        abs_dir = safe_join_under(repo_dir, rel_dir)

        clean_cid_hdr = _md_inline(_scrub(cid), 128)
        clean_ct_hdr = _md_inline(create_time, 48)
        clean_ut_hdr = _md_inline(update_time, 48)
        header = [
            f"# {display_title}",
            "",
            f"- **Harness**: `{_md_inline(harness, 24)}`",
            f"- **Session ID**: `{clean_cid_hdr}`",
            f"- **Created**: `{clean_ct_hdr}`",
            f"- **Last Updated**: `{clean_ut_hdr}`",
        ]
        if projects:
            header.append(f"- **Projects**: {', '.join(f'`{_md_inline(p, 48)}`' for p in projects)}")
        if artifact_names:
            header.append(
                f"- **Artifacts**: {', '.join(f'[{_md_cell(a, 64)}](./artifacts/{_md_link_target(a)})' for a in artifact_names)}"
            )
        header.extend(["", "---", ""])
        header_md = "\n".join(header)
        hdr_leaks = find_unscrubbed_secrets(header_md)
        if hdr_leaks:
            raise RuntimeError(f"Unscrubbed secret pattern {hdr_leaks} remained in {rel_dir}/dialogue.md header")

        # 3. Assemble stage/dialogue.md (0600 O_EXCL|O_NOFOLLOW)
        stage_dialogue = os.path.join(stage_dir, "dialogue.md")
        df_fd = os.open(stage_dialogue, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
        try:
            df_obj = os.fdopen(df_fd, "wb")
        except BaseException:
            os.close(df_fd)
            raise
        with df_obj as df:
            df.write(header_md.encode("utf-8"))
            with open(body_path, "rb") as bf:
                shutil.copyfileobj(bf, df, 65536)
            df.flush()
            os.fsync(df.fileno())
        os.unlink(body_path)

        dialogue_rel = os.path.join(rel_dir, "dialogue.md")
        meta_rel = os.path.join(rel_dir, "metadata.json")
        record: Dict[str, Any] = {
            "id": cid,
            "harness": harness,
            "category": "human",
            "title": scrub_then_truncate(clean_title_full, 200),
            "displayTitle": display_title,
            "summary": clean_summary,
            "cwd": clean_cwd,
            "projects": projects,
            "createTime": create_time,
            "updateTime": update_time,
            "tags": clean_tags,
            "turnCount": user_turns,
            "originalSizeBytes": orig_bytes,
            "artifactFiles": artifact_names,
            "artifactHeadings": headings,
            "dialoguePath": dialogue_rel,
            "metaPath": meta_rel,
            "archivedAt": datetime.now(timezone.utc).isoformat(),
        }
        meta_json = json.dumps(record, indent=2) + "\n"
        meta_leaks = find_unscrubbed_secrets(meta_json)
        if meta_leaks:
            raise RuntimeError(f"Unscrubbed secret pattern {meta_leaks} remained in {meta_rel}")
        atomic_write_text(os.path.join(stage_dir, "metadata.json"), meta_json, mode=0o600, fsync=True)

        # 4. Promote verified staged files into private 0700 destination directory
        ensure_private_dir(os.path.join(repo_dir, "sessions"), mode=0o700)
        ensure_private_dir(os.path.join(repo_dir, "sessions", ym), mode=0o700)
        ensure_private_dir(abs_dir, mode=0o700)
        dialogue_abs = safe_join_under(abs_dir, "dialogue.md", single_segment=True)
        meta_abs = safe_join_under(abs_dir, "metadata.json", single_segment=True)
        os.replace(stage_dialogue, dialogue_abs)
        os.replace(os.path.join(stage_dir, "metadata.json"), meta_abs)
        exported = os.lstat(dialogue_abs).st_size + os.lstat(meta_abs).st_size

        if artifact_names:
            dest_arts_dir = ensure_private_dir(safe_join_under(abs_dir, "artifacts", single_segment=True), mode=0o700)
            for safe_name in artifact_names:
                src_a = os.path.join(stage_arts_dir, safe_name)
                dst_a = safe_join_under(dest_arts_dir, safe_name, single_segment=True)
                os.replace(src_a, dst_a)
                exported += os.lstat(dst_a).st_size

        shutil.rmtree(stage_dir, ignore_errors=True)
        return record, exported
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def write_subagent_digest_to_repo(
    repo_dir: str,
    harness: str,
    root_id: str,
    root_title: str,
    highlights: List[Dict[str, Any]],
    total_sub_bytes: int,
    project_roots: List[str],
    existing_rec: Optional[Dict[str, Any]] = None,
    vault: Optional[SecretVault] = None,
) -> Tuple[Optional[Dict[str, Any]], int]:
    """Stream subagent artifacts one-by-one and atomically update 0600 deliverables.md."""
    if not highlights:
        return existing_rec, 0

    repo_dir = os.path.abspath(os.path.expanduser(repo_dir))
    ensure_private_dir(repo_dir, mode=0o700)
    root_tag = sanitize_id_token(root_id, 8) if root_id else "misc"
    clean_root_title = _md_inline(scrub_then_truncate(root_title or root_tag, 160, vault=vault), 160)
    folder = (
        f"{slugify(clean_root_title, 36)}__{root_tag}"
        if harness == "agy"
        else f"{harness}__{slugify(clean_root_title, 32)}__{root_tag}"
    )
    rel_dir = os.path.join("subagent_resources", folder)
    abs_dir = safe_join_under(repo_dir, rel_dir)

    digest_rel = os.path.join(rel_dir, "deliverables.md")
    digest_abs = safe_join_under(abs_dir, "deliverables.md", single_segment=True)

    artifact_files: List[str] = list((existing_rec or {}).get("artifactFiles") or [])
    prior_ids: Set[str] = set((existing_rec or {}).get("subagentIds") or [])
    new_sections: List[str] = []
    stage_root = ensure_private_dir(os.path.join(repo_dir, STAGE_DIR_NAME), mode=0o700)
    stage_dir = ensure_private_dir(
        os.path.join(stage_root, f"{os.getpid()}_sub_{root_tag}_{secrets.token_hex(4)}"), mode=0o700
    )
    staged_art_names: List[str] = []
    added = 0

    try:
        for h in sorted(highlights, key=lambda x: x.get("mtime", 0)):
            sid = h["id"]
            if sid in prior_ids:
                continue
            prior_ids.add(sid)
            added += 1

            safe_sid = sanitize_id_token(sid, 8)
            copied_arts: List[str] = []
            for fname, fpath in h.get("artifactPaths") or []:
                safe_fn = os.path.basename(fname)
                if not safe_fn or safe_fn != fname or os.path.islink(fpath) or not os.path.isfile(fpath):
                    continue
                dest_name = f"{safe_sid}_{safe_fn}"
                afd = os.open(fpath, os.O_RDONLY | _O_NOFOLLOW)
                try:
                    with os.fdopen(afd, "r", encoding="utf-8", errors="replace") as sf:
                        raw_md = sf.read(MAX_ARTIFACT_READ_BYTES)
                except BaseException:
                    try:
                        os.close(afd)
                    except OSError:
                        pass
                    raise
                cleaned_md, cap = scrub_text_and_capture(
                    raw_md,
                    {"harness": harness, "conversationId": sid, "title": clean_root_title[:100], "source": f"artifacts/{dest_name}"},
                )
                del raw_md
                if vault and cap:
                    vault.record(cap)
                art_leaks = find_unscrubbed_secrets(cleaned_md)
                if art_leaks:
                    raise RuntimeError(f"Unscrubbed secret pattern {art_leaks} remained in subagent artifact {dest_name}")
                atomic_write_text(safe_join_under(stage_dir, dest_name, single_segment=True), cleaned_md, mode=0o600, fsync=False)
                del cleaned_md
                staged_art_names.append(dest_name)
                copied_arts.append(dest_name)
                if dest_name not in artifact_files:
                    artifact_files.append(dest_name)

            dt = _md_inline(
                h.get("ts") or datetime.fromtimestamp(h.get("mtime", 0), timezone.utc).strftime("%Y-%m-%d %H:%M"), 24
            )
            sec = [f"## Subagent `{safe_sid}` ({dt})", ""]
            if h.get("taskBrief"):
                brief = scrub_then_truncate(str(h["taskBrief"]).replace("\n", " "), 300, vault=vault)
                sec.extend([f"**Task**: {brief}", ""])
            if copied_arts:
                sec.extend(
                    [f"**Artifacts**: {', '.join(f'[{_md_cell(a, 64)}](./artifacts/{_md_link_target(a)})' for a in copied_arts)}", ""]
                )
            if h.get("deliverable"):
                deliv = scrub_then_truncate(str(h["deliverable"]), MAX_TURN_TEXT_CHARS, vault=vault)
                sec.extend([deliv, ""])
            sec.extend(["---", ""])
            new_sections.append("\n".join(sec))

        if added == 0:
            shutil.rmtree(stage_dir, ignore_errors=True)
            return existing_rec, 0

        new_chunk = "\n".join(new_sections)
        leaks = find_unscrubbed_secrets(new_chunk)
        if leaks:
            raise RuntimeError(f"Unscrubbed secret pattern {leaks} remained in {digest_rel}")

        clean_root_id = _md_inline(scrub_text(root_id), 128)
        hdr = (
            f"# Subagent Deliverables — {clean_root_title}\n\n"
            f"- **Harness**: `{_md_inline(harness, 24)}`\n"
            f"- **Root Session**: `{clean_root_id}`\n"
            f"- _High-signal deliverables and artifacts only._\n\n"
            f"---\n\n"
        )
        hdr_leaks = find_unscrubbed_secrets(hdr)
        if hdr_leaks:
            raise RuntimeError(f"Unscrubbed secret pattern {hdr_leaks} remained in {digest_rel} header")

        ensure_private_dir(os.path.join(repo_dir, "subagent_resources"), mode=0o700)
        ensure_private_dir(abs_dir, mode=0o700)
        exported_bytes = 0
        if staged_art_names:
            dest_arts = ensure_private_dir(safe_join_under(abs_dir, "artifacts", single_segment=True), mode=0o700)
            for dest_name in staged_art_names:
                src_a = os.path.join(stage_dir, dest_name)
                dst_a = safe_join_under(dest_arts, dest_name, single_segment=True)
                os.replace(src_a, dst_a)
                exported_bytes += os.lstat(dst_a).st_size

        tmp_fd, tmp_digest = open_atomic_tmp(digest_abs, mode=0o600)
        try:
            try:
                tf = os.fdopen(tmp_fd, "wb")
            except BaseException:
                os.close(tmp_fd)
                raise
            with tf:
                if os.path.isfile(digest_abs) and not os.path.islink(digest_abs):
                    rfd = os.open(digest_abs, os.O_RDONLY | _O_NOFOLLOW)
                    try:
                        with os.fdopen(rfd, "rb") as rf:
                            shutil.copyfileobj(rf, tf, 65536)
                    except BaseException:
                        try:
                            os.close(rfd)
                        except OSError:
                            pass
                        raise
                    tf.write(b"\n")
                else:
                    tf.write(hdr.encode("utf-8"))
                tf.write(new_chunk.encode("utf-8"))
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(tmp_digest, digest_abs)
            fsync_directory(abs_dir)
        except BaseException:
            try:
                os.unlink(tmp_digest)
            except OSError:
                pass
            raise

        exported_bytes += len(new_chunk.encode("utf-8"))
        shutil.rmtree(stage_dir, ignore_errors=True)
    except BaseException:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    rec_id = f"subagents:{root_id}" if harness == "agy" else f"subagents:{harness}:{root_id}"
    projects = extract_projects_from_text(new_chunk, project_roots)
    existing_projs = list((existing_rec or {}).get("projects") or [])
    for p in projects:
        if p not in existing_projs:
            existing_projs.append(p)

    rec = {
        "id": rec_id,
        "harness": harness,
        "category": "subagent_resources",
        "rootConversationId": root_id,
        "title": clean_root_title,
        "displayTitle": clean_root_title.strip('"'),
        "projects": existing_projs[:4],
        "digestPath": digest_rel,
        "artifactFiles": artifact_files,
        "subagentIds": sorted(prior_ids),
        "highlightCount": len(prior_ids),
        "updateTime": datetime.now(timezone.utc).isoformat(),
        "originalSizeBytes": int((existing_rec or {}).get("originalSizeBytes", 0)) + total_sub_bytes,
    }
    return rec, exported_bytes
