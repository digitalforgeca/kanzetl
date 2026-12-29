"""Shared harness adapter interfaces, normalized records, bounded streaming readers, and symlink-safe walkers."""

from __future__ import annotations

import os
import stat
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from ..process_safety import resolve_trusted_binary, run_bounded_subprocess
from ..vault import SecretVault, scrub_text_and_capture

MAX_JSONL_LINE_BYTES = 2 * 1024 * 1024  # 2 MiB exact raw-byte cap per parsed JSONL line
HARVEST_CHUNK_BYTES = 65536             # 64 KiB streaming window
HARVEST_OVERLAP_BYTES = 4096            # 4 KiB overlap catches multiline PEM keys across boundaries
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


@dataclass
class SessionCandidate:
    harness: str
    id: str
    category: str  # "human" | "subagent" | "automated"
    title: str
    summary: str
    cwd: str
    create_time: str
    update_time: str
    mtime: float
    size_bytes: int
    tags: List[str] = field(default_factory=list)
    root_id: str = ""
    root_title: str = ""
    is_active: bool = False
    is_pinned: bool = False
    is_starred: bool = False
    first_prompt_hint: str = ""
    artifact_paths: List[Tuple[str, str]] = field(default_factory=list)
    secret_scan_paths: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ExtractedDialogue:
    turns: List[Dict[str, Any]]
    artifact_paths: List[Tuple[str, str]]


@dataclass
class ExtractedSubagent:
    id: str
    root_id: str
    root_title: str
    task_brief: str
    deliverable: str
    ts: str
    mtime: float
    artifact_paths: List[Tuple[str, str]] = field(default_factory=list)


def is_automated_prompt(title: str, first_prompt: str, prefixes: Tuple[str, ...]) -> bool:
    t = (title or "").strip()
    fp = (first_prompt or "").strip()
    return any(t.startswith(p) or fp.startswith(p) for p in prefixes)


def effective_retention_seconds(cfg: Dict[str, Any], low_disk: bool = False) -> Tuple[float, float, float, float]:
    """Return (ret_human_sec, ret_sub_sec, ret_auto_sec, min_idle_sec), honoring low-disk retention safely."""
    min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
    ret = cfg.get("retention_days") or {}
    h_days = float(ret.get("human", 7))
    s_days = float(ret.get("subagent", 7))
    a_days = float(ret.get("automated", 3))
    if low_disk:
        lret = ((cfg.get("disk_pressure") or {}).get("low_space_retention_days")) or {}
        h_days = min(h_days, float(lret.get("human", h_days)))
        s_days = min(s_days, float(lret.get("subagent", s_days)))
        a_days = min(a_days, float(lret.get("automated", a_days)))
    return (
        max(min_idle_sec, h_days * 86400.0),
        max(min_idle_sec, s_days * 86400.0),
        max(min_idle_sec, a_days * 86400.0),
        min_idle_sec,
    )


def check_protection(
    cand: SessionCandidate,
    cfg: Dict[str, Any],
    active_ids: Set[str],
    now: float,
) -> Tuple[bool, str]:
    """Return (True, reason) if a candidate must NOT be archived or culled."""
    if cand.is_active or cand.id in active_ids:
        return True, "active"

    prot = cfg.get("protection") or {}
    # Optional ID prefix protection (scoped to Antigravity so untrusted JSONL IDs cannot spoof prefixes)
    id_prefixes = tuple(str(p) for p in (prot.get("protected_id_prefixes") or []) if p)
    if cand.harness == "agy" and id_prefixes and cand.id.startswith(id_prefixes):
        return True, "protected_id_prefix"

    prot_ids = set(prot.get("protected_ids") or [])
    if cand.id in prot_ids or (cand.root_id and cand.root_id in prot_ids):
        return True, "protected_id"

    min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
    if now - cand.mtime < min_idle_sec:
        return True, "recently_modified"

    if prot.get("protect_pinned_and_starred", True):
        if cand.is_pinned:
            return True, "pinned"
        if cand.is_starred:
            return True, "starred"

    patterns = [p.lower() for p in (prot.get("protected_title_patterns") or []) if p]
    for label, text in (("self", cand.title or cand.summary), ("root", cand.root_title)):
        low = (text or "").lower()
        for pat in patterns:
            if pat in low:
                return True, f"{label}_title_pattern:{pat}"

    return False, ""


def iter_regular_files_under(root_dir: str, suffix: str = "") -> Iterator[str]:
    """Iterative, O(depth)-FD, symlink-safe file walker (never follows directory or file symlinks)."""
    if not root_dir or os.path.islink(root_dir) or not os.path.isdir(root_dir):
        return
    stack = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        subdirs: List[str] = []
        for e in entries:
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    subdirs.append(e.path)
                elif e.is_file(follow_symlinks=False):
                    if not suffix or e.name.endswith(suffix):
                        yield e.path
            except OSError:
                continue
        for sd in reversed(subdirs):
            stack.append(sd)


def _open_regular_nofollow(path: str, max_bytes: Optional[int] = None) -> Optional[int]:
    """Open a regular non-symlink file safely (blocks FIFOs/devices/symlinks), returning fd or None."""
    if not path or os.path.islink(path):
        return None
    flags = os.O_RDONLY | _O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return None
        if max_bytes is not None and st.st_size > max_bytes:
            os.close(fd)
            return None
        return fd
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def iter_bounded_lines(
    path: str,
    max_line_bytes: int = MAX_JSONL_LINE_BYTES,
    max_file_bytes: Optional[int] = None,
) -> Iterator[str]:
    """Stream UTF-8 lines capped at exact raw max_line_bytes without OOM, regardless of total file size."""
    fd = _open_regular_nofollow(path, max_file_bytes)
    if fd is None:
        return
    try:
        f = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with f:
        while True:
            raw = f.readline(max_line_bytes)
            if not raw:
                break
            if not raw.endswith(b"\n") and len(raw) >= max_line_bytes:
                while True:
                    discard = f.readline(65536)
                    if not discard or discard.endswith(b"\n"):
                        break
                continue
            yield raw.decode("utf-8", errors="replace")


def harvest_secrets_from_paths(
    paths: List[str],
    harness: str,
    cid: str,
    title: str,
    vault: Any,
    should_stop: Optional[Callable[[], Optional[str]]] = None,
) -> int:
    """Stream local files in O(1)-RAM 64 KiB overlapping windows (no file-size skip; catches multiline PEMs)."""
    if vault is None or not getattr(vault, "stores_secrets", True):
        return 0
    added = 0
    seen_paths: Set[str] = set()
    for p in paths:
        if should_stop and should_stop():
            break
        if not p or p in seen_paths:
            continue
        seen_paths.add(p)
        fd = _open_regular_nofollow(p, max_bytes=None)
        if fd is None:
            continue
        vmeta = {
            "harness": harness,
            "conversationId": cid,
            "title": (title or cid[:8])[:120],
            "source": os.path.basename(p),
        }
        try:
            try:
                f = os.fdopen(fd, "r", encoding="utf-8", errors="replace")
            except BaseException:
                os.close(fd)
                raise
            with f:
                tail = ""
                chunks_read = 0
                while True:
                    if should_stop and (chunks_read % 32 == 0) and should_stop():
                        break
                    chunk = f.read(HARVEST_CHUNK_BYTES)
                    if not chunk:
                        break
                    chunks_read += 1
                    window = tail + chunk
                    _, cap = scrub_text_and_capture(window, vmeta)
                    if cap:
                        added += vault.record(cap)
                    tail = window[-HARVEST_OVERLAP_BYTES:] if len(chunk) >= HARVEST_CHUNK_BYTES else ""
        except OSError:
            continue
    return added


def find_open_files_for_paths(paths: List[str], timeout: float = 2.0) -> Optional[Set[str]]:
    """Fast non-recursive trusted-lsof probe for specific candidate paths. Fails CLOSED (None) on missing/error/truncation."""
    real_paths = [os.path.realpath(p) for p in paths if p and not os.path.islink(p) and os.path.exists(p)]
    if not real_paths:
        return set()
    lsof_bin = resolve_trusted_binary("lsof")
    if not lsof_bin:
        print("  WARN trusted lsof binary not found; failing closed on open-file check.", file=sys.stderr)
        return None
    open_paths: Set[str] = set()
    for idx in range(0, len(real_paths), 64):
        batch = real_paths[idx : idx + 64]
        # NOTE: Do NOT pass `-b` with explicit path arguments; on macOS/BSD lsof `-b` skips stat(2)
        # and fails with `status error: Resource temporarily unavailable`, printing empty stdout.
        res = run_bounded_subprocess(
            [lsof_bin, "-n", "-P", "-w", "-Fn", "--", *batch],
            timeout=timeout,
            max_output_bytes=131072,
            label="lsof",
        )
        if res.timed_out:
            print("  WARN lsof timed out probing open files; failing closed.", file=sys.stderr)
            return None
        if res.truncated:
            print("  WARN lsof output truncated; failing closed.", file=sys.stderr)
            return None
        if res.returncode not in (0, 1):
            print(f"  WARN lsof returned rc={res.returncode}; failing closed.", file=sys.stderr)
            return None
        if res.returncode == 1 and res.stderr.strip():
            low_err = res.stderr.lower()
            if any(tok in low_err for tok in ("status error", "usage:", "illegal option", "can't stat", "permission denied")):
                print("  WARN lsof reported error on open-file probe; failing closed.", file=sys.stderr)
                return None
        for line in res.stdout.splitlines():
            if line.startswith("n") and len(line) > 1:
                open_paths.add(os.path.realpath(line[1:]))
    return open_paths


class HarnessAdapter:
    """Base protocol implemented by each coding harness adapter."""

    name: str = "base"

    def detect(self, cfg: Dict[str, Any]) -> bool:
        raise NotImplementedError

    def status_summary(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        raise NotImplementedError

    def discover(
        self,
        cfg: Dict[str, Any],
        now: float,
        active_ids: Set[str],
        background: bool = False,
        low_disk: bool = False,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[List[SessionCandidate], List[Tuple[str, str, str]], Dict[str, Any]]:
        """Return (eligible_candidates, protected_human_list, extra_cleanup_info)."""
        raise NotImplementedError

    def iter_human_turns(self, cand: SessionCandidate) -> Iterator[Dict[str, Any]]:
        """Stream normalized human dialogue turns one-by-one in O(1) RAM."""
        for turn in self.extract_human(cand).turns:
            yield turn

    def extract_human(self, cand: SessionCandidate) -> ExtractedDialogue:
        raise NotImplementedError

    def extract_subagent(
        self,
        cand: SessionCandidate,
        cfg: Dict[str, Any],
        vault: Optional[SecretVault] = None,
    ) -> Optional[ExtractedSubagent]:
        raise NotImplementedError

    def cull_sessions(
        self,
        candidates: List[SessionCandidate],
        cfg: Dict[str, Any],
        background: bool = False,
        yield_ms: int = 0,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[int, int]:
        """Cull verified sessions locally. Returns (deleted_count, freed_bytes)."""
        raise NotImplementedError

    def clean_extras(
        self,
        extra_info: Dict[str, Any],
        cfg: Dict[str, Any],
        vault: Optional[SecretVault] = None,
        background: bool = False,
        yield_ms: int = 0,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> int:
        """Clean harness-specific dead orphans or legacy duplicates. Returns freed_bytes."""
        return 0
