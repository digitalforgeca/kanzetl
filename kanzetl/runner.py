"""Core lock-safe runner: signal/watchdog guards, live pressure & RSS watch, disk-trigger orchestration, and telemetry."""

from __future__ import annotations

import ctypes
import fcntl
import gc
import hashlib
import json
import os
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from .config import resolve_archive_remote
from .git_store import (
    begin_repo_tx,
    clear_repo_tx,
    commit_and_push_verified,
    ensure_repo_ready,
    fmt_bytes,
    has_unpushed_commits,
    load_index,
    rebuild_index_files,
    recover_interrupted_tx,
    write_human_session_to_repo,
    write_index_summary,
    write_pointer_file,
    write_subagent_digest_to_repo,
)
from .harnesses import ALL_ADAPTERS
from .harnesses.base import SessionCandidate, harvest_secrets_from_paths
from .hook_fast import MAX_LOG_BYTES, _rotate_log_if_needed, handle_hook_fast, should_trigger_hook
from .pressure import (
    append_activity_record,
    evaluate_pressure_gate,
    sample_disk_volumes,
    sample_self_usage,
    sample_system_pressure,
)
from .process_safety import (
    ExclusiveLock,
    SignalAborted,
    SignalGuard,
    atomic_write_text,
    bounded_flock,
    ensure_private_dir,
    set_subprocess_telemetry_hook,
)
from .secret_backends import create_secret_backend
from .vault import scrub_text

handle_hook = handle_hook_fast
__all__ = ["ExclusiveLock", "should_trigger_hook", "handle_hook", "run_sync"]

_SCHEMA_DRIFT_SIZE_THRESHOLD = 4096
_MEANINGFUL_RECLAIM_BYTES = 50 * 1024 * 1024  # 50 MiB resets low-disk anti-thrash backoff
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _state_paths(cfg: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
    sdir = ensure_private_dir(cfg.get("state_dir", "~/.config/kanzetl/state"), mode=0o700)
    return (
        sdir,
        os.path.join(sdir, "last_run.json"),
        os.path.join(sdir, "kanzetl.lock"),
        os.path.join(sdir, "kanzetl.log"),
        os.path.join(sdir, "hook_state.lock"),
    )


def _read_last_state(last_run_path: str) -> Dict[str, Any]:
    if not os.path.isfile(last_run_path) or os.path.islink(last_run_path):
        return {}
    try:
        with open(last_run_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_last_state_safe(last_run_path: str, state_lock_path: str, updates: Dict[str, Any]) -> None:
    """Atomically merge updates into last_run.json under bounded flock; fail-open on ENOSPC."""
    try:
        ensure_private_dir(os.path.dirname(os.path.abspath(last_run_path)), mode=0o700)
        sfd = os.open(state_lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
        locked = False
        try:
            os.fchmod(sfd, 0o600)
            if not bounded_flock(sfd, timeout=10.0):
                return
            locked = True
            cur = _read_last_state(last_run_path)
            cur.update(updates)
            atomic_write_text(last_run_path, json.dumps(cur, indent=2) + "\n", mode=0o600, fsync=True)
        finally:
            if locked:
                try:
                    fcntl.flock(sfd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(sfd)
    except OSError as exc:
        print(f"  WARN could not update {last_run_path}: {exc}", file=sys.stderr)


def _apply_background_niceness() -> None:
    """Drop CPU priority to nice 19 and macOS disk I/O priority to IOPOL_THROTTLE."""
    try:
        os.nice(19)
    except OSError:
        pass
    if sys.platform == "darwin":
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
            # setiopolicy_np(IOPOL_TYPE_DISK=0, IOPOL_SCOPE_PROCESS=0, IOPOL_THROTTLE=3)
            libc.setiopolicy_np(0, 0, 3)
        except Exception:
            pass


def _has_repo_git_headroom(cfg: Dict[str, Any], extra_bytes: int = 0) -> Tuple[bool, Dict[str, Any]]:
    disk = sample_disk_volumes(cfg)
    rv = disk["repo_volume"]
    dcfg = cfg.get("disk_pressure") or {}
    min_mb = float(dcfg.get("min_free_mb_for_git", 1024))
    min_inodes = int(dcfg.get("min_free_inodes", 5000))
    needed_bytes = int(min_mb * 1024 * 1024) + max(0, extra_bytes)
    ok = (rv["avail_bytes"] >= needed_bytes) and (rv["avail_inodes"] >= min_inodes)
    return ok, disk


def run_sync(
    cfg: Dict[str, Any],
    harnesses_filter: Optional[List[str]] = None,
    dry_run: bool = False,
    archive_only: bool = False,
    exclude_ids: Optional[List[str]] = None,
    force: bool = False,
    background: bool = False,
    trigger: str = "manual",
) -> int:
    if not cfg.get("enabled", True) and not force:
        print("kanzetl is disabled in config.json; exiting.")
        return 0

    if background:
        _apply_background_niceness()

    state_dir, last_run_path, lock_path, log_path, state_lock_path = _state_paths(cfg)
    _rotate_log_if_needed(log_path)

    lock = ExclusiveLock(lock_path)
    if not lock.try_acquire():
        print("Another kanzetl sync instance is already running; skipping.")
        return 0

    now = time.time()
    start_mono = time.monotonic()
    run_id = f"{int(now)}-{os.getpid()}"
    sched = cfg.get("schedule") or {}
    bg_max_seconds = float(sched.get("background_max_seconds", 90))
    watchdog_sec = int(bg_max_seconds + 30) if background else None

    pressure_start = sample_system_pressure()
    self_start = sample_self_usage()
    disk_start = sample_disk_volumes(cfg)
    child_metrics: List[Dict[str, Any]] = []

    def _on_child(m: Dict[str, Any]) -> None:
        if len(child_metrics) < 64:
            child_metrics.append(m)

    if not dry_run:
        _write_last_state_safe(
            last_run_path,
            state_lock_path,
            {
                "last_attempt_ts": now,
                "last_attempt_iso": datetime.now(timezone.utc).isoformat(),
                "last_trigger_reason": trigger,
            },
        )

    set_subprocess_telemetry_hook(_on_child)
    try:
        with SignalGuard(watchdog_seconds=watchdog_sec) as sig_guard:
            return _run_sync_locked(
                cfg=cfg,
                harnesses_filter=harnesses_filter,
                dry_run=dry_run,
                archive_only=archive_only,
                exclude_ids=exclude_ids or [],
                now=now,
                start_mono=start_mono,
                run_id=run_id,
                state_dir=state_dir,
                last_run_path=last_run_path,
                state_lock_path=state_lock_path,
                background=background,
                trigger=trigger,
                sig_guard=sig_guard,
                pressure_start=pressure_start,
                self_start=self_start,
                disk_start=disk_start,
                child_metrics=child_metrics,
            )
    except SignalAborted as ab:
        elapsed_ms = int((time.monotonic() - start_mono) * 1000)
        self_end = sample_self_usage()
        print(f"WARN kanzetl sync interrupted ({ab.sig_name}); children reaped, lock releasing cleanly.", file=sys.stderr)
        if not dry_run:
            _write_last_state_safe(
                last_run_path,
                state_lock_path,
                {
                    "last_run_id": run_id,
                    "last_status": f"aborted:{ab.sig_name}",
                    "last_error": f"interrupted by {ab.sig_name}",
                    "last_trigger_reason": trigger,
                },
            )
            append_activity_record(
                state_dir,
                {
                    "run_id": run_id,
                    "mode": "background" if background else "interactive",
                    "trigger": trigger,
                    "status": f"aborted:{ab.sig_name}",
                    "duration_ms": elapsed_ms,
                    "rss_peak_mb": self_end["rss_peak_mb"],
                    "child_rss_peak_mb": self_end["child_rss_peak_mb"],
                    "fd_delta": self_end["open_fds"] - self_start["open_fds"],
                    "children": len(child_metrics),
                },
            )
        return 130
    except Exception as exc:
        elapsed_ms = int((time.monotonic() - start_mono) * 1000)
        self_end = sample_self_usage()
        clean_err = scrub_text(str(exc)).replace("\n", " ").strip()[:240]
        err_hash = hashlib.sha256(clean_err.encode("utf-8", errors="replace")).hexdigest()[:12]
        print(f"ERROR kanzetl sync failed: {clean_err}", file=sys.stderr)
        if not dry_run:
            _write_last_state_safe(
                last_run_path,
                state_lock_path,
                {
                    "last_run_id": run_id,
                    "last_status": "error",
                    "last_error": clean_err,
                    "last_error_hash": err_hash,
                    "last_error_ts": time.time(),
                    "last_error_iso": datetime.now(timezone.utc).isoformat(),
                    "last_trigger_reason": trigger,
                },
            )
            append_activity_record(
                state_dir,
                {
                    "run_id": run_id,
                    "mode": "background" if background else "interactive",
                    "trigger": trigger,
                    "status": "error",
                    "error": clean_err[:160],
                    "duration_ms": elapsed_ms,
                    "rss_peak_mb": self_end["rss_peak_mb"],
                    "child_rss_peak_mb": self_end["child_rss_peak_mb"],
                    "fd_delta": self_end["open_fds"] - self_start["open_fds"],
                    "children": len(child_metrics),
                },
            )
        return 1
    finally:
        set_subprocess_telemetry_hook(None)
        lock.release()


def _run_sync_locked(
    cfg: Dict[str, Any],
    harnesses_filter: Optional[List[str]],
    dry_run: bool,
    archive_only: bool,
    exclude_ids: List[str],
    now: float,
    start_mono: float,
    run_id: str,
    state_dir: str,
    last_run_path: str,
    state_lock_path: str,
    background: bool,
    trigger: str,
    sig_guard: SignalGuard,
    pressure_start: Dict[str, Any],
    self_start: Dict[str, Any],
    disk_start: Dict[str, Any],
    child_metrics: List[Dict[str, Any]],
) -> int:
    arch = cfg["archive"]
    sched = cfg.get("schedule") or {}
    repo_dir = os.path.expanduser(arch["local_repo"])
    github_repo = str(arch.get("github_repo") or "").strip()
    remote_url, display_url, branch = resolve_archive_remote(cfg)
    pointer_path = os.path.expanduser(arch["pointer_file"])
    vault_path = os.path.expanduser(cfg["vault_path"])
    project_roots = list(cfg.get("project_roots") or ["~/dev"])
    base_batch_bytes = int(arch.get("push_batch_max_mb", 25)) * 1024 * 1024

    disk_state = disk_start["state"]
    low_disk = (disk_state in ("low", "critical")) or (trigger in ("low_disk", "critical_disk"))
    disk_emergency = (disk_state == "critical") or (trigger == "critical_disk")
    eff_trigger = trigger if trigger != "manual" else (f"manual:{disk_state}" if low_disk else "manual")

    bg_max_seconds = float(sched.get("background_max_seconds", 90))
    bg_max_sessions = int(sched.get("background_max_sessions", 40))
    base_yield_ms = int(sched.get("background_yield_ms", 50)) if background else 0
    # Gently increase yield if macOS is in VM WARN with comfortable available RAM (>20%)
    bg_yield_ms = max(base_yield_ms, 100) if (background and pressure_start.get("vm_pressure_level", 1) >= 2) else base_yield_ms
    deadline: Optional[float] = (start_mono + bg_max_seconds) if background else None

    # Tighter batching under low disk so large space hogs are pushed & freed immediately
    batch_limit_bytes = min(base_batch_bytes, 5 * 1024 * 1024) if low_disk else base_batch_bytes
    max_batch_sessions = 5 if low_disk else 80

    processed_count = 0
    budget_hit = False
    pause_reason = ""
    last_pressure_check = start_mono

    def _should_stop(check_session_budget: bool = True) -> Optional[str]:
        nonlocal budget_hit, pause_reason, last_pressure_check
        sig_guard.check()
        if check_session_budget and background and processed_count >= bg_max_sessions:
            budget_hit = True
            pause_reason = f"session_budget:{bg_max_sessions}"
            return pause_reason
        if deadline is not None and time.monotonic() >= deadline:
            budget_hit = True
            pause_reason = f"time_budget:{int(bg_max_seconds)}s"
            return pause_reason
        # Sample live RSS & host pressure at most every 2s inside hot loops (zero-spawn <0.2ms)
        now_m = time.monotonic()
        if now_m - last_pressure_check >= 2.0:
            last_pressure_check = now_m
            self_now = sample_self_usage()
            p_now = sample_system_pressure()
            pause, why, need_gc = evaluate_pressure_gate(cfg, p_now, self_now, disk_emergency=disk_emergency)
            if need_gc:
                gc.collect()
                self_after_gc = sample_self_usage()
                pause, why, _ = evaluate_pressure_gate(cfg, p_now, self_after_gc, disk_emergency=disk_emergency)
            if pause and background:
                budget_hit = True
                pause_reason = f"pressure:{why}"
                return pause_reason
        return None

    def _should_stop_cull() -> Optional[str]:
        """For culling already-processed/verified batches: honor signals, deadline, and pressure (not session_budget)."""
        return _should_stop(check_session_budget=False)

    # Pre-flight host pressure check in background mode before touching disk/network
    if background:
        p_pause, p_why, _ = evaluate_pressure_gate(cfg, pressure_start, self_start, disk_emergency=disk_emergency)
        if p_pause:
            print(f"=== kanzetl sync [background] DEFERRED ({p_why}) ===")
            _write_last_state_safe(
                last_run_path,
                state_lock_path,
                {
                    "last_run_id": run_id,
                    "last_status": "deferred",
                    "last_defer_reason": f"host_pressure:{p_why}",
                    "last_trigger_reason": eff_trigger,
                },
            )
            append_activity_record(
                state_dir,
                {
                    "run_id": run_id,
                    "mode": "background",
                    "trigger": eff_trigger,
                    "status": "deferred",
                    "reason": f"host_pressure:{p_why}",
                    "duration_ms": int((time.monotonic() - start_mono) * 1000),
                    "pressure_start": pressure_start,
                    "disk_free_gb": disk_start["worst_harness"]["avail_gb"],
                },
            )
            return 0

    hcfgs = cfg.get("harnesses") or {}
    if harnesses_filter and "all" not in harnesses_filter:
        selected = [h for h in harnesses_filter if h in ALL_ADAPTERS]
    else:
        selected = [h for h in ALL_ADAPTERS if (hcfgs.get(h) or {}).get("enabled", False)]

    active_ids: Set[str] = set(exclude_ids)
    discovered_by_harness: Dict[str, Tuple[Any, List[SessionCandidate], List[Tuple[str, str, str]], Dict[str, Any]]] = {}
    deferred_reasons: List[str] = []

    mode_tag = "background" if background else "interactive"
    wh = disk_start["worst_harness"]
    print(
        f"=== kanzetl sync [{mode_tag} | trigger={eff_trigger} | disk={disk_state} "
        f"{wh['avail_gb']:.1f}GB/{wh['free_pct']:.1f}% | vm={pressure_start['vm_pressure_name']}] "
        f"({datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}) ==="
    )

    for hname in selected:
        if _should_stop():
            break
        adapter = ALL_ADAPTERS[hname]()
        if not adapter.detect(cfg):
            print(f"  [{hname}] not detected on disk; skipping.")
            continue
        eligible, prot_humans, extras = adapter.discover(
            cfg, now, active_ids, background=background, low_disk=low_disk, deadline=deadline, should_stop=_should_stop
        )
        if extras.get("deferred"):
            reason = str(extras.get("defer_reason") or "peer active")
            deferred_reasons.append(f"{hname}: {reason}")
            print(f"  [{hname}] DEFERRED ({reason})")
            continue
        discovered_by_harness[hname] = (adapter, eligible, prot_humans, extras)
        humans = [c for c in eligible if c.category == "human"]
        subs = [c for c in eligible if c.category == "subagent"]
        autos = [c for c in eligible if c.category == "automated"]
        print(
            f"  [{hname}] eligible: {len(humans)} human ({fmt_bytes(sum(c.size_bytes for c in humans))}), "
            f"{len(subs)} subagent ({fmt_bytes(sum(c.size_bytes for c in subs))}), "
            f"{len(autos)} automated ({fmt_bytes(sum(c.size_bytes for c in autos))}) | protected: {len(prot_humans)}"
        )
        for cid, reason, title in prot_humans[:12]:
            print(f"    PROTECT [{hname}] {cid[:8]} [{reason}] | {scrub_text(title)}")

    if dry_run:
        print("DRY RUN complete; no files archived or deleted.")
        return 0

    if deferred_reasons and not discovered_by_harness:
        reason_str = "; ".join(deferred_reasons)
        print(f"Sync deferred cleanly ({reason_str}); will retry after backoff.")
        _write_last_state_safe(
            last_run_path,
            state_lock_path,
            {
                "last_run_id": run_id,
                "last_status": "deferred",
                "last_defer_reason": reason_str[:200],
                "last_trigger_reason": eff_trigger,
            },
        )
        append_activity_record(
            state_dir,
            {
                "run_id": run_id,
                "mode": mode_tag,
                "trigger": eff_trigger,
                "status": "deferred",
                "reason": reason_str[:160],
                "duration_ms": int((time.monotonic() - start_mono) * 1000),
                "disk_free_gb": wh["avail_gb"],
            },
        )
        return 0

    # Auto-recover any uncommitted kanzetl-owned transaction left by a dead PID
    if os.path.isdir(os.path.join(repo_dir, ".git")):
        if recover_interrupted_tx(state_dir, repo_dir):
            print("  [recovery] Rolled back interrupted kanzetl transaction cleanly.")

    unpushed_prior = has_unpushed_commits(repo_dir, branch=branch)
    any_work = (
        unpushed_prior > 0
        or any(
            bool(elig) or any(bool(v) for k, v in extras.items() if k not in ("deferred", "defer_reason"))
            for _, elig, _, extras in discovered_by_harness.values()
        )
    )

    prev_state = _read_last_state(last_run_path)
    prev_streak = max(0, int(prev_state.get("disk_zero_reclaim_streak") or 0))

    if not any_work:
        print("Nothing eligible to archive or clean.")
        if os.path.isfile(os.path.join(repo_dir, "index.json")):
            sessions_cur, stats_cur = load_index(repo_dir)
            write_index_summary(state_dir, sessions_cur, stats_cur)
        self_end = sample_self_usage()
        upd_noop: Dict[str, Any] = {
            "last_run_id": run_id,
            "last_status": "noop",
            "last_error": "",
            "last_success_ts": time.time(),
            "last_success_iso": datetime.now(timezone.utc).isoformat(),
            "archived_humans": 0,
            "culled_total": 0,
            "freed_bytes": 0,
            "new_secrets": 0,
            "last_trigger_reason": eff_trigger,
            "last_disk_free_bytes": wh["avail_bytes"],
        }
        if low_disk:
            upd_noop["last_disk_trigger_ts"] = now
            upd_noop["disk_zero_reclaim_streak"] = prev_streak + 1
        else:
            upd_noop["disk_zero_reclaim_streak"] = 0
        _write_last_state_safe(last_run_path, state_lock_path, upd_noop)
        append_activity_record(
            state_dir,
            {
                "run_id": run_id,
                "mode": mode_tag,
                "trigger": eff_trigger,
                "status": "noop",
                "duration_ms": int((time.monotonic() - start_mono) * 1000),
                "rss_peak_mb": self_end["rss_peak_mb"],
                "disk_free_gb": wh["avail_gb"],
                "freed_bytes": 0,
            },
        )
        return 0

    vault = create_secret_backend(cfg, forbidden_repo_dir=repo_dir)
    total_archived_humans = 0
    total_culled = 0
    total_freed = 0
    phase0_freed = 0
    phase0_auto_culled = 0
    did_repo_work = False
    last_sha = ""
    phase0_done_harnesses: Set[str] = set()

    # PHASE 0 (ENOSPC-SAFE): Under low/critical disk, reclaim zero-git noise FIRST to create headroom for git!
    if low_disk and not archive_only and not disk_start["vault_critical"]:
        for hname, (adapter, eligible, _, extras) in discovered_by_harness.items():
            if _should_stop():
                break
            autos = sorted(
                [c for c in eligible if c.category == "automated"],
                key=lambda x: (-x.size_bytes, x.mtime),
            )
            extra_freed = adapter.clean_extras(
                extras, cfg, vault=vault, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop
            )
            if extra_freed:
                total_freed += extra_freed
                phase0_freed += extra_freed
            if autos and not _should_stop():
                autos_slice = autos[: max(1, bg_max_sessions - processed_count)] if background else autos
                if background and len(autos_slice) < len(autos):
                    budget_hit = True
                processed_count += len(autos_slice)
                for acand in autos_slice:
                    if _should_stop_cull():
                        break
                    harvest_secrets_from_paths(acand.secret_scan_paths, hname, acand.id, acand.title, vault, should_stop=_should_stop_cull)
                vault.save()
                cnt, freed = adapter.cull_sessions(
                    autos_slice, cfg, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop_cull
                )
                total_culled += cnt
                total_freed += freed
                phase0_freed += freed
                phase0_auto_culled += cnt
                if cnt:
                    print(f"[{hname} phase-0 low-disk] Reclaimed {cnt} automated ({fmt_bytes(freed)}) before git export")
            phase0_done_harnesses.add(hname)
        vault.save()

    # GIT DISK FLOOR GATE: refuse all git writes if archive repo volume is critically full even after Phase 0!
    git_ok, disk_mid = _has_repo_git_headroom(cfg, extra_bytes=16 * 1024 * 1024)
    if not git_ok:
        rv = disk_mid["repo_volume"]
        msg = (
            f"Archive volume {rv['path']} critically low ({rv['avail_mb']:.1f} MB free, "
            f"{rv['avail_inodes']} inodes); refusing git export to prevent ENOSPC corruption."
        )
        print(f"CRITICAL: {msg}", file=sys.stderr)
        self_end = sample_self_usage()
        _write_last_state_safe(
            last_run_path,
            state_lock_path,
            {
                "last_run_id": run_id,
                "last_status": "disk_critical",
                "last_error": msg[:240],
                "last_trigger_reason": eff_trigger,
                "culled_total": total_culled,
                "freed_bytes": total_freed,
                "last_disk_free_bytes": disk_mid["worst_harness"]["avail_bytes"],
                "last_disk_trigger_ts": now,
            },
        )
        append_activity_record(
            state_dir,
            {
                "run_id": run_id,
                "mode": mode_tag,
                "trigger": eff_trigger,
                "status": "disk_critical",
                "reason": msg[:160],
                "duration_ms": int((time.monotonic() - start_mono) * 1000),
                "rss_peak_mb": self_end["rss_peak_mb"],
                "repo_free_mb": rv["avail_mb"],
                "freed_bytes": total_freed,
            },
        )
        return 1

    if not remote_url and not os.path.isdir(os.path.join(repo_dir, ".git")):
        raise ValueError(
            "No Git archive remote configured yet. "
            "Run: kanzetl init --repo <git-url-or-owner/repo>"
        )
    ensure_repo_ready(
        repo_dir,
        github_repo,
        pull=True,
        low_priority=background,
        require_clean=True,
        deadline=deadline,
        remote_url=remote_url,
        branch=branch,
    )
    sessions, stats = load_index(repo_dir)
    if phase0_freed:
        stats["totalReclaimedBytes"] = int(stats.get("totalReclaimedBytes", 0)) + phase0_freed
        stats["automatedCulled"] = int(stats.get("automatedCulled", 0)) + phase0_auto_culled
        did_repo_work = True

    # Flush any stranded unpushed local commit from a prior interrupted run
    if unpushed_prior > 0:
        last_sha = commit_and_push_verified(
            repo_dir,
            "archive(sync): push previously verified commit",
            low_priority=background,
            deadline=deadline,
            github_repo=github_repo,
            vault_path=vault_path,
            remote_url=remote_url,
            branch=branch,
        )
        print(f"[recovery] Pushed {unpushed_prior} stranded local commit(s) -> origin/{branch}@{last_sha[:10]}")

    for hname, (adapter, eligible, _, extras) in discovered_by_harness.items():
        if _should_stop():
            break

        # Sort largest-first under low disk (reclaim biggest hogs first), oldest-first normally
        sort_key = (lambda x: (-x.size_bytes, x.mtime)) if low_disk else (lambda x: x.mtime)
        subs = sorted([c for c in eligible if c.category == "subagent"], key=sort_key)
        humans = sorted([c for c in eligible if c.category == "human"], key=sort_key)
        autos = [] if hname in phase0_done_harnesses else sorted([c for c in eligible if c.category == "automated"], key=sort_key)

        # 1. Subagents FIRST (so parent dir pruning in Claude never wipes subagents prior to archival)
        if subs and not _should_stop():
            subs_slice: List[SessionCandidate] = []
            for sc in subs:
                if _should_stop():
                    break
                subs_slice.append(sc)
                processed_count += 1

            if subs_slice:
                ok_head, _ = _has_repo_git_headroom(cfg, extra_bytes=16 * 1024 * 1024)
                if not ok_head:
                    budget_hit = True
                    pause_reason = "repo_disk_floor"
                else:
                    by_root: Dict[str, List[SessionCandidate]] = defaultdict(list)
                    for cand in subs_slice:
                        by_root[cand.root_id or "misc"].append(cand)
                    total_highlights = 0
                    wrote_any_digest = False
                    begin_repo_tx(state_dir, repo_dir)
                    for rid, sitems in by_root.items():
                        if _should_stop_cull():
                            break
                        rtitle = sitems[0].root_title or (sessions.get(rid) or {}).get("displayTitle") or rid[:8]
                        highlights = []
                        for sc in sitems:
                            harvest_secrets_from_paths(sc.secret_scan_paths, hname, sc.id, rtitle, vault, should_stop=_should_stop_cull)
                            hl = adapter.extract_subagent(sc, cfg, vault=vault)
                            if hl:
                                highlights.append(
                                    {
                                        "id": hl.id,
                                        "taskBrief": hl.task_brief,
                                        "deliverable": hl.deliverable,
                                        "ts": hl.ts,
                                        "mtime": hl.mtime,
                                        "artifactPaths": hl.artifact_paths,
                                    }
                                )
                        rec_key = f"subagents:{rid}" if hname == "agy" else f"subagents:{hname}:{rid}"
                        rec, exp_b = write_subagent_digest_to_repo(
                            repo_dir=repo_dir,
                            harness=hname,
                            root_id=rid,
                            root_title=rtitle,
                            highlights=highlights,
                            total_sub_bytes=sum(x.size_bytes for x in sitems),
                            project_roots=project_roots,
                            existing_rec=sessions.get(rec_key),
                            vault=vault,
                        )
                        if rec and exp_b > 0:
                            sessions[rec_key] = rec
                            total_highlights += rec.get("highlightCount", 0)
                            wrote_any_digest = True

                    vault.save()
                    if wrote_any_digest:
                        rebuild_index_files(
                            repo_dir,
                            sessions,
                            stats,
                            github_repo,
                            state_dir=state_dir,
                            secret_backend=vault.name,
                            remote_url=remote_url,
                            branch=branch,
                        )
                        sha = commit_and_push_verified(
                            repo_dir,
                            f"archive({hname}-subagents): {total_highlights} deliverables from {len(subs_slice)} subagents",
                            low_priority=background,
                            deadline=deadline,
                            github_repo=github_repo,
                            vault_path=vault_path,
                            remote_url=remote_url,
                            branch=branch,
                        )
                        clear_repo_tx(state_dir)
                        last_sha = sha
                        did_repo_work = True
                    else:
                        clear_repo_tx(state_dir)
                    if not archive_only:
                        cnt, freed = adapter.cull_sessions(
                            subs_slice, cfg, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop_cull
                        )
                        total_culled += cnt
                        total_freed += freed
                        stats["subagentsCulled"] = int(stats.get("subagentsCulled", 0)) + cnt
                        stats["totalReclaimedBytes"] = int(stats.get("totalReclaimedBytes", 0)) + freed
                        if cnt > 0:
                            did_repo_work = True
                        print(f"[{hname} subagents] Culled {cnt}/{len(subs_slice)} locally ({fmt_bytes(freed)})")

        # 2. Human sessions (O(1)-RAM streaming export -> vault save -> verified push -> local cull)
        cur_batch: List[SessionCandidate] = []
        cur_bytes = 0
        bnum = 0
        tx_open = False

        def _flush_humans(batch: List[SessionCandidate], bn: int) -> None:
            nonlocal total_archived_humans, total_culled, total_freed, last_sha, did_repo_work, tx_open
            if not batch:
                return
            vault.save()
            rebuild_index_files(
                repo_dir,
                sessions,
                stats,
                github_repo,
                state_dir=state_dir,
                secret_backend=vault.name,
                remote_url=remote_url,
                branch=branch,
            )
            sha = commit_and_push_verified(
                repo_dir,
                f"archive({hname}-human-{bn}): {len(batch)} sessions",
                low_priority=background,
                deadline=deadline,
                github_repo=github_repo,
                vault_path=vault_path,
                remote_url=remote_url,
                branch=branch,
            )
            clear_repo_tx(state_dir)
            tx_open = False
            last_sha = sha
            did_repo_work = True
            total_archived_humans += len(batch)
            print(f"[{hname} human batch {bn}] Pushed & verified {len(batch)} sessions -> origin/{branch}@{sha[:10]}")
            if not archive_only:
                cnt, freed = adapter.cull_sessions(
                    batch, cfg, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop_cull
                )
                total_culled += cnt
                total_freed += freed
                stats["totalReclaimedBytes"] = int(stats.get("totalReclaimedBytes", 0)) + freed
                print(f"[{hname} human batch {bn}] Culled {cnt}/{len(batch)} locally ({fmt_bytes(freed)})")
            gc.collect()

        for cand in humans:
            if _should_stop():
                break
            # Check repo disk headroom before staging each session (allow 3x overhead margin)
            ok_head, _ = _has_repo_git_headroom(cfg, extra_bytes=max(16 * 1024 * 1024, cur_bytes * 3))
            if not ok_head:
                budget_hit = True
                pause_reason = "repo_disk_floor"
                break
            processed_count += 1
            harvest_secrets_from_paths(cand.secret_scan_paths, hname, cand.id, cand.title, vault, should_stop=_should_stop_cull)
            if not tx_open:
                begin_repo_tx(state_dir, repo_dir)
                tx_open = True
            rec, exp_bytes = write_human_session_to_repo(
                repo_dir=repo_dir,
                harness=hname,
                cid=cand.id,
                raw_title=cand.title,
                summary=cand.summary,
                cwd=cand.cwd,
                create_time=cand.create_time,
                update_time=cand.update_time,
                tags=cand.tags,
                turns=adapter.iter_human_turns(cand),
                artifact_sources=cand.artifact_paths,
                orig_bytes=cand.size_bytes,
                project_roots=project_roots,
                vault=vault,
                abort_if_empty=True,
            )
            if rec is None:
                if cand.size_bytes > _SCHEMA_DRIFT_SIZE_THRESHOLD:
                    print(
                        f"  WARN [{hname}] {cand.id[:8]} extracted 0 turns from {fmt_bytes(cand.size_bytes)} "
                        f"session (possible schema drift); skipping without deleting.",
                        file=sys.stderr,
                    )
                    continue
                autos.append(cand)
                continue
            sessions[cand.id] = rec
            cur_batch.append(cand)
            cur_bytes += exp_bytes
            # Under low disk, flush immediately after any single >=100 MiB giant session so space is freed ASAP
            giant_flush = low_disk and cand.size_bytes >= 100 * 1024 * 1024
            if giant_flush or cur_bytes >= batch_limit_bytes or len(cur_batch) >= max_batch_sessions:
                bnum += 1
                _flush_humans(cur_batch, bnum)
                cur_batch = []
                cur_bytes = 0
        if cur_batch:
            bnum += 1
            _flush_humans(cur_batch, bnum)
        elif tx_open:
            clear_repo_tx(state_dir)
            tx_open = False

        # 3. Automated / empty sessions (skipped if already reclaimed in Phase 0)
        if autos and not archive_only and not _should_stop():
            autos_slice = autos[: max(1, bg_max_sessions - processed_count)] if background else autos
            if background and len(autos_slice) < len(autos):
                budget_hit = True
            processed_count += len(autos_slice)
            for acand in autos_slice:
                if _should_stop_cull():
                    break
                harvest_secrets_from_paths(acand.secret_scan_paths, hname, acand.id, acand.title, vault, should_stop=_should_stop_cull)
            vault.save()
            cnt, freed = adapter.cull_sessions(
                autos_slice, cfg, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop_cull
            )
            total_culled += cnt
            total_freed += freed
            stats["automatedCulled"] = int(stats.get("automatedCulled", 0)) + cnt
            stats["totalReclaimedBytes"] = int(stats.get("totalReclaimedBytes", 0)) + freed
            if cnt:
                did_repo_work = True
            print(f"[{hname} automated] Culled {cnt}/{len(autos_slice)} locally ({fmt_bytes(freed)})")

        # 4. Dead orphans / legacy duplicates (skipped if already reclaimed in Phase 0)
        if hname not in phase0_done_harnesses and not archive_only and not _should_stop():
            extra_freed = adapter.clean_extras(
                extras, cfg, vault=vault, background=background, yield_ms=bg_yield_ms, deadline=deadline, should_stop=_should_stop
            )
            if extra_freed:
                total_freed += extra_freed
                stats["totalReclaimedBytes"] = int(stats.get("totalReclaimedBytes", 0)) + extra_freed
                did_repo_work = True

    vault.save()
    if vault.stores_secrets and vault.new_count:
        print(f"[secrets:{vault.name}] Stored {vault.new_count} new secret(s)")
    elif not vault.stores_secrets and vault.redacted_count:
        print(f"[secrets:none] Redacted {vault.redacted_count} credential pattern(s) (redact-only; zero secrets stored)")

    # Skip redundant trailing stats-only git commit/push during low-disk mode (saves disk + git I/O)
    if did_repo_work and not low_disk:
        ok_head, _ = _has_repo_git_headroom(cfg, extra_bytes=8 * 1024 * 1024)
        if ok_head:
            begin_repo_tx(state_dir, repo_dir)
            rebuild_index_files(
                repo_dir,
                sessions,
                stats,
                github_repo,
                state_dir=state_dir,
                secret_backend=vault.name,
                remote_url=remote_url,
                branch=branch,
            )
            last_sha = commit_and_push_verified(
                repo_dir,
                "archive(index): refresh cold-storage index",
                low_priority=background,
                deadline=deadline,
                github_repo=github_repo,
                vault_path=vault_path,
                remote_url=remote_url,
                branch=branch,
            )
            clear_repo_tx(state_dir)
            write_pointer_file(
                pointer_path,
                repo_dir,
                github_repo,
                vault_path,
                sessions,
                stats,
                secret_backend=vault.name,
                remote_url=remote_url,
                branch=branch,
            )
    else:
        write_index_summary(state_dir, sessions, stats)
        if did_repo_work:
            write_pointer_file(
                pointer_path,
                repo_dir,
                github_repo,
                vault_path,
                sessions,
                stats,
                secret_backend=vault.name,
                remote_url=remote_url,
                branch=branch,
            )

    disk_end = sample_disk_volumes(cfg)
    self_end = sample_self_usage()
    pressure_end = sample_system_pressure()
    elapsed_ms = int((time.monotonic() - start_mono) * 1000)

    status_label = "ok" if (total_archived_humans > 0 or total_culled > 0 or total_freed > 0) else "noop"
    new_streak = 0
    if low_disk:
        new_streak = 0 if (total_freed >= _MEANINGFUL_RECLAIM_BYTES or budget_hit) else (prev_streak + 1)

    state_update: Dict[str, Any] = {
        "last_run_id": run_id,
        "last_status": status_label,
        "last_error": "",
        "last_trigger_reason": eff_trigger,
        "archived_humans": total_archived_humans,
        "culled_total": total_culled,
        "freed_bytes": total_freed,
        "new_secrets": vault.new_count,
        "redacted_secrets": vault.redacted_count,
        "secret_backend": vault.name,
        "remote_sha": last_sha,
        "partial": budget_hit,
        "pause_reason": pause_reason,
        "last_rss_peak_mb": self_end["rss_peak_mb"],
        "last_duration_ms": elapsed_ms,
        "last_disk_free_bytes": disk_end["worst_harness"]["avail_bytes"],
        "disk_zero_reclaim_streak": new_streak,
    }
    if low_disk:
        state_update["last_disk_trigger_ts"] = now
    if not budget_hit:
        state_update["last_success_ts"] = time.time()
        state_update["last_success_iso"] = datetime.now(timezone.utc).isoformat()

    _write_last_state_safe(last_run_path, state_lock_path, state_update)
    append_activity_record(
        state_dir,
        {
            "run_id": run_id,
            "mode": mode_tag,
            "trigger": eff_trigger,
            "status": status_label,
            "partial": budget_hit,
            "pause_reason": pause_reason,
            "duration_ms": elapsed_ms,
            "rss_live_mb": self_end["rss_live_mb"],
            "rss_peak_mb": self_end["rss_peak_mb"],
            "child_rss_peak_mb": self_end["child_rss_peak_mb"],
            "fd_delta": self_end["open_fds"] - self_start["open_fds"],
            "children": len(child_metrics),
            "vm_start": pressure_start["vm_pressure_name"],
            "vm_end": pressure_end["vm_pressure_name"],
            "disk_before_gb": disk_start["worst_harness"]["avail_gb"],
            "disk_after_gb": disk_end["worst_harness"]["avail_gb"],
            "archived_humans": total_archived_humans,
            "culled": total_culled,
            "freed_bytes": total_freed,
        },
    )

    budget_note = f" (paused: {pause_reason}; remainder queued)" if budget_hit else ""
    remote_tag = display_url or remote_url or github_repo or "origin"
    print(
        f"=== DONE: humans_archived={total_archived_humans}, culled={total_culled}, "
        f"reclaimed={fmt_bytes(total_freed)}, rss_peak={self_end['rss_peak_mb']:.1f}MB, "
        f"elapsed={elapsed_ms/1000:.1f}s, remote={remote_tag}@{last_sha[:10] if last_sha else 'unchanged'}{budget_note} ==="
    )
    return 0
