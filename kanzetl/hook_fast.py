"""Ultra-fast (<15ms), zero-bloat, sanitized, fail-open lifecycle hook handler for kanzetl.

Imports ONLY stdlib primitives at top level (os, sys, json, time, fcntl, select, subprocess)
so every SessionStart / Stop invocation completes in milliseconds.

Security & reliability invariants:
- Strictly sanitizes ALL dynamic text interpolated into <kanzetl-status> / user_markdown
  (prevents prompt-tag breakout and Markdown/link injection from remote git errors or project names).
- Validates ambient KANZETL_CONFIG ownership/non-symlink/non-writable before trusting it.
- Stdin read is bounded by both size (512 KiB) and 250ms select deadline; truncated/corrupt
  JSON fails CLOSED on spawning.
- Uses os.urandom(4) unique temps + os.fchmod(fd, 0o600) + O_NOFOLLOW on all state/log writes.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import select
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

DEFAULT_CONFIG_PATH = os.path.abspath(os.path.expanduser("~/.config/kanzetl/config.json"))
DEFAULT_STATE_DIR = os.path.abspath(os.path.expanduser("~/.config/kanzetl/state"))
MAX_STDIN_BYTES = 524288  # 512 KiB cap
STDIN_DEADLINE_SEC = 0.25
MAX_LOG_BYTES = 2 * 1024 * 1024
ACTIVITY_ROTATE_BYTES = 512 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _sanitize_status_str(val: Any, max_len: int = 80) -> str:
    """Strictly allowlist-clean text for <kanzetl-status> and user_markdown (blocks tag breakout & MD injection)."""
    raw = str(val or "")
    out = []
    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127:
            out.append(" ")
        elif ch in "<>`[]()":
            continue
        else:
            out.append(ch)
    return " ".join("".join(out).split())[:max_len]


def _sanitize_iso_short(val: Any) -> str:
    s = str(val or "").strip()
    if len(s) >= 16 and s[4:5] == "-" and s[7:8] == "-" and s[10:11] in ("T", " "):
        head = s[:16]
        if all(c.isdigit() or c in "-T: " for c in head):
            return head
    return ""


def _ensure_private_dir_fast(path: str) -> str:
    target = os.path.abspath(os.path.expanduser(path))
    if os.path.islink(target):
        raise OSError(f"Refusing symlinked state dir: {target}")
    os.makedirs(target, mode=0o700, exist_ok=True)
    dfd = os.open(target, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
    try:
        os.fchmod(dfd, 0o700)
    finally:
        os.close(dfd)
    return target


def _read_json_safe(path: str) -> Dict[str, Any]:
    if not path or os.path.islink(path):
        return {}
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 2 * 1024 * 1024:
            os.close(fd)
            return {}
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = -1
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return {}


def _write_json_atomic(path: str, data: Dict[str, Any]) -> None:
    tmp = ""
    fd = -1
    for _ in range(16):
        tmp = f"{path}.{os.getpid()}.{os.urandom(4).hex()}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
            break
        except FileExistsError:
            continue
    if fd < 0:
        raise OSError(f"Could not create temp file for {path}")
    try:
        os.fchmod(fd, 0o600)
        try:
            f = os.fdopen(fd, "w", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with f:
            json.dump(data, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _rotate_log_if_needed(log_path: str) -> None:
    try:
        if os.path.isfile(log_path) and not os.path.islink(log_path) and os.lstat(log_path).st_size > MAX_LOG_BYTES:
            os.replace(log_path, log_path + ".1")
    except OSError:
        pass


def _append_hook_error(log_path: str, msg: str) -> None:
    try:
        _ensure_private_dir_fast(os.path.dirname(os.path.abspath(log_path)))
        _rotate_log_if_needed(log_path)
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, f"[{ts}] [hook-error] {_sanitize_status_str(msg, 240)}\n".encode("utf-8", errors="replace"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _append_hook_activity(state_dir: str, record: Dict[str, Any]) -> None:
    try:
        sdir = _ensure_private_dir_fast(state_dir)
        path = os.path.join(sdir, "activity.jsonl")
        if os.path.islink(path):
            return
        if os.path.isfile(path) and os.lstat(path).st_size >= ACTIVITY_ROTATE_BYTES:
            os.replace(path, path + ".1")
        rec = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **record}
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


def _resolve_trusted_config_path(explicit: Optional[str]) -> Tuple[str, bool]:
    """Return (abs_cfg_path, is_explicit_cli_flag). Validates ambient KANZETL_CONFIG against tampering."""
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit)), True
    env_p = os.environ.get("KANZETL_CONFIG", "").strip()
    if env_p:
        cand = os.path.abspath(os.path.expanduser(env_p))
        try:
            if not os.path.islink(cand) and os.path.isfile(cand):
                st = os.lstat(cand)
                if st.st_uid == os.getuid() and (st.st_mode & 0o022) == 0:
                    return cand, False
        except OSError:
            pass
    return DEFAULT_CONFIG_PATH, False


def _read_stdin_bounded() -> Tuple[str, bool]:
    """Read stdin with a short select deadline & 512 KiB cap. Returns (text, truncated)."""
    if sys.stdin.isatty():
        return "", False
    try:
        fd = sys.stdin.fileno()
    except Exception:
        return "", False

    chunks = bytearray()
    deadline = time.monotonic() + STDIN_DEADLINE_SEC
    truncated = False
    while len(chunks) <= MAX_STDIN_BYTES:
        rem = deadline - time.monotonic()
        if rem <= 0:
            if not chunks:
                return "", False
            truncated = True
            break
        try:
            ready, _, _ = select.select([fd], [], [], min(rem, 0.05))
        except (OSError, ValueError):
            break
        if not ready:
            if chunks and chunks.rstrip().endswith(b"}"):
                break
            continue
        try:
            data = os.read(fd, min(65536, MAX_STDIN_BYTES + 1 - len(chunks)))
        except OSError as exc:
            if exc.errno == errno.EINTR:
                continue
            break
        if not data:
            break
        chunks.extend(data)
        if len(chunks) > MAX_STDIN_BYTES:
            truncated = True
            break
    return chunks[:MAX_STDIN_BYTES].decode("utf-8", errors="replace"), truncated


def _extract_event_name_strict(raw: str) -> str:
    idx = raw.find('"hookEventName"')
    if idx == -1:
        return ""
    seg = raw[idx : idx + 64]
    colon = seg.find(":")
    if colon == -1:
        return ""
    after = seg[colon + 1 :].lstrip()
    for ev in ("SessionStart", "Stop"):
        if after.startswith(f'"{ev}"'):
            return ev
    return ""


def _is_sync_locked(lock_path: str) -> bool:
    if not os.path.exists(lock_path) or os.path.islink(lock_path):
        return False
    fd = -1
    locked = False
    try:
        fd = os.open(lock_path, os.O_RDONLY | _O_NOFOLLOW)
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


def should_trigger_hook(cfg: Dict[str, Any], state: Dict[str, Any], now: float) -> bool:
    sched = cfg.get("schedule") or {}
    interval_sec = max(1.0, float(sched.get("run_interval_hours", 24))) * 3600.0
    backoff_sec = max(5.0, float(sched.get("failure_backoff_minutes", 60))) * 60.0

    last_success = float(state.get("last_success_ts") or state.get("timestamp") or 0.0)
    last_attempt = float(state.get("last_attempt_ts") or 0.0)

    if now - last_success < interval_sec:
        return False
    if now - last_attempt < backoff_sec:
        return False
    return True


def _probe_disk_fast(cfg: Dict[str, Any]) -> Dict[str, Any]:
    dcfg = cfg.get("disk_pressure") or {}
    low_gb = float(dcfg.get("low_disk_free_gb", 15.0))
    low_pct = float(dcfg.get("low_disk_free_pct", 10.0))
    min_git_mb = float(dcfg.get("min_free_mb_for_git", 1024))
    min_inodes = int(dcfg.get("min_free_inodes", 5000))

    def _stat_one(raw_p: str) -> Optional[Dict[str, Any]]:
        cur = os.path.abspath(os.path.expanduser(raw_p))
        while cur and not os.path.exists(cur):
            par = os.path.dirname(cur)
            if par == cur:
                break
            cur = par
        try:
            sv = os.statvfs(cur or "/")
            avail = int(sv.f_bavail) * int(sv.f_frsize)
            total = max(1, int(sv.f_blocks) * int(sv.f_frsize))
            return {
                "path": cur or "/",
                "avail_bytes": avail,
                "avail_mb": avail / (1024 * 1024),
                "avail_gb": avail / (1024 * 1024 * 1024),
                "free_pct": (avail * 100.0) / total,
                "avail_inodes": int(sv.f_favail),
            }
        except OSError:
            return None

    hcfgs = cfg.get("harnesses") or {}
    harness_stats = []
    for hname, hcfg in hcfgs.items():
        if isinstance(hcfg, dict) and hcfg.get("enabled", False):
            st = _stat_one(hcfg.get("base_dir") or f"~/.{hname}")
            if st:
                harness_stats.append(st)
    if not harness_stats:
        st = _stat_one("~")
        if st:
            harness_stats.append(st)
    if not harness_stats:
        return {"state": "ok"}

    worst = min(harness_stats, key=lambda x: x["avail_bytes"])
    repo_st = _stat_one((cfg.get("archive") or {}).get("local_repo", "~/.local/share/kanzetl/archive-repo")) or worst

    harness_low = (worst["avail_gb"] < low_gb) or (worst["free_pct"] < low_pct)
    harness_crit = (worst["avail_mb"] < min_git_mb) or (worst["avail_inodes"] < min_inodes)
    repo_crit = (repo_st["avail_mb"] < min_git_mb) or (repo_st["avail_inodes"] < min_inodes)

    state = "critical" if (harness_crit or repo_crit) else ("low" if harness_low else "ok")
    return {
        "state": state,
        "avail_bytes": worst["avail_bytes"],
        "avail_gb": round(worst["avail_gb"], 2),
        "avail_mb": round(worst["avail_mb"], 1),
        "free_pct": round(worst["free_pct"], 1),
        "repo_avail_mb": round(repo_st["avail_mb"], 1),
        "path": worst["path"],
    }


def _should_trigger_disk_fast(
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    disk: Dict[str, Any],
    now: float,
) -> Tuple[bool, str]:
    dcfg = cfg.get("disk_pressure") or {}
    if not dcfg.get("enabled", True):
        return False, ""
    if disk.get("state") not in ("low", "critical"):
        return False, ""

    sched = cfg.get("schedule") or {}
    max_interval_sec = max(1.0, float(sched.get("run_interval_hours", 24))) * 3600.0
    base_backoff_sec = max(10.0, float(dcfg.get("backoff_minutes", 60))) * 60.0

    last_disk_ts = float(state.get("last_disk_trigger_ts") or 0.0)
    last_attempt = float(state.get("last_attempt_ts") or 0.0)
    streak = max(0, int(state.get("disk_zero_reclaim_streak") or 0))
    prev_free = state.get("last_disk_free_bytes")
    cur_free = int(disk.get("avail_bytes") or 0)
    if isinstance(prev_free, (int, float)) and (prev_free - cur_free >= 2 * 1024 * 1024 * 1024):
        streak = 0

    eff_cooldown = min(max_interval_sec, base_backoff_sec * (2 ** min(streak, 6)))
    if disk["state"] == "critical":
        eff_cooldown = min(eff_cooldown, base_backoff_sec)
    if now - max(last_disk_ts, last_attempt) < eff_cooldown:
        return False, ""
    return True, ("critical_disk" if disk["state"] == "critical" else "low_disk")


def _check_host_pressure_before_spawn(cfg: Dict[str, Any], disk_emergency: bool) -> Tuple[bool, str]:
    try:
        from .pressure import evaluate_pressure_gate, sample_system_pressure

        snap = sample_system_pressure()
        pause, reason, _ = evaluate_pressure_gate(cfg, snap, None, disk_emergency=disk_emergency)
        return pause, reason
    except Exception:
        return False, ""


def _is_idle_stop_payload(payload: Dict[str, Any]) -> bool:
    if payload.get("fullyIdle") is False:
        return False
    if payload.get("continuationActive") is True:
        return False
    if payload.get("stop_hook_active") is True:
        return False
    if payload.get("parentConversationId") or payload.get("rootConversationId"):
        return False
    reason = str(payload.get("terminationReason") or "")
    if reason and reason not in ("NO_TOOL_CALL", "NORMAL", "STOP"):
        return False
    return True


def _is_interactive_session(payload: Dict[str, Any]) -> bool:
    if payload.get("parentConversationId") or payload.get("rootConversationId"):
        return False
    last_inp = str(payload.get("lastUserInput") or "").strip()
    if last_inp.startswith("<SYSTEM_MESSAGE>"):
        return False
    return True


def _fmt_bytes_short(n: int) -> str:
    val = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{n} B"


def _build_session_start_notices(
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    summary: Dict[str, Any],
    disk: Dict[str, Any],
    payload: Dict[str, Any],
    now: float,
) -> Tuple[str, str, Dict[str, Any]]:
    """Build strictly sanitized (agent_context_str, human_banner_str, state_updates) for SessionStart."""
    updates: Dict[str, Any] = {}
    human_banner = ""
    interactive = _is_interactive_session(payload)

    humans = int(summary.get("human_count", 0))
    digests = int(summary.get("digest_count", 0))
    projects_map = summary.get("projects") if isinstance(summary.get("projects"), dict) else {}
    cwd = str(payload.get("cwd") or "")
    ws_paths = payload.get("workspacePaths") if isinstance(payload.get("workspacePaths"), list) else []
    matched_projs = []
    for p in ([cwd] + [str(w) for w in ws_paths]):
        base = os.path.basename(p.rstrip("/")) if p else ""
        if base and base in projects_map and base not in matched_projs:
            matched_projs.append(base)

    last_status = str(state.get("last_status") or "")
    last_err_clean = _sanitize_status_str(state.get("last_error") or "", 100)
    agent_parts = [f"indexed={humans} sessions, {digests} subagent digests"]
    if matched_projs:
        pinfo_parts = []
        for p in matched_projs[:3]:
            entry = projects_map.get(p) if isinstance(projects_map.get(p), dict) else {}
            ps = int(entry.get("sessions", 0))
            pa = int(entry.get("artifacts", 0))
            pinfo_parts.append(f"{_sanitize_status_str(p, 40)} ({ps}s/{pa}a)")
        agent_parts.append(f"workspace_archive_match=[{', '.join(pinfo_parts)}]")
    if disk.get("state") in ("low", "critical"):
        agent_parts.append(f"disk={disk['state'].upper()}({disk.get('avail_gb')}GB/{disk.get('free_pct')}% free)")
    if last_status == "disk_critical":
        agent_parts.append("last_sync=DISK_CRITICAL")
    elif last_status == "error" and last_err_clean:
        # Never embed raw remote git stderr directly into system prompt; keep sanitized code + point to status
        agent_parts.append(f"last_sync=ERROR (run kanzetl status; detail: {last_err_clean[:80]})")
    else:
        iso_ok = _sanitize_iso_short(state.get("last_success_iso"))
        if iso_ok:
            agent_parts.append(f"last_sync={iso_ok}Z")
    agent_msg = f"<kanzetl-status> {'; '.join(agent_parts)}. Query cold context: kanzetl query \"<topic>\" [--project <repo>] </kanzetl-status>"

    if interactive:
        run_id = _sanitize_status_str(state.get("last_run_id") or "", 40)
        notified_id = _sanitize_status_str(state.get("notified_run_id") or "", 40)
        if disk.get("state") == "critical" or last_status == "disk_critical":
            prev_disk_warn = float(state.get("notified_disk_crit_ts") or 0.0)
            if now - prev_disk_warn >= 21600.0:
                safe_vol = _sanitize_status_str(disk.get("path", "~"), 80)
                human_banner = (
                    f"> **Kanzetl low-disk critical**: Only {disk.get('avail_mb', '?')} MB free on `{safe_vol}`. "
                    f"Git archival paused to prevent corruption; free space or run `kanzetl status`."
                )
                updates["notified_disk_crit_ts"] = now
                if run_id:
                    updates["notified_run_id"] = run_id
        elif run_id and run_id != notified_id:
            if last_status == "ok":
                s_arch = int(state.get("archived_humans", 0))
                s_cull = int(state.get("culled_total", 0))
                s_freed = int(state.get("freed_bytes", 0))
                s_sec = int(state.get("new_secrets", 0))
                s_red = int(state.get("redacted_secrets", 0))
                trig = str(state.get("last_trigger_reason") or "")
                if s_arch > 0 or s_cull > 0 or s_freed > 0:
                    if s_sec > 0:
                        sec_note = f", {s_sec} secret(s) vaulted"
                    elif s_red > 0:
                        sec_note = f", {s_red} secret(s) redacted"
                    else:
                        sec_note = ""
                    trig_note = " (low-disk trigger)" if "disk" in trig else ""
                    human_banner = (
                        f"> **Kanzetl{trig_note}**: Archived {s_arch} session(s), removed {s_cull} locally "
                        f"({_fmt_bytes_short(s_freed)} freed{sec_note})."
                    )
                    updates["notified_run_id"] = run_id
            elif last_status == "error" and last_err_clean:
                err_hash = _sanitize_status_str(state.get("last_error_hash") or last_err_clean[:40], 40)
                prev_hash = str(state.get("notified_error_hash") or "")
                prev_ts = float(state.get("notified_error_ts") or 0.0)
                if err_hash != prev_hash or (now - prev_ts >= 86400.0):
                    safe_log = _sanitize_status_str(
                        os.path.join(os.path.expanduser(cfg.get("state_dir", "~/.config/kanzetl/state")), "kanzetl.log"),
                        120,
                    )
                    human_banner = (
                        f"> **Kanzetl sync failed**: {last_err_clean[:120]}. "
                        f"Run `kanzetl status` or inspect `{safe_log}`."
                    )
                    updates["notified_run_id"] = run_id
                    updates["notified_error_hash"] = err_hash
                    updates["notified_error_ts"] = now

    return agent_msg, human_banner, updates


def handle_hook_fast(
    harness: str,
    config_path: Optional[str] = None,
    cli_bin: Optional[str] = None,
) -> int:
    """Fast, sanitized, fail-open hook entrypoint for agy, claude, and codex."""
    hook_event = ""
    payload: Dict[str, Any] = {}
    parse_failed = False
    out_obj: Optional[Dict[str, Any]] = None

    try:
        raw, was_truncated = _read_stdin_bounded()
        if raw.strip():
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    payload = parsed
                else:
                    parse_failed = True
            except json.JSONDecodeError:
                parse_failed = True
                ev = _extract_event_name_strict(raw)
                if ev:
                    payload = {"hookEventName": ev}
        if was_truncated:
            parse_failed = True
        hook_event = str(payload.get("hookEventName") or "")

        cfg_path, is_explicit_cfg = _resolve_trusted_config_path(config_path)
        cfg = _read_json_safe(cfg_path)
        if cfg and cfg.get("enabled") is False:
            return _emit(harness, hook_event, None)

        state_dir = _ensure_private_dir_fast(str(cfg.get("state_dir") or DEFAULT_STATE_DIR))
        last_run_path = os.path.join(state_dir, "last_run.json")
        summary_path = os.path.join(state_dir, "index_summary.json")
        lock_path = os.path.join(state_dir, "kanzetl.lock")
        state_lock_path = os.path.join(state_dir, "hook_state.lock")
        log_path = os.path.join(state_dir, "kanzetl.log")

        if os.path.isfile(cfg_path) and not cfg:
            # Log parse errors next to explicit --config (for test isolation), else always canonical state dir
            err_log = (
                os.path.join(os.path.dirname(cfg_path), "kanzetl.log")
                if (is_explicit_cfg and os.path.realpath(cfg_path) != os.path.realpath(DEFAULT_CONFIG_PATH))
                else os.path.join(DEFAULT_STATE_DIR, "kanzetl.log")
            )
            _append_hook_error(err_log, f"Failed to parse config file: {cfg_path}")
            if hook_event == "SessionStart" and harness == "agy":
                safe_cp = _sanitize_status_str(cfg_path, 120)
                out_obj = {
                    "injectSteps": [
                        {
                            "systemMessage": {
                                "systemMessage": f"<kanzetl-status> Config JSON error in {safe_cp} </kanzetl-status>",
                                "metadata": {
                                    "user_markdown": f"> **Kanzetl config error**: Could not parse `{safe_cp}`."
                                },
                            }
                        }
                    ]
                }
            return _emit(harness, hook_event, out_obj)

        now = time.time()
        disk = _probe_disk_fast(cfg)

        if hook_event == "SessionStart":
            # Only harnesses that render SessionStart output should consume one-time notification banners
            if harness not in ("agy", "claude"):
                return _emit(harness, hook_event, None)
            state = _read_json_safe(last_run_path)
            summary = _read_json_safe(summary_path)
            agent_msg, human_banner, updates = _build_session_start_notices(
                cfg, state, summary, disk, payload, now
            )
            if updates:
                sfd = os.open(state_lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
                locked = False
                try:
                    os.fchmod(sfd, 0o600)
                    fcntl.flock(sfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    fresh = _read_json_safe(last_run_path)
                    if updates.get("notified_run_id") and fresh.get("notified_run_id") == updates["notified_run_id"]:
                        human_banner = ""
                    else:
                        fresh.update(updates)
                        _write_json_atomic(last_run_path, fresh)
                except BlockingIOError:
                    human_banner = ""
                finally:
                    if locked:
                        try:
                            fcntl.flock(sfd, fcntl.LOCK_UN)
                        except OSError:
                            pass
                    os.close(sfd)

            if harness == "agy" and (summary or human_banner or disk.get("state") in ("low", "critical")):
                sm: Dict[str, Any] = {"systemMessage": agent_msg}
                if human_banner:
                    sm["metadata"] = {"user_markdown": human_banner}
                out_obj = {"injectSteps": [{"systemMessage": sm}]}
            elif harness == "claude" and (summary or human_banner or disk.get("state") in ("low", "critical")):
                out_obj = {
                    "hookSpecificOutput": {
                        "hookEventName": "SessionStart",
                        "additionalContext": agent_msg,
                    }
                }
                if human_banner:
                    out_obj["systemMessage"] = human_banner
            return _emit(harness, hook_event, out_obj)

        if hook_event == "Stop" or not hook_event:
            if parse_failed:
                _append_hook_error(log_path, "Stop hook stdin truncated/unparseable; skipping spawn (fail-closed).")
                return _emit(harness, hook_event, None)
            if not _is_idle_stop_payload(payload):
                return _emit(harness, hook_event, None)

            sfd = os.open(state_lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
            locked = False
            try:
                os.fchmod(sfd, 0o600)
                fcntl.flock(sfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                state = _read_json_safe(last_run_path)

                disk_due, disk_kind = _should_trigger_disk_fast(cfg, state, disk, now)
                sched_due = should_trigger_hook(cfg, state, now)
                if not disk_due and not sched_due:
                    return _emit(harness, hook_event, None)
                if _is_sync_locked(lock_path):
                    return _emit(harness, hook_event, None)

                trigger_reason = disk_kind if disk_due else "scheduled"

                p_defer, p_reason = _check_host_pressure_before_spawn(cfg, disk_emergency=(disk_kind == "critical_disk"))
                if p_defer:
                    state.update(
                        {
                            "last_attempt_ts": now,
                            "last_attempt_iso": datetime.now(timezone.utc).isoformat(),
                            "last_status": "deferred",
                            "last_defer_reason": f"host_pressure:{_sanitize_status_str(p_reason, 80)}",
                            "last_trigger_harness": harness,
                            "last_trigger_reason": trigger_reason,
                        }
                    )
                    _write_json_atomic(last_run_path, state)
                    _append_hook_activity(
                        state_dir,
                        {
                            "mode": "hook",
                            "harness": harness,
                            "trigger": trigger_reason,
                            "status": "deferred",
                            "reason": f"host_pressure:{_sanitize_status_str(p_reason, 80)}",
                            "disk_free_gb": disk.get("avail_gb"),
                        },
                    )
                    return _emit(harness, hook_event, None)

                upd: Dict[str, Any] = {
                    "last_attempt_ts": now,
                    "last_attempt_iso": datetime.now(timezone.utc).isoformat(),
                    "last_trigger_harness": harness,
                    "last_trigger_event": hook_event or "Stop",
                    "last_trigger_reason": trigger_reason,
                }
                if disk_due:
                    upd["last_disk_trigger_ts"] = now
                state.update(upd)
                _write_json_atomic(last_run_path, state)

                env = os.environ.copy()
                if payload.get("conversationId") and not env.get("ANTIGRAVITY_CONVERSATION_ID"):
                    env["ANTIGRAVITY_CONVERSATION_ID"] = str(payload["conversationId"])
                if payload.get("session_id"):
                    if harness == "claude" and not env.get("CLAUDE_SESSION_ID"):
                        env["CLAUDE_SESSION_ID"] = str(payload["session_id"])
                    elif harness == "codex" and not env.get("CODEX_SESSION_ID"):
                        env["CODEX_SESSION_ID"] = str(payload["session_id"])
                if payload.get("sessionId") and harness == "codex" and not env.get("CODEX_SESSION_ID"):
                    env["CODEX_SESSION_ID"] = str(payload["sessionId"])

                bin_exec = cli_bin or os.path.expanduser("~/.local/bin/kanzetl")
                if os.path.isfile(bin_exec) and os.access(bin_exec, os.X_OK):
                    cmd = [bin_exec, "--config", cfg_path, "sync", "--background", "--trigger", trigger_reason]
                else:
                    cmd = [sys.executable, "-m", "kanzetl.cli", "--config", cfg_path, "sync", "--background", "--trigger", trigger_reason]

                if sys.platform == "darwin" and os.path.isfile("/usr/sbin/taskpolicy"):
                    cmd = ["/usr/sbin/taskpolicy", "-b", *cmd]

                _rotate_log_if_needed(log_path)
                log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW, 0o600)
                try:
                    os.fchmod(log_fd, 0o600)
                    subprocess.Popen(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        stdout=log_fd,
                        stderr=log_fd,
                        env=env,
                        start_new_session=True,
                        close_fds=True,
                    )
                finally:
                    os.close(log_fd)
            except BlockingIOError:
                pass
            except Exception as exc:
                _append_hook_error(log_path, f"spawn failed: {exc}")
            finally:
                if locked:
                    try:
                        fcntl.flock(sfd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                os.close(sfd)

    except Exception:
        pass

    return _emit(harness, hook_event, out_obj)


def _emit(harness: str, hook_event: str, out_obj: Optional[Dict[str, Any]]) -> int:
    if harness == "agy":
        if out_obj is not None:
            print(json.dumps(out_obj))
        elif hook_event == "Stop":
            print('{"decision": "stop"}')
        else:
            print("{}")
    elif harness == "claude":
        if out_obj is not None:
            print(json.dumps(out_obj))
    return 0
