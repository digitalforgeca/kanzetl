"""Zero-spawn system pressure monitor, self-RSS/FD watch, multi-volume disk trigger, and activity ledger.

All probes execute in <1 ms with zero subprocess forks:
- macOS VM memory pressure: ctypes sysctlbyname("kern.memorystatus_vm_pressure_level") [1=normal, 2=warn, 4=critical]
  and "kern.memorystatus_level" [% available memory]. (Deliberately avoids vm.memory_pressure which is a counter!)
- macOS thermal pressure: ctypes notify_register_check("com.apple.system.thermalpressurelevel") [0..4].
- macOS live RSS: ctypes proc_pidinfo(pid, PROC_PIDTASKINFO=4) -> pti_resident_size.
- Linux fallbacks: /proc/pressure/memory, /proc/meminfo, /proc/self/statm.
- CPU load: os.getloadavg()[0] / os.cpu_count().
- Multi-volume disk headroom & inodes: os.statvfs() using f_bavail * f_frsize (non-root available).
- Rolling activity ledger: ~/.config/kanzetl/state/activity.jsonl (chmod 0600, O_NOFOLLOW, 512 KiB rotate).
"""

from __future__ import annotations

import ctypes
import json
import os
import resource
import struct
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .process_safety import ensure_private_dir

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_LIBC: Optional[Any] = None
_LIBC_TRIED = False

ACTIVITY_ROTATE_BYTES = 512 * 1024  # 512 KiB -> hard 1 MiB ceiling with .1 backup

VM_PRESSURE_NORMAL = 1
VM_PRESSURE_WARN = 2
VM_PRESSURE_CRITICAL = 4

THERMAL_NOMINAL = 0
THERMAL_MODERATE = 1
THERMAL_HEAVY = 2


def _get_macos_libc() -> Optional[Any]:
    global _LIBC, _LIBC_TRIED
    if _LIBC_TRIED:
        return _LIBC
    _LIBC_TRIED = True
    if sys.platform != "darwin":
        return None
    try:
        _LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    except Exception:
        _LIBC = None
    return _LIBC


def _macos_sysctl_int(name: bytes) -> Optional[int]:
    libc = _get_macos_libc()
    if libc is None:
        return None
    try:
        val = ctypes.c_int(0)
        sz = ctypes.c_size_t(ctypes.sizeof(val))
        rc = libc.sysctlbyname(name, ctypes.byref(val), ctypes.byref(sz), None, 0)
        return int(val.value) if rc == 0 else None
    except Exception:
        return None


def _macos_thermal_level() -> Optional[int]:
    libc = _get_macos_libc()
    if libc is None:
        return None
    tok = ctypes.c_int(0)
    try:
        rc = libc.notify_register_check(b"com.apple.system.thermalpressurelevel", ctypes.byref(tok))
        if rc != 0:
            return None
        try:
            state = ctypes.c_uint64(0)
            rc2 = libc.notify_get_state(tok, ctypes.byref(state))
            return int(state.value) if rc2 == 0 else None
        finally:
            try:
                libc.notify_cancel(tok)
            except Exception:
                pass
    except Exception:
        return None


def _linux_memory_pressure() -> Tuple[int, Optional[int]]:
    """Return (vm_pressure_level [1|2|4], mem_avail_pct) from /proc with zero spawns."""
    avail_pct: Optional[int] = None
    try:
        tot_kb = 0
        avail_kb = 0
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    tot_kb = int(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    avail_kb = int(line.split()[1])
                if tot_kb and avail_kb:
                    break
        if tot_kb > 0:
            avail_pct = int(round((avail_kb * 100.0) / tot_kb))
    except Exception:
        pass

    level = VM_PRESSURE_NORMAL
    try:
        with open("/proc/pressure/memory", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("some "):
                    for part in line.split():
                        if part.startswith("avg10="):
                            avg10 = float(part.split("=", 1)[1])
                            if avg10 >= 25.0:
                                level = VM_PRESSURE_CRITICAL
                            elif avg10 >= 10.0:
                                level = VM_PRESSURE_WARN
                            break
    except Exception:
        if avail_pct is not None:
            if avail_pct <= 8:
                level = VM_PRESSURE_CRITICAL
            elif avail_pct <= 18:
                level = VM_PRESSURE_WARN
    return level, avail_pct


def sample_system_pressure() -> Dict[str, Any]:
    """Collect a zero-spawn snapshot of host CPU load, memory pressure, and thermal pressure."""
    cpus = max(1, os.cpu_count() or 1)
    try:
        load1, load5, _ = os.getloadavg()
    except OSError:
        load1, load5 = 0.0, 0.0

    vm_level = VM_PRESSURE_NORMAL
    mem_avail_pct: Optional[int] = None
    thermal_level: Optional[int] = None

    if sys.platform == "darwin":
        lvl = _macos_sysctl_int(b"kern.memorystatus_vm_pressure_level")
        if lvl is not None:
            vm_level = lvl
        mem_avail_pct = _macos_sysctl_int(b"kern.memorystatus_level")
        thermal_level = _macos_thermal_level()
    elif sys.platform.startswith("linux"):
        vm_level, mem_avail_pct = _linux_memory_pressure()

    level_name = (
        "critical"
        if vm_level >= VM_PRESSURE_CRITICAL
        else ("warn" if vm_level >= VM_PRESSURE_WARN else "normal")
    )
    return {
        "cpus": cpus,
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load1_per_cpu": round(load1 / cpus, 3),
        "vm_pressure_level": vm_level,
        "vm_pressure_name": level_name,
        "mem_avail_pct": mem_avail_pct,
        "thermal_level": thermal_level,
    }


def _peak_rss_bytes(who: int = resource.RUSAGE_SELF) -> int:
    val = int(resource.getrusage(who).ru_maxrss)
    # macOS ru_maxrss is in bytes; Linux/BSD is in KiB
    return val if sys.platform == "darwin" else val * 1024


def _live_rss_bytes() -> int:
    if sys.platform == "darwin":
        libc = _get_macos_libc()
        if libc is not None:
            try:
                buf = ctypes.create_string_buffer(256)
                # PROC_PIDTASKINFO = 4; pti_virtual_size (uint64) + pti_resident_size (uint64)
                ret = libc.proc_pidinfo(os.getpid(), 4, 0, buf, 256)
                if ret >= 16:
                    _, rss = struct.unpack_from("<QQ", buf.raw, 0)
                    if rss > 0:
                        return int(rss)
            except Exception:
                pass
    elif sys.platform.startswith("linux"):
        try:
            with open("/proc/self/statm", "r", encoding="utf-8") as f:
                parts = f.read().split()
            if len(parts) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    return _peak_rss_bytes(resource.RUSAGE_SELF)


def count_open_fds() -> int:
    for fd_dir in ("/dev/fd", "/proc/self/fd"):
        if os.path.isdir(fd_dir):
            try:
                return len(os.listdir(fd_dir))
            except OSError:
                continue
    return -1


def sample_self_usage() -> Dict[str, Any]:
    """Measure live RSS, peak self RSS, peak children RSS, and open FD count."""
    live = _live_rss_bytes()
    peak = _peak_rss_bytes(resource.RUSAGE_SELF)
    child_peak = _peak_rss_bytes(resource.RUSAGE_CHILDREN)
    return {
        "rss_live_mb": round(live / (1024 * 1024), 2),
        "rss_peak_mb": round(peak / (1024 * 1024), 2),
        "child_rss_peak_mb": round(child_peak / (1024 * 1024), 2),
        "open_fds": count_open_fds(),
    }


def _existing_ancestor(path: str) -> str:
    cur = os.path.abspath(os.path.expanduser(path))
    while cur and not os.path.exists(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return cur or "/"


def stat_volume(path: str) -> Dict[str, Any]:
    """Query non-root available space (f_bavail * f_frsize) and free inodes for path's mount."""
    anc = _existing_ancestor(path)
    st_fs = os.statvfs(anc)
    st_dev = os.stat(anc).st_dev
    avail_bytes = int(st_fs.f_bavail) * int(st_fs.f_frsize)
    total_bytes = max(1, int(st_fs.f_blocks) * int(st_fs.f_frsize))
    free_pct = round((avail_bytes * 100.0) / total_bytes, 2)
    return {
        "path": anc,
        "dev": int(st_dev),
        "avail_bytes": avail_bytes,
        "avail_mb": round(avail_bytes / (1024 * 1024), 1),
        "avail_gb": round(avail_bytes / (1024 * 1024 * 1024), 2),
        "total_gb": round(total_bytes / (1024 * 1024 * 1024), 2),
        "free_pct": free_pct,
        "avail_inodes": int(st_fs.f_favail),
    }


def sample_disk_volumes(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Inspect enabled harness volumes, archive repo volume, and vault/state volumes separately."""
    dcfg = cfg.get("disk_pressure") or {}
    low_gb = float(dcfg.get("low_disk_free_gb", 15.0))
    low_pct = float(dcfg.get("low_disk_free_pct", 10.0))
    min_git_mb = float(dcfg.get("min_free_mb_for_git", 1024))
    min_vault_mb = float(dcfg.get("min_free_mb_for_vault", 64))
    min_inodes = int(dcfg.get("min_free_inodes", 5000))

    hcfgs = cfg.get("harnesses") or {}
    harness_vols: Dict[int, Dict[str, Any]] = {}
    for hname, hcfg in hcfgs.items():
        if not isinstance(hcfg, dict) or not hcfg.get("enabled", False):
            continue
        bdir = hcfg.get("base_dir") or f"~/.{hname}"
        try:
            v = stat_volume(bdir)
            entry = harness_vols.setdefault(v["dev"], {**v, "roles": []})
            entry["roles"].append(f"harness:{hname}")
        except OSError:
            continue

    # Fallback to home directory if no enabled harnesses were stat'd
    if not harness_vols:
        try:
            v = stat_volume("~")
            harness_vols[v["dev"]] = {**v, "roles": ["home"]}
        except OSError:
            pass

    arch = cfg.get("archive") or {}
    repo_vol = stat_volume(arch.get("local_repo", "~/.local/share/kanzetl/archive-repo"))
    vault_vol = stat_volume(cfg.get("vault_path", "~/.config/kanzetl/vault/secrets_vault.json"))
    state_vol = stat_volume(cfg.get("state_dir", "~/.config/kanzetl/state"))

    worst_harness = min(harness_vols.values(), key=lambda x: x["avail_bytes"])
    harness_low = (worst_harness["avail_gb"] < low_gb) or (worst_harness["free_pct"] < low_pct)
    harness_critical = (worst_harness["avail_mb"] < min_git_mb) or (worst_harness["avail_inodes"] < min_inodes)
    repo_critical = (repo_vol["avail_mb"] < min_git_mb) or (repo_vol["avail_inodes"] < min_inodes)
    sec_backend = str((cfg.get("secrets") or {}).get("backend") or "none").strip()
    vault_critical = (vault_vol["avail_mb"] < min_vault_mb) if sec_backend == "local_file" else False

    if harness_critical or repo_critical:
        state = "critical"
    elif harness_low:
        state = "low"
    else:
        state = "ok"

    return {
        "state": state,
        "harness_low": harness_low,
        "harness_critical": harness_critical,
        "repo_critical": repo_critical,
        "vault_critical": vault_critical,
        "worst_harness": worst_harness,
        "harness_volumes": list(harness_vols.values()),
        "repo_volume": repo_vol,
        "vault_volume": vault_vol,
        "state_volume": state_vol,
        "thresholds": {
            "low_disk_free_gb": low_gb,
            "low_disk_free_pct": low_pct,
            "min_free_mb_for_git": min_git_mb,
            "min_free_mb_for_vault": min_vault_mb,
            "min_free_inodes": min_inodes,
        },
    }


def evaluate_pressure_gate(
    cfg: Dict[str, Any],
    pressure: Dict[str, Any],
    self_usage: Optional[Dict[str, Any]] = None,
    disk_emergency: bool = False,
) -> Tuple[bool, str, bool]:
    """Evaluate whether background work should pause or request soft GC/flush.

    Returns (should_pause, reason, need_soft_gc).
    """
    rcfg = cfg.get("resources") or {}
    soft_rss = float(rcfg.get("soft_rss_mb", 256))
    hard_rss = float(rcfg.get("hard_rss_mb", 384))
    max_load = float(rcfg.get("max_load_ratio", 1.25))
    min_mem_pct = int(rcfg.get("min_memory_avail_pct", 20))
    defer_warn = bool(rcfg.get("defer_on_memory_warn", True))
    defer_thermal = bool(rcfg.get("defer_on_thermal_heavy", True))

    need_soft_gc = False
    if self_usage:
        live_mb = float(self_usage.get("rss_live_mb", 0.0))
        if live_mb >= hard_rss:
            return True, f"self_rss_hard:{live_mb:.1f}MB>={hard_rss:.0f}MB", True
        if live_mb >= soft_rss:
            need_soft_gc = True

    vm_level = int(pressure.get("vm_pressure_level", VM_PRESSURE_NORMAL))
    avail_pct = pressure.get("mem_avail_pct")
    if vm_level >= VM_PRESSURE_CRITICAL:
        return True, f"memory_critical(avail={avail_pct}%)", need_soft_gc
    if not disk_emergency and defer_warn and vm_level >= VM_PRESSURE_WARN:
        if avail_pct is None or int(avail_pct) <= min_mem_pct:
            return True, f"memory_warn(avail={avail_pct}%<={min_mem_pct}%)", need_soft_gc

    eff_load_cap = max(max_load, 2.0) if disk_emergency else max_load
    load_ratio = float(pressure.get("load1_per_cpu", 0.0))
    if load_ratio >= eff_load_cap:
        return True, f"cpu_load:{load_ratio:.2f}>={eff_load_cap:.2f}", need_soft_gc

    thermal = pressure.get("thermal_level")
    if not disk_emergency and defer_thermal and thermal is not None and int(thermal) >= THERMAL_HEAVY:
        return True, f"thermal_heavy:level={thermal}", need_soft_gc

    return False, "", need_soft_gc


def should_trigger_disk_pressure(
    cfg: Dict[str, Any],
    state: Dict[str, Any],
    disk_info: Dict[str, Any],
    now: float,
) -> Tuple[bool, str]:
    """Decide whether low/critical disk pressure should trigger an early sync (with anti-thrash backoff)."""
    dcfg = cfg.get("disk_pressure") or {}
    if not dcfg.get("enabled", True):
        return False, ""
    if disk_info.get("state") not in ("low", "critical"):
        return False, ""

    sched = cfg.get("schedule") or {}
    max_interval_sec = max(1.0, float(sched.get("run_interval_hours", 24))) * 3600.0
    base_backoff_sec = max(10.0, float(dcfg.get("backoff_minutes", 60))) * 60.0

    last_disk_ts = float(state.get("last_disk_trigger_ts") or 0.0)
    last_attempt = float(state.get("last_attempt_ts") or 0.0)
    streak = max(0, int(state.get("disk_zero_reclaim_streak") or 0))
    prev_free = state.get("last_disk_free_bytes")
    cur_free = int((disk_info.get("worst_harness") or {}).get("avail_bytes", 0))

    # Reset exponential backoff immediately if free space dropped >= 2 GiB since last check
    dropped_sharply = isinstance(prev_free, (int, float)) and (prev_free - cur_free >= 2 * 1024 * 1024 * 1024)
    if dropped_sharply:
        streak = 0

    eff_cooldown = min(max_interval_sec, base_backoff_sec * (2 ** min(streak, 6)))
    # In critical disk state, cap cooldown at base_backoff_sec (never sleep 24h while critical)
    if disk_info["state"] == "critical":
        eff_cooldown = min(eff_cooldown, base_backoff_sec)

    ref_ts = max(last_disk_ts, last_attempt)
    if now - ref_ts < eff_cooldown:
        return False, ""

    trigger_kind = "critical_disk" if disk_info["state"] == "critical" else "low_disk"
    return True, trigger_kind


def append_activity_record(state_dir: str, record: Dict[str, Any]) -> None:
    """Append one compact telemetry JSONL record to state/activity.jsonl (0600, O_NOFOLLOW, 512 KiB rotate)."""
    try:
        sdir = ensure_private_dir(state_dir, mode=0o700)
        path = os.path.join(sdir, "activity.jsonl")
        if os.path.islink(path):
            return
        if os.path.isfile(path):
            try:
                if os.lstat(path).st_size >= ACTIVITY_ROTATE_BYTES:
                    os.replace(path, path + ".1")
            except OSError:
                pass
        rec = {"ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), **record}
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, line)
        finally:
            os.close(fd)
    except OSError:
        # Strict fail-open on ENOSPC or permission errors
        pass


def read_recent_activity(state_dir: str, limit: int = 5) -> List[Dict[str, Any]]:
    """Return the last N parsed activity records from state/activity.jsonl (O_NOFOLLOW bounded tail read)."""
    path = os.path.join(os.path.expanduser(state_dir), "activity.jsonl")
    if not os.path.isfile(path) or os.path.islink(path):
        return []
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
        try:
            f = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        with f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 32768))
            tail = f.read().decode("utf-8", errors="replace")
        out: List[Dict[str, Any]] = []
        for raw in tail.splitlines()[-limit * 2 :]:
            raw = raw.strip()
            if not raw:
                continue
            try:
                obj = json.loads(raw)
                if isinstance(obj, dict):
                    out.append(obj)
            except json.JSONDecodeError:
                continue
        return out[-limit:]
    except OSError:
        return []
