"""OpenAI Codex CLI (~/.codex/sessions) harness adapter for kanzetl (O(1)-RAM streaming, dir_fd delete, symlink-safe)."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from ..git_store import safe_join_under
from ..process_safety import safe_unlink_under
from ..vault import SecretVault, scrub_text, scrub_then_truncate
from .base import (
    ExtractedDialogue,
    ExtractedSubagent,
    HarnessAdapter,
    SessionCandidate,
    check_protection,
    effective_retention_seconds,
    find_open_files_for_paths,
    is_automated_prompt,
    iter_bounded_lines,
    iter_regular_files_under,
)

_ACTIVE_WRITE_WINDOW_SEC = 120.0
_SAFE_CODEX_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def _extract_codex_text(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: List[str] = []
    for item in content:
        if isinstance(item, dict):
            t = item.get("text") or item.get("input_text") or item.get("output_text") or ""
            if isinstance(t, str) and t.strip():
                parts.append(t.strip())
    return "\n\n".join(parts).strip()


def _iter_codex_turns(path: str) -> Iterator[Dict[str, Any]]:
    """Stream normalized Codex turns one-by-one in O(1) RAM (deduping adjacent event_msg mirrors)."""
    recent: List[Tuple[str, str]] = []
    for raw in iter_bounded_lines(path):
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        ts = str(obj.get("timestamp") or "")
        otype = obj.get("type", "")
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}

        if otype == "response_item":
            ptype = payload.get("type", "")
            if ptype == "message":
                role = payload.get("role", "")
                text = _extract_codex_text(payload.get("content"))
                if role in ("user", "assistant") and text:
                    recent = (recent + [(role, text)])[-2:]
                    yield {"role": role, "ts": ts, "text": text}
            elif ptype in ("function_call", "custom_tool_call"):
                nm = str(payload.get("name") or "tool")
                yield {"role": "assistant", "ts": ts, "text": "", "tools": [nm]}
            continue

        if otype == "event_msg":
            ptype = payload.get("type", "")
            if ptype == "user_message" and payload.get("message"):
                text = str(payload["message"]).strip()
                if text and ("user", text) not in recent:
                    recent = (recent + [("user", text)])[-2:]
                    yield {"role": "user", "ts": ts, "text": text}
            elif ptype == "agent_message" and payload.get("message"):
                text = str(payload["message"]).strip()
                if text and ("assistant", text) not in recent:
                    recent = (recent + [("assistant", text)])[-2:]
                    yield {"role": "assistant", "ts": ts, "text": text}
            continue

        if obj.get("role") in ("user", "assistant"):
            text = _extract_codex_text(obj.get("content"))
            if text:
                recent = (recent + [(obj["role"], text)])[-2:]
                yield {"role": obj["role"], "ts": ts, "text": text}


def _scan_codex_meta(path: str) -> Dict[str, Any]:
    """O(1)-RAM metadata scanner for Codex discovery (validates session_meta.id, scrubs before truncating)."""
    cwd = ""
    stem = os.path.splitext(os.path.basename(path))[0]
    session_id = stem
    first_ts = ""
    last_ts = ""
    first_user = ""
    has_turns = False

    for raw in iter_bounded_lines(path):
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue

        ts = str(obj.get("timestamp") or "")
        if ts:
            if not first_ts:
                first_ts = ts
            last_ts = ts

        otype = obj.get("type", "")
        payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}

        if otype == "session_meta":
            if payload.get("id"):
                raw_sid = str(payload["id"]).strip()
                # Strictly validate untrusted JSONL session_meta.id (blocks traversal, Markdown injection, spoofing)
                if _SAFE_CODEX_ID_RE.match(raw_sid) and ".." not in raw_sid and not raw_sid.startswith("ganymede_"):
                    session_id = raw_sid
            if payload.get("cwd"):
                cwd = str(payload["cwd"])
            continue

        if otype == "response_item":
            ptype = payload.get("type", "")
            if ptype == "message":
                role = payload.get("role", "")
                text = _extract_codex_text(payload.get("content"))
                if role in ("user", "assistant") and text:
                    has_turns = True
                    if role == "user" and not first_user:
                        first_user = scrub_then_truncate(text, 300)
            elif ptype in ("function_call", "custom_tool_call"):
                has_turns = True
            continue

        if otype == "event_msg":
            ptype = payload.get("type", "")
            if ptype == "user_message" and payload.get("message"):
                text = str(payload["message"]).strip()
                if text:
                    has_turns = True
                    if not first_user:
                        first_user = scrub_then_truncate(text, 300)
            elif ptype == "agent_message" and payload.get("message"):
                if str(payload["message"]).strip():
                    has_turns = True
            continue

        if obj.get("role") in ("user", "assistant"):
            text = _extract_codex_text(obj.get("content"))
            if text:
                has_turns = True
                if obj["role"] == "user" and not first_user:
                    first_user = scrub_then_truncate(text, 300)

    return {
        "session_id": session_id,
        "cwd": cwd,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "first_user": first_user,
        "has_turns": has_turns,
    }


class CodexAdapter(HarnessAdapter):
    name = "codex"

    def _base_dir(self, cfg: Dict[str, Any]) -> str:
        hcfg = (cfg.get("harnesses") or {}).get("codex") or {}
        return os.path.expanduser(hcfg.get("base_dir", "~/.codex"))

    def detect(self, cfg: Dict[str, Any]) -> bool:
        sdir = os.path.join(self._base_dir(cfg), "sessions")
        return os.path.isdir(sdir) and not os.path.islink(sdir)

    def status_summary(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        base = self._base_dir(cfg)
        sess_dir = os.path.join(base, "sessions")
        if not os.path.isdir(sess_dir) or os.path.islink(sess_dir):
            return {"present": False}
        cnt = 0
        tot_bytes = 0
        for p in iter_regular_files_under(sess_dir, suffix=".jsonl"):
            try:
                tot_bytes += os.lstat(p).st_size
                cnt += 1
            except OSError:
                pass
        return {
            "present": True,
            "base_dir": base,
            "sessions_on_disk": cnt,
            "total_bytes": tot_bytes,
        }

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
        sess_dir = os.path.join(self._base_dir(cfg), "sessions")
        if not os.path.isdir(sess_dir) or os.path.islink(sess_dir):
            return [], [], {}

        ret_human, _, ret_auto, min_idle_sec = effective_retention_seconds(cfg, low_disk=low_disk)
        min_thresh = min(ret_human, ret_auto)
        auto_prefixes = tuple(cfg.get("automated_prefixes") or [])

        eff_active = set(active_ids)
        env_sid = os.environ.get("CODEX_SESSION_ID", "").strip()
        if env_sid:
            eff_active.add(env_sid)

        all_paths = list(iter_regular_files_under(sess_dir, suffix=".jsonl"))
        old_paths: List[str] = []
        recent_peers: List[str] = []
        for p in all_paths:
            try:
                mt = os.lstat(p).st_mtime
            except OSError:
                continue
            stem = os.path.splitext(os.path.basename(p))[0]
            if now - mt < _ACTIVE_WRITE_WINDOW_SEC and stem != env_sid and (not env_sid or env_sid not in stem):
                recent_peers.append(stem[:12])
            if now - mt >= min_idle_sec:
                old_paths.append(p)

        if background and recent_peers:
            return [], [], {
                "deferred": True,
                "defer_reason": f"active codex peer write(s): {', '.join(recent_peers[:3])}",
            }

        open_files = find_open_files_for_paths(old_paths, timeout=2.0) if old_paths else set()
        if open_files is None:
            return [], [], {"deferred": True, "defer_reason": "lsof_timeout_fail_closed"}

        eligible: List[SessionCandidate] = []
        protected_humans: List[Tuple[str, str, str]] = []

        for path in all_paths:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            try:
                st = os.lstat(path)
            except OSError:
                continue
            real_p = os.path.realpath(path)
            stem = os.path.splitext(os.path.basename(path))[0]

            if real_p in open_files or stem in eff_active:
                protected_humans.append((stem, "active", stem[:55]))
                continue
            if now - st.st_mtime < min_idle_sec:
                protected_humans.append((stem, "recently_modified", stem[:55]))
                continue
            if now - st.st_mtime < min_thresh:
                continue

            meta = _scan_codex_meta(path)
            sid = meta["session_id"]
            first_line = meta["first_user"].splitlines()[0] if meta["first_user"] else ""
            title = scrub_then_truncate(first_line, 90) or "(untitled)"
            is_tiny_empty = (not meta["has_turns"]) and (st.st_size <= 4096)
            is_auto = is_automated_prompt(title, meta["first_user"], auto_prefixes) or is_tiny_empty
            cat = "automated" if is_auto else "human"
            thresh = ret_auto if is_auto else ret_human

            cand = SessionCandidate(
                harness="codex",
                id=sid,
                category=cat,
                title=title,
                summary="",
                cwd=meta["cwd"],
                create_time=meta["first_ts"] or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                update_time=meta["last_ts"] or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                mtime=st.st_mtime,
                size_bytes=st.st_size,
                is_active=(sid in eff_active or real_p in open_files),
                first_prompt_hint=scrub_then_truncate(meta["first_user"], 200),
                secret_scan_paths=[path],
                raw={"jsonl_path": path},
            )
            prot, reason = check_protection(cand, cfg, eff_active, now)
            if prot:
                if cat == "human":
                    protected_humans.append((sid, reason, scrub_then_truncate(title, 55)))
                continue
            if now - st.st_mtime < thresh:
                continue
            eligible.append(cand)

        return eligible, protected_humans, {}

    def iter_human_turns(self, cand: SessionCandidate) -> Iterator[Dict[str, Any]]:
        return _iter_codex_turns(cand.raw["jsonl_path"])

    def extract_human(self, cand: SessionCandidate) -> ExtractedDialogue:
        return ExtractedDialogue(turns=list(self.iter_human_turns(cand)), artifact_paths=[])

    def extract_subagent(
        self,
        cand: SessionCandidate,
        cfg: Dict[str, Any],
        vault: Optional[SecretVault] = None,
    ) -> Optional[ExtractedSubagent]:
        return None

    def cull_sessions(
        self,
        candidates: List[SessionCandidate],
        cfg: Dict[str, Any],
        background: bool = False,
        yield_ms: int = 0,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[int, int]:
        sess_dir = os.path.join(self._base_dir(cfg), "sessions")
        min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
        cand_paths = [c.raw.get("jsonl_path", "") for c in candidates if c.raw.get("jsonl_path")]
        open_files = find_open_files_for_paths(cand_paths, timeout=2.0)
        if open_files is None:
            print("  SKIP codex cull: lsof failed/timed out (fail-closed).", file=sys.stderr)
            return 0, 0

        ok_cnt = 0
        freed = 0
        for cand in candidates:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            jp = cand.raw.get("jsonl_path", "")
            if not jp or os.path.islink(jp) or not os.path.isfile(jp):
                continue
            try:
                rel_jp = os.path.relpath(jp, sess_dir)
                safe_jp = safe_join_under(sess_dir, rel_jp)
                if os.path.realpath(safe_jp) in open_files:
                    print(f"  SKIP codex cull({cand.id[:8]}): file open in peer process")
                    continue
                if time.time() - os.lstat(safe_jp).st_mtime < min_idle_sec:
                    print(f"  SKIP codex cull({cand.id[:8]}): modified before cull")
                    continue
                if safe_unlink_under(sess_dir, rel_jp):
                    ok_cnt += 1
                    freed += cand.size_bytes
            except (ValueError, OSError) as exc:
                print(f"  WARN codex remove({cand.id[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
            if background and yield_ms > 0:
                time.sleep(yield_ms / 1000.0)
        return ok_cnt, freed
