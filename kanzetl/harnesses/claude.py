"""Claude Code (~/.claude/projects) harness adapter for kanzetl (O(1)-RAM streaming, dir_fd delete, symlink-safe)."""

from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple

from ..git_store import safe_join_under
from ..process_safety import safe_rmtree_under, safe_unlink_under
from ..vault import SecretVault, scrub_text, scrub_then_truncate
from .base import (
    ExtractedDialogue,
    ExtractedSubagent,
    HarnessAdapter,
    SessionCandidate,
    _open_regular_nofollow,
    check_protection,
    effective_retention_seconds,
    find_open_files_for_paths,
    is_automated_prompt,
    iter_bounded_lines,
    iter_regular_files_under,
)


def _extract_claude_content(content: Any) -> Tuple[str, List[str], bool]:
    """Extract (text, tool_use_names, has_any_nonempty_block) from a Claude message content field."""
    if isinstance(content, str):
        t = content.strip()
        return t, [], bool(t)
    if not isinstance(content, list):
        return "", [], False
    texts: List[str] = []
    tools: List[str] = []
    has_any = False
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type", "")
        if btype == "text":
            t = (block.get("text") or "").strip()
            if t:
                texts.append(t)
                has_any = True
        elif btype == "tool_use":
            nm = block.get("name") or "tool"
            tools.append(str(nm))
            has_any = True
        elif btype in ("thinking", "tool_result"):
            has_any = True
    return "\n\n".join(texts).strip(), tools, has_any


def _scan_claude_meta(path: str) -> Dict[str, Any]:
    """O(1)-RAM metadata scanner for discovery (scrubs before truncating so secrets never sever at slice edges)."""
    cwd = ""
    summary = ""
    session_id = os.path.splitext(os.path.basename(path))[0]
    first_ts = ""
    last_ts = ""
    first_user = ""
    saw_api_error = False
    saw_real_assistant = False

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
        if not cwd and obj.get("cwd"):
            cwd = str(obj["cwd"])
        if obj.get("sessionId") and not session_id.startswith("agent-"):
            cand_sid = str(obj["sessionId"])
            if "/" not in cand_sid and "\\" not in cand_sid and ".." not in cand_sid and len(cand_sid) <= 128:
                session_id = cand_sid

        otype = obj.get("type", "")
        if otype == "summary" and obj.get("summary"):
            summary = scrub_then_truncate(str(obj["summary"]).strip(), 200)
            continue

        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue

        if otype == "user" and not first_user:
            text, _, _ = _extract_claude_content(msg.get("content"))
            if text:
                first_user = scrub_then_truncate(text, 300)
        elif otype == "assistant":
            is_err = bool(obj.get("isApiErrorMessage"))
            _, _, has_any = _extract_claude_content(msg.get("content"))
            if is_err:
                saw_api_error = True
            elif has_any:
                saw_real_assistant = True

    return {
        "session_id": session_id,
        "cwd": cwd,
        "summary": summary,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "first_user": first_user,
        "api_error_only": saw_api_error and not saw_real_assistant,
    }


def _iter_claude_turns(path: str) -> Iterator[Dict[str, Any]]:
    """Stream normalized Claude turns one-by-one in O(1) RAM."""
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
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        if otype == "user":
            text, _, _ = _extract_claude_content(msg.get("content"))
            if text:
                yield {"role": "user", "ts": ts, "text": text}
        elif otype == "assistant":
            is_err = bool(obj.get("isApiErrorMessage"))
            text, tools, _ = _extract_claude_content(msg.get("content"))
            if text or tools:
                yield {
                    "role": "error" if is_err else "assistant",
                    "ts": ts,
                    "model": str(msg.get("model") or ""),
                    "text": text,
                    "tools": tools,
                }


def _active_claude_session_ids(base_dir: str) -> Set[str]:
    """Read live PID session markers in ~/.claude/sessions/*.json via O_NOFOLLOW regular-file cap (no FIFO hang)."""
    active: Set[str] = set()
    sess_dir = os.path.join(base_dir, "sessions")
    if not os.path.isdir(sess_dir) or os.path.islink(sess_dir):
        return active
    try:
        with os.scandir(sess_dir) as it:
            for e in it:
                if not e.name.endswith(".json") or e.is_symlink() or not e.is_file(follow_symlinks=False):
                    continue
                fd = _open_regular_nofollow(e.path, max_bytes=65536)
                if fd is None:
                    continue
                try:
                    with os.fdopen(fd, "r", encoding="utf-8") as f:
                        info = json.load(f)
                    if not isinstance(info, dict):
                        continue
                    pid = int(info.get("pid") or 0)
                    sid = str(info.get("sessionId") or "")
                    if pid > 0 and sid:
                        os.kill(pid, 0)
                        active.add(sid)
                except (OSError, ValueError, json.JSONDecodeError):
                    continue
    except OSError:
        pass
    return active


def _split_claude_jsonl_paths(proj_root: str) -> Tuple[List[str], List[str]]:
    """Symlink-safe classification of top-level session JSONLs vs subagent JSONLs."""
    top_paths: List[str] = []
    sub_paths: List[str] = []
    base_depth = len(os.path.normpath(proj_root).split(os.sep))
    for p in iter_regular_files_under(proj_root, suffix=".jsonl"):
        parts = os.path.normpath(p).split(os.sep)[base_depth:]
        if len(parts) == 2:
            top_paths.append(p)
        elif len(parts) == 4 and parts[2] == "subagents":
            sub_paths.append(p)
    return top_paths, sub_paths


class ClaudeAdapter(HarnessAdapter):
    name = "claude"

    def _base_dir(self, cfg: Dict[str, Any]) -> str:
        hcfg = (cfg.get("harnesses") or {}).get("claude") or {}
        return os.path.expanduser(hcfg.get("base_dir", "~/.claude"))

    def detect(self, cfg: Dict[str, Any]) -> bool:
        proj = os.path.join(self._base_dir(cfg), "projects")
        return os.path.isdir(proj) and not os.path.islink(proj)

    def status_summary(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        base = self._base_dir(cfg)
        proj = os.path.join(base, "projects")
        if not os.path.isdir(proj) or os.path.islink(proj):
            return {"present": False}
        top, subs = _split_claude_jsonl_paths(proj)
        tot_bytes = 0
        for p in top + subs:
            try:
                tot_bytes += os.lstat(p).st_size
            except OSError:
                pass
        return {
            "present": True,
            "base_dir": base,
            "sessions_on_disk": len(top),
            "subagent_files": len(subs),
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
        base = self._base_dir(cfg)
        proj_root = os.path.join(base, "projects")
        if not os.path.isdir(proj_root) or os.path.islink(proj_root):
            return [], [], {}

        live_claude_ids = _active_claude_session_ids(base)
        env_sid = os.environ.get("CLAUDE_SESSION_ID", "").strip()

        if background:
            peer_ids = [sid for sid in live_claude_ids if sid != env_sid]
            if peer_ids:
                return [], [], {
                    "deferred": True,
                    "defer_reason": f"active claude peer(s): {', '.join(s[:8] for s in peer_ids[:3])}",
                }

        ret_human, ret_sub, ret_auto, min_idle_sec = effective_retention_seconds(cfg, low_disk=low_disk)
        min_top_thresh = min(ret_human, ret_auto)
        auto_prefixes = tuple(cfg.get("automated_prefixes") or [])

        eff_active = set(active_ids) | live_claude_ids
        if env_sid:
            eff_active.add(env_sid)

        top_paths, sub_paths = _split_claude_jsonl_paths(proj_root)

        old_paths: List[str] = []
        for p in top_paths + sub_paths:
            try:
                if now - os.lstat(p).st_mtime >= min_idle_sec:
                    old_paths.append(p)
            except OSError:
                continue
        open_files = find_open_files_for_paths(old_paths, timeout=2.0) if old_paths else set()
        if open_files is None:
            return [], [], {"deferred": True, "defer_reason": "lsof_timeout_fail_closed"}
        for op in open_files:
            if op.endswith(".jsonl"):
                eff_active.add(os.path.splitext(os.path.basename(op))[0])
                if f"{os.sep}subagents{os.sep}" in op:
                    eff_active.add(os.path.basename(os.path.dirname(os.path.dirname(op))))

        eligible: List[SessionCandidate] = []
        protected_humans: List[Tuple[str, str, str]] = []
        parent_titles: Dict[str, str] = {}

        # 1. Top-level session JSONLs
        for path in top_paths:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            try:
                st = os.lstat(path)
            except OSError:
                continue
            sid = os.path.splitext(os.path.basename(path))[0]
            sub_dir = os.path.join(os.path.dirname(path), sid)
            mt = st.st_mtime
            sz = st.st_size
            scan_paths = [path]
            if os.path.isdir(sub_dir) and not os.path.islink(sub_dir):
                for fp in iter_regular_files_under(sub_dir):
                    in_subagents = f"{os.sep}subagents{os.sep}" in fp
                    try:
                        fst = os.lstat(fp)
                        if fst.st_mtime > mt:
                            mt = fst.st_mtime
                        if not in_subagents:
                            sz += fst.st_size
                            if fp.endswith((".md", ".txt", ".json", ".jsonl", ".env")):
                                scan_paths.append(fp)
                    except OSError:
                        pass

            if sid in eff_active:
                protected_humans.append((sid, "active", sid[:55]))
                continue
            if now - mt < min_idle_sec:
                protected_humans.append((sid, "recently_modified", sid[:55]))
                continue
            if now - mt < min_top_thresh:
                continue

            meta = _scan_claude_meta(path)
            first_line = meta["first_user"].splitlines()[0] if meta["first_user"] else ""
            title = meta["summary"] or scrub_then_truncate(first_line, 90) or "(untitled)"
            parent_titles[sid] = title
            is_auto = is_automated_prompt(title, meta["first_user"], auto_prefixes) or meta["api_error_only"]
            cat = "automated" if is_auto else "human"
            thresh = ret_auto if is_auto else ret_human

            cand = SessionCandidate(
                harness="claude",
                id=sid,
                category=cat,
                title=title,
                summary=meta["summary"],
                cwd=meta["cwd"],
                create_time=meta["first_ts"] or datetime.fromtimestamp(mt, timezone.utc).isoformat(),
                update_time=meta["last_ts"] or datetime.fromtimestamp(mt, timezone.utc).isoformat(),
                mtime=mt,
                size_bytes=sz,
                is_active=(sid in eff_active),
                first_prompt_hint=scrub_then_truncate(meta["first_user"], 200),
                secret_scan_paths=scan_paths,
                raw={"jsonl_path": path, "session_dir": sub_dir if (os.path.isdir(sub_dir) and not os.path.islink(sub_dir)) else ""},
            )
            prot, reason = check_protection(cand, cfg, eff_active, now)
            if prot:
                if cat == "human":
                    protected_humans.append((sid, reason, scrub_then_truncate(title, 55)))
                continue
            if now - mt < thresh:
                continue
            eligible.append(cand)

        # 2. Subagent JSONLs
        for path in sub_paths:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            try:
                st = os.lstat(path)
            except OSError:
                continue
            sub_id = os.path.splitext(os.path.basename(path))[0]
            root_id = os.path.basename(os.path.dirname(os.path.dirname(path)))

            if sub_id in eff_active or root_id in eff_active:
                continue
            if now - st.st_mtime < max(min_idle_sec, ret_sub):
                continue

            meta = _scan_claude_meta(path)
            root_title = parent_titles.get(root_id, root_id[:8])
            first_line = meta["first_user"].splitlines()[0] if meta["first_user"] else ""

            cand = SessionCandidate(
                harness="claude",
                id=sub_id,
                category="subagent",
                title=meta["summary"] or scrub_then_truncate(first_line, 90),
                summary=meta["summary"],
                cwd=meta["cwd"],
                create_time=meta["first_ts"] or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                update_time=meta["last_ts"] or datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
                mtime=st.st_mtime,
                size_bytes=st.st_size,
                root_id=root_id,
                root_title=root_title,
                is_active=(sub_id in eff_active or root_id in eff_active),
                first_prompt_hint=scrub_then_truncate(meta["first_user"], 200),
                secret_scan_paths=[path],
                raw={"jsonl_path": path},
            )
            prot, _ = check_protection(cand, cfg, eff_active, now)
            if prot:
                continue
            eligible.append(cand)

        return eligible, protected_humans, {}

    def iter_human_turns(self, cand: SessionCandidate) -> Iterator[Dict[str, Any]]:
        return _iter_claude_turns(cand.raw["jsonl_path"])

    def extract_human(self, cand: SessionCandidate) -> ExtractedDialogue:
        return ExtractedDialogue(turns=list(self.iter_human_turns(cand)), artifact_paths=[])

    def extract_subagent(
        self,
        cand: SessionCandidate,
        cfg: Dict[str, Any],
        vault: Optional[SecretVault] = None,
    ) -> Optional[ExtractedSubagent]:
        """O(1)-RAM streaming subagent deliverable extractor (scrubs full text before truncating)."""
        scfg = cfg.get("subagent") or {}
        ignore_prefixes = tuple(scfg.get("ignore_prefixes") or [])
        min_chars = int(scfg.get("min_final_chars", 600))

        first_prompt = ""
        final_text = ""
        final_ts = ""
        for turn in _iter_claude_turns(cand.raw["jsonl_path"]):
            role = turn.get("role", "")
            text = turn.get("text") or ""
            if role == "user" and text and not first_prompt:
                first_prompt = text
                if any(first_prompt.startswith(p) for p in ignore_prefixes):
                    return None
            elif role == "assistant" and text:
                final_text = text
                final_ts = (turn.get("ts") or "")[:19].replace("T", " ")

        if len(final_text) < min_chars:
            return None

        vmeta = {"harness": "claude", "conversationId": cand.id, "title": cand.root_title[:100], "source": "subagent_deliverable"}
        s_brief = scrub_then_truncate(first_prompt, 500, vault=vault, context_meta=vmeta)
        s_deliv = scrub_then_truncate(final_text, 65536, vault=vault, context_meta=vmeta)

        return ExtractedSubagent(
            id=cand.id,
            root_id=cand.root_id,
            root_title=cand.root_title,
            task_brief=s_brief,
            deliverable=s_deliv,
            ts=final_ts,
            mtime=cand.mtime,
            artifact_paths=[],
        )

    def cull_sessions(
        self,
        candidates: List[SessionCandidate],
        cfg: Dict[str, Any],
        background: bool = False,
        yield_ms: int = 0,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[int, int]:
        base = self._base_dir(cfg)
        proj_root = os.path.join(base, "projects")
        min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
        live_active = _active_claude_session_ids(base)

        cand_paths = [c.raw.get("jsonl_path", "") for c in candidates if c.raw.get("jsonl_path")]
        open_files = find_open_files_for_paths(cand_paths, timeout=2.0)
        if open_files is None:
            print("  SKIP claude cull: lsof failed/timed out (fail-closed).", file=sys.stderr)
            return 0, 0

        ok_cnt = 0
        freed = 0
        for cand in candidates:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            if cand.id in live_active or (cand.root_id and cand.root_id in live_active):
                print(f"  SKIP claude cull({cand.id[:8]}): active session")
                continue

            jp = cand.raw.get("jsonl_path", "")
            sdir = cand.raw.get("session_dir", "")
            now = time.time()
            removed_any = False

            if jp and not os.path.islink(jp) and os.path.isfile(jp):
                try:
                    rel_jp = os.path.relpath(jp, proj_root)
                    safe_jp = safe_join_under(proj_root, rel_jp)
                    if os.path.realpath(safe_jp) in open_files:
                        print(f"  SKIP claude cull({cand.id[:8]}): file open in peer process")
                        continue
                    if now - os.lstat(safe_jp).st_mtime < min_idle_sec:
                        print(f"  SKIP claude cull({cand.id[:8]}): modified before cull")
                        continue
                    if safe_unlink_under(proj_root, rel_jp):
                        removed_any = True
                except (ValueError, OSError) as exc:
                    print(f"  WARN claude remove({cand.id[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
                    continue

            if sdir and not os.path.islink(sdir) and os.path.isdir(sdir):
                try:
                    rel_sd = os.path.relpath(sdir, proj_root)
                    safe_sd = safe_join_under(proj_root, rel_sd)
                    sub_dir_p = os.path.join(safe_sd, "subagents")
                    remaining_subs = list(iter_regular_files_under(sub_dir_p, suffix=".jsonl"))
                    # Verify sdir mtime freshness before dir_fd removal
                    sd_fresh = any(
                        (now - os.lstat(fp).st_mtime < min_idle_sec)
                        for fp in iter_regular_files_under(safe_sd)
                    )
                    if not remaining_subs and not sd_fresh:
                        if safe_rmtree_under(proj_root, rel_sd):
                            removed_any = True
                except (ValueError, OSError) as exc:
                    print(f"  WARN claude rmtree({cand.id[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)

            if removed_any:
                ok_cnt += 1
                freed += cand.size_bytes
            if background and yield_ms > 0:
                time.sleep(yield_ms / 1000.0)
        return ok_cnt, freed
