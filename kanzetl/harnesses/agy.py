"""Antigravity (agy) harness adapter for kanzetl (loopback-only IPC, no redirects, dir_fd deletion)."""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import sys
import time
import urllib.parse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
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
    harvest_secrets_from_paths,
    is_automated_prompt,
    iter_bounded_lines,
    iter_regular_files_under,
)

_ACTIVE_WAL_WINDOW_SEC = 120.0
_MAX_RPC_BYTES = 16 * 1024 * 1024  # 16 MiB cap on single ConversationService JSON reply
_MAX_DAEMON_PROBES = 10
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HARVEST_EXTS = (".md", ".txt", ".json", ".env", ".yaml", ".yml", ".pem", ".sh")


def _extract_user_request(content: str) -> str:
    """Linear O(N) extraction of <USER_REQUEST>...</USER_REQUEST> (immune to ReDoS)."""
    if not content:
        return ""
    tag_open = "<USER_REQUEST>"
    tag_close = "</USER_REQUEST>"
    start = content.find(tag_open)
    if start != -1:
        body_start = start + len(tag_open)
        end = content.find(tag_close, body_start)
        if end != -1:
            return content[body_start:end].strip()
    return content.strip()


def _dir_stats(path: str) -> Tuple[int, float]:
    """Single-pass iterative scandir returning (total_bytes, max_mtime), closing every FD and skipping symlinks."""
    if not os.path.isdir(path) or os.path.islink(path):
        return 0, 0.0
    total = 0
    max_mt = 0.0
    try:
        max_mt = os.lstat(path).st_mtime
    except OSError:
        return 0, 0.0

    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        st = e.stat(follow_symlinks=False)
                        if st.st_mtime > max_mt:
                            max_mt = st.st_mtime
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += st.st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total, max_mt


def _dir_size(path: str) -> int:
    return _dir_stats(path)[0]


def _peek_first_user_prompt(transcript_path: str) -> str:
    if not transcript_path or os.path.islink(transcript_path) or not os.path.isfile(transcript_path):
        return ""
    with contextlib.closing(iter_bounded_lines(transcript_path, max_line_bytes=65536)) as lines:
        for idx, line in enumerate(lines):
            if idx >= 30:
                break
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and rec.get("type") == "USER_INPUT":
                content = rec.get("content") or ""
                # Scrub BEFORE truncating so secrets straddling char 200 never leak
                return scrub_then_truncate(_extract_user_request(str(content)), 200)
    return ""


def _collect_brain_files(bp: str, tp: str) -> Tuple[List[Tuple[str, str]], List[str]]:
    arts: List[Tuple[str, str]] = []
    scan_paths: List[str] = [tp] if (tp and not os.path.islink(tp) and os.path.isfile(tp)) else []
    if os.path.isdir(bp) and not os.path.islink(bp):
        try:
            with os.scandir(bp) as it:
                entries = sorted(it, key=lambda x: x.name)
            for e in entries:
                if e.is_symlink() or not e.is_file(follow_symlinks=False):
                    continue
                if e.name.endswith(".md"):
                    arts.append((e.name, e.path))
                if e.name.endswith(_HARVEST_EXTS):
                    scan_paths.append(e.path)
            # Also harvest secrets inside scratch/ before deletion
            scratch_d = os.path.join(bp, "scratch")
            if os.path.isdir(scratch_d) and not os.path.islink(scratch_d):
                for fp in iter_regular_files_under(scratch_d):
                    if fp.endswith(_HARVEST_EXTS):
                        scan_paths.append(fp)
        except OSError:
            pass
    return arts, scan_paths


def _parse_loopback_address(address: str) -> Tuple[str, int]:
    """Strictly validate address as loopback host:port (blocks SSRF, userinfo, path injection)."""
    raw = (address or "").strip()
    if not raw or any(c in raw for c in ("\r", "\n", " ", "\t", "/", "?", "#", "@")):
        raise ValueError(f"Invalid loopback daemon address: {raw!r}")
    parsed = urllib.parse.urlsplit(f"http://{raw}")
    host = (parsed.hostname or "").lower()
    if host not in _LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback ConversationService host: {host!r}")
    port = parsed.port
    if port is None or not (1 <= port <= 65535):
        raise ValueError(f"Invalid ConversationService port in {raw!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ValueError(f"Unexpected URL components in daemon address: {raw!r}")
    return host, port


class _RpcHttpError(RuntimeError):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(f"HTTP {status} {reason}")
        self.code = status


class ConversationClient:
    """Strict loopback-only http.client Connect RPC client (zero redirects, zero proxies, bounded reads)."""

    def __init__(self, address: str, csrf_token: str) -> None:
        host, port = _parse_loopback_address(address)
        if not csrf_token or any(c in csrf_token for c in ("\r", "\n", "\x00")):
            raise ValueError("Invalid CSRF token")
        self.address = f"{host}:{port}"
        self.host = host
        self.port = port
        self.csrf_token = csrf_token

    def _call(self, method: str, body: Dict[str, Any], timeout: float = 15.0) -> Dict[str, Any]:
        eff_timeout = max(1.0, float(timeout))
        payload = json.dumps(body).encode("utf-8")
        conn = http.client.HTTPConnection(self.host, self.port, timeout=eff_timeout)
        try:
            conn.request(
                "POST",
                f"/product.v1.ConversationService/{method}",
                body=payload,
                headers={
                    "Host": f"{self.host}:{self.port}",
                    "Content-Type": "application/json",
                    "Connect-Protocol-Version": "1",
                    "x-antigravity-csrf-token": self.csrf_token,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            # Never follow 30x redirects (prevents CSRF token exfiltration to external Location)
            if resp.status < 200 or resp.status >= 300:
                try:
                    resp.read(4096)
                except OSError:
                    pass
                raise _RpcHttpError(resp.status, resp.reason)
            raw = resp.read(_MAX_RPC_BYTES + 1)
            if len(raw) > _MAX_RPC_BYTES:
                raise RuntimeError(f"ConversationService.{method} response exceeded {_MAX_RPC_BYTES} bytes")
            return json.loads(raw.decode("utf-8"))
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def list_all(self, deadline: Optional[float] = None) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        token = ""
        for _ in range(200):
            timeout = 15.0
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0.5:
                    break
                timeout = min(timeout, rem)
            body: Dict[str, Any] = {"pageSize": 100, "includeArchived": True}
            if token:
                body["pageToken"] = token
            res = self._call("ListConversations", body, timeout=timeout)
            out.extend(res.get("conversations", []))
            token = res.get("nextPageToken", "")
            if not token:
                break
        return out

    def get(self, cid: str, timeout: float = 10.0) -> Optional[Dict[str, Any]]:
        try:
            return self._call("GetConversation", {"conversationId": cid}, timeout=timeout)
        except _RpcHttpError as exc:
            if exc.code != 404:
                print(f"  WARN agy GetConversation({cid[:8]}) HTTP {exc.code}", file=sys.stderr)
            return None
        except Exception as exc:
            print(f"  WARN agy GetConversation({cid[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
            return None

    def delete(self, cid: str, timeout: float = 45.0) -> Tuple[bool, str]:
        try:
            self._call("DeleteConversation", {"conversationId": cid}, timeout=timeout)
            return True, ""
        except Exception as exc:
            return False, scrub_text(str(exc))


def discover_agy_client(base_dir: str) -> ConversationClient:
    daemon_dir = os.path.join(os.path.expanduser(base_dir), "daemon")
    candidates: List[Tuple[str, str]] = []
    env_addr = os.environ.get("ANTIGRAVITY_LS_ADDRESS", "").strip()
    env_csrf = os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "").strip()
    if env_addr and env_csrf:
        try:
            _parse_loopback_address(env_addr)
            candidates.append((env_addr, env_csrf))
        except ValueError as exc:
            print(f"  WARN ignoring unsafe ANTIGRAVITY_LS_ADDRESS: {exc}", file=sys.stderr)

    my_uid = os.getuid()
    if os.path.isdir(daemon_dir) and not os.path.islink(daemon_dir):
        daemon_files: List[Tuple[float, str]] = []
        with os.scandir(daemon_dir) as it:
            for e in it:
                if e.name.endswith(".json") and not e.is_symlink() and e.is_file(follow_symlinks=False):
                    try:
                        st = e.stat(follow_symlinks=False)
                        if st.st_uid == my_uid and (st.st_mode & 0o022) == 0:
                            daemon_files.append((st.st_mtime, e.path))
                    except OSError:
                        continue
        daemon_files.sort(reverse=True)
        for _, path in daemon_files[:_MAX_DAEMON_PROBES]:
            fd = _open_regular_nofollow(path, max_bytes=65536)
            if fd is None:
                continue
            try:
                st_fd = os.fstat(fd)
                if st_fd.st_uid != my_uid or (st_fd.st_mode & 0o022) != 0:
                    os.close(fd)
                    continue
                with os.fdopen(fd, "r", encoding="utf-8") as f:
                    info = json.load(f)
                if not isinstance(info, dict):
                    continue
                pid = int(info.get("pid", 0))
                port = int(info.get("httpPort", 0))
                csrf = str(info.get("csrfToken", ""))
                if pid > 0 and (1 <= port <= 65535) and csrf:
                    try:
                        os.kill(pid, 0)
                        candidates.append((f"127.0.0.1:{port}", csrf))
                    except OSError:
                        continue
            except (OSError, ValueError, json.JSONDecodeError):
                continue

    last_err = "no live daemon candidates found"
    for addr, csrf in candidates:
        try:
            client = ConversationClient(addr, csrf)
            client._call("ListConversations", {"pageSize": 1}, timeout=5.0)
            return client
        except Exception as exc:
            last_err = f"{addr}: {scrub_text(str(exc))}"
    raise RuntimeError(f"Could not reach Antigravity ConversationService ({last_err})")


class AgyAdapter(HarnessAdapter):
    name = "agy"

    def __init__(self) -> None:
        self._client: Optional[ConversationClient] = None
        self._client_base: str = ""

    def _get_client(self, base: str, force_refresh: bool = False) -> ConversationClient:
        if self._client is None or self._client_base != base or force_refresh:
            self._client = discover_agy_client(base)
            self._client_base = base
        return self._client

    def _paths(self, cfg: Dict[str, Any]) -> Tuple[str, str, str, str]:
        hcfg = (cfg.get("harnesses") or {}).get("agy") or {}
        base = os.path.expanduser(hcfg.get("base_dir", "~/.gemini/antigravity-cli"))
        return base, os.path.join(base, "brain"), os.path.join(base, "conversations"), os.path.join(base, "annotations")

    def detect(self, cfg: Dict[str, Any]) -> bool:
        _, brain, conv, _ = self._paths(cfg)
        return os.path.isdir(brain) and os.path.isdir(conv)

    def status_summary(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        base, brain, conv, _ = self._paths(cfg)
        if not os.path.isdir(conv):
            return {"present": False}
        db_cnt = 0
        conv_bytes = 0
        with os.scandir(conv) as it:
            for e in it:
                if e.name.endswith(".db") and not e.is_symlink():
                    try:
                        conv_bytes += e.stat(follow_symlinks=False).st_size
                        db_cnt += 1
                    except OSError:
                        pass
        bdir_cnt = 0
        if os.path.isdir(brain):
            with os.scandir(brain) as it:
                for e in it:
                    if not e.is_symlink() and e.is_dir(follow_symlinks=False):
                        bdir_cnt += 1
        brain_bytes, _ = _dir_stats(brain)
        return {
            "present": True,
            "base_dir": base,
            "sessions_on_disk": db_cnt,
            "brain_dirs": bdir_cnt,
            "total_bytes": conv_bytes + brain_bytes,
            "brain_bytes": brain_bytes,
            "conv_bytes": conv_bytes,
        }

    def _find_active_wal_peers(self, conv_dir: str, cur_id: str, now: float) -> List[str]:
        peers: List[str] = []
        if os.path.isdir(conv_dir):
            try:
                with os.scandir(conv_dir) as it:
                    for e in it:
                        if e.name.endswith(".db-wal") and not e.is_symlink():
                            cid = e.name[:-7]
                            if cid == cur_id:
                                continue
                            try:
                                if now - e.stat(follow_symlinks=False).st_mtime < _ACTIVE_WAL_WINDOW_SEC:
                                    peers.append(cid[:8])
                            except OSError:
                                pass
            except OSError:
                pass
        return peers

    def _find_active_peers(
        self,
        listed: List[Dict[str, Any]],
        conv_dir: str,
        cur_id: str,
        now: float,
    ) -> List[str]:
        peers: List[str] = []
        for cobj in listed:
            cid = str(cobj.get("id") or "")
            if not cid or cid == cur_id:
                continue
            run_st = str((cobj.get("state") or {}).get("runState") or "")
            if run_st not in ("", "RUN_STATE_IDLE"):
                peers.append(cid[:8])
        if not peers:
            peers = self._find_active_wal_peers(conv_dir, cur_id, now)
        return peers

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
        base, brain_dir, conv_dir, _ = self._paths(cfg)
        hcfg = (cfg.get("harnesses") or {}).get("agy") or {}
        client = self._get_client(base)

        listed = client.list_all(deadline=deadline)
        cur_id = os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "").strip()

        if background:
            active_peers = self._find_active_peers(listed, conv_dir, cur_id, now)
            if active_peers:
                return [], [], {
                    "deferred": True,
                    "defer_reason": f"active peer session(s): {', '.join(active_peers[:4])}",
                }

        # Validate every API-returned ID strictly as a single safe path segment before trusting it
        listed_by_id: Dict[str, Dict[str, Any]] = {}
        for c in listed:
            cid = str(c.get("id") or "")
            try:
                safe_join_under(brain_dir, cid, single_segment=True)
            except ValueError:
                print(f"  WARN skipping unsafe API conversation ID: {cid!r}", file=sys.stderr)
                continue
            listed_by_id[cid] = c
        listed_ids = set(listed_by_id.keys())

        conv_db_ids: Set[str] = set()
        conv_sizes: Dict[str, int] = defaultdict(int)
        conv_mtimes: Dict[str, float] = defaultdict(float)
        wal_locked: Set[str] = set()
        pb_dupes: List[Tuple[str, str, int]] = []

        if os.path.isdir(conv_dir):
            with os.scandir(conv_dir) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if e.name.endswith(".db"):
                        cid = e.name[:-3]
                        conv_db_ids.add(cid)
                        conv_sizes[cid] += st.st_size
                        conv_mtimes[cid] = max(conv_mtimes[cid], st.st_mtime)
                    elif e.name.endswith(".db-wal") or e.name.endswith(".db-shm"):
                        wal_locked.add(e.name[:-7])
                    elif e.name.endswith(".pb"):
                        pb_dupes.append((e.name[:-3], e.path, st.st_size))

        eff_active = set(active_ids) | wal_locked
        if cur_id:
            eff_active.add(cur_id)

        ret_human, ret_sub, ret_auto, min_idle_sec = effective_retention_seconds(cfg, low_disk=low_disk)
        min_top_thresh = min(ret_human, ret_auto)
        auto_prefixes = tuple(cfg.get("automated_prefixes") or [])
        prot_cfg = cfg.get("protection") or {}
        prot_ids = set(prot_cfg.get("protected_ids") or [])
        prot_id_prefixes = tuple(str(p) for p in (prot_cfg.get("protected_id_prefixes") or []) if p)
        protect_pins = bool(prot_cfg.get("protect_pinned_and_starred", True))
        bg_max_sess = int((cfg.get("schedule") or {}).get("background_max_sessions", 40))

        unlisted_ids = [
            cid
            for cid in (conv_db_ids - listed_ids)
            if cid not in eff_active
            and not (prot_id_prefixes and cid.startswith(prot_id_prefixes))
            and cid not in prot_ids
            and (now - conv_mtimes.get(cid, 0.0) >= min_idle_sec)
        ]
        if low_disk:
            unlisted_ids.sort(key=lambda c: (-conv_sizes.get(c, 0), conv_mtimes.get(c, 0.0)))
        else:
            unlisted_ids.sort(key=lambda c: conv_mtimes.get(c, 0.0))
        if background:
            unlisted_ids = unlisted_ids[: max(bg_max_sess * 3, 120)]

        unlisted_by_id: Dict[str, Dict[str, Any]] = {}
        if unlisted_ids:
            workers = 2 if background else 4
            consecutive_failures = 0
            ex = ThreadPoolExecutor(max_workers=workers)
            try:
                for batch_i in range(0, len(unlisted_ids), workers * 4):
                    if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                        break
                    chunk = unlisted_ids[batch_i : batch_i + workers * 4]
                    rpc_timeout = 10.0
                    if deadline is not None:
                        rpc_timeout = min(rpc_timeout, max(1.0, deadline - time.monotonic()))
                    futs = [(cid, ex.submit(client.get, cid, rpc_timeout)) for cid in chunk]
                    for cid, fut in futs:
                        if deadline is not None and time.monotonic() >= deadline:
                            break
                        res = fut.result()
                        if res:
                            consecutive_failures = 0
                            unlisted_by_id[cid] = {
                                "metadata": res.get("metadata") or {},
                                "annotations": res.get("annotations") or {},
                                "state": res.get("state") or {},
                            }
                        else:
                            consecutive_failures += 1
                            if consecutive_failures >= 5:
                                print("  WARN agy GetConversation circuit breaker tripped (5 consecutive failures).", file=sys.stderr)
                                break
                    if consecutive_failures >= 5:
                        break
            finally:
                try:
                    ex.shutdown(wait=False, cancel_futures=True)
                except TypeError:
                    ex.shutdown(wait=False)

        linked_brain: Set[str] = set()
        if os.path.isdir(brain_dir):
            with os.scandir(brain_dir) as it:
                for e in it:
                    if e.is_symlink():
                        try:
                            tgt = os.path.basename(os.readlink(e.path).rstrip("/"))
                            if e.name in conv_db_ids or tgt in conv_db_ids:
                                linked_brain.add(e.name)
                                linked_brain.add(tgt)
                        except OSError:
                            pass

        eligible: List[SessionCandidate] = []
        protected_humans: List[Tuple[str, str, str]] = []
        orphan_subagents: List[Dict[str, Any]] = []
        orphan_brain_dirs: List[str] = []

        # 1. Listed top-level sessions
        for cid, cobj in listed_by_id.items():
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            ann = cobj.get("annotations") or {}
            st = cobj.get("state") or {}
            meta_api = cobj.get("metadata") or {}
            title = (ann.get("title") or st.get("summary") or "").strip()
            run_st = st.get("runState", "")
            conv_mt = conv_mtimes.get(cid, 0.0)

            is_active = (run_st not in ("", "RUN_STATE_IDLE")) or (cid in eff_active)
            is_pinned = bool(ann.get("pinned"))
            is_starred = bool(ann.get("starred"))

            pre_cand = SessionCandidate(
                harness="agy",
                id=cid,
                category="human",
                title=title or "(untitled)",
                summary=(st.get("summary") or "").strip(),
                cwd="",
                create_time=meta_api.get("createTime") or "",
                update_time=st.get("updateTime") or "",
                mtime=conv_mt,
                size_bytes=conv_sizes.get(cid, 0),
                is_active=is_active,
                is_pinned=is_pinned,
                is_starred=is_starred,
            )
            pre_prot, pre_reason = check_protection(pre_cand, cfg, eff_active, now)
            if pre_prot:
                protected_humans.append((cid, pre_reason, scrub_then_truncate(title or "(untitled)", 55)))
                continue
            if conv_mt > 0.0 and (now - conv_mt < min_top_thresh):
                continue

            bp = safe_join_under(brain_dir, cid, single_segment=True)
            tp = os.path.join(bp, ".system_generated", "logs", "transcript.jsonl")
            b_size, b_mtime = _dir_stats(bp)
            mt = max(conv_mt, b_mtime)
            if now - mt < min_idle_sec:
                protected_humans.append((cid, "recently_modified", scrub_then_truncate(title or "(untitled)", 55)))
                continue
            if now - mt < min_top_thresh:
                continue

            arts, scan_paths = _collect_brain_files(bp, tp)
            first_u = _peek_first_user_prompt(tp)
            is_auto = (not arts) and is_automated_prompt(title, first_u, auto_prefixes)
            cat = "automated" if is_auto else "human"
            thresh = ret_auto if is_auto else ret_human
            if now - mt < thresh:
                continue

            cand = SessionCandidate(
                harness="agy",
                id=cid,
                category=cat,
                title=title or "(untitled)",
                summary=(st.get("summary") or "").strip(),
                cwd="",
                create_time=meta_api.get("createTime") or "",
                update_time=st.get("updateTime") or datetime.fromtimestamp(mt, timezone.utc).isoformat(),
                mtime=mt,
                size_bytes=b_size + conv_sizes.get(cid, 0),
                tags=list(set((meta_api.get("tags") or []) + (ann.get("tags") or []))),
                is_active=is_active,
                is_pinned=is_pinned,
                is_starred=is_starred,
                first_prompt_hint=first_u,
                artifact_paths=arts,
                secret_scan_paths=scan_paths,
                raw={"brain_path": bp, "transcript_path": tp},
            )
            eligible.append(cand)

        # 2. Unlisted subagent/workflow children
        for cid, cobj in unlisted_by_id.items():
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            try:
                bp = safe_join_under(brain_dir, cid, single_segment=True)
            except ValueError:
                continue
            meta_api = cobj.get("metadata") or {}
            ann = cobj.get("annotations") or {}
            st = cobj.get("state") or {}
            eff_root = meta_api.get("rootConversationId") or meta_api.get("parentConversationId") or ""
            run_st = st.get("runState", "")
            is_active = (run_st not in ("", "RUN_STATE_IDLE")) or (cid in eff_active)
            sub_title = (ann.get("title") or st.get("summary") or "").strip()

            root_obj = listed_by_id.get(eff_root) or unlisted_by_id.get(eff_root) or {}
            root_ann = root_obj.get("annotations") or {}
            root_st = root_obj.get("state") or {}
            root_title = (root_ann.get("title") or root_st.get("summary") or "").strip()

            tp = os.path.join(bp, ".system_generated", "logs", "transcript.jsonl")
            b_size, b_mtime = _dir_stats(bp)
            mt = max(conv_mtimes.get(cid, 0.0), b_mtime)
            arts, scan_paths = _collect_brain_files(bp, tp)

            cand = SessionCandidate(
                harness="agy",
                id=cid,
                category="subagent",
                title=sub_title,
                summary=(st.get("summary") or "").strip(),
                cwd="",
                create_time=meta_api.get("createTime") or "",
                update_time=st.get("updateTime") or datetime.fromtimestamp(mt, timezone.utc).isoformat(),
                mtime=mt,
                size_bytes=b_size + conv_sizes.get(cid, 0),
                root_id=eff_root,
                root_title=root_title,
                is_active=is_active,
                is_pinned=bool(ann.get("pinned") or (protect_pins and root_ann.get("pinned"))),
                is_starred=bool(ann.get("starred") or (protect_pins and root_ann.get("starred"))),
                artifact_paths=arts,
                secret_scan_paths=scan_paths,
                raw={"brain_path": bp, "transcript_path": tp},
            )
            prot, _ = check_protection(cand, cfg, eff_active, now)
            if prot:
                continue

            if eff_root and eff_root not in conv_db_ids and eff_root not in listed_ids:
                if hcfg.get("clean_orphans", True) and now - mt >= min_idle_sec:
                    orphan_subagents.append(
                        {
                            "id": cid,
                            "size_bytes": cand.size_bytes,
                            "title": sub_title or cid[:8],
                            "scan_paths": scan_paths,
                        }
                    )
                continue

            if now - mt < ret_sub:
                continue
            eligible.append(cand)

        # 3. Dead orphan brain dirs & legacy .pb dupes
        if hcfg.get("clean_orphans", True) and os.path.isdir(brain_dir):
            with os.scandir(brain_dir) as it:
                for e in it:
                    if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                        break
                    if e.is_symlink() or not e.is_dir(follow_symlinks=False):
                        continue
                    cid = e.name
                    if (
                        (prot_id_prefixes and cid.startswith(prot_id_prefixes))
                        or cid in eff_active
                        or cid in conv_db_ids
                        or cid in listed_ids
                        or cid in linked_brain
                        or cid in prot_ids
                    ):
                        continue
                    _, b_mt = _dir_stats(e.path)
                    if now - b_mt >= min_idle_sec:
                        orphan_brain_dirs.append(cid)

        real_pb_dupes = (
            [(cid, p, sz) for cid, p, sz in pb_dupes if cid in conv_db_ids]
            if hcfg.get("clean_legacy_pb_duplicates", True)
            else []
        )

        extras = {
            "orphan_brain_dirs": orphan_brain_dirs,
            "orphan_subagents": orphan_subagents,
            "pb_dupes": real_pb_dupes,
        }
        return eligible, protected_humans, extras

    def iter_human_turns(self, cand: SessionCandidate) -> Iterator[Dict[str, Any]]:
        tp = cand.raw.get("transcript_path", "")
        if not tp or os.path.islink(tp) or not os.path.isfile(tp):
            return
        for raw_line in iter_bounded_lines(tp):
            raw_line = raw_line.strip()
            if not raw_line:
                continue
            try:
                rec = json.loads(raw_line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict):
                continue
            rtype = rec.get("type", "")
            ts = rec.get("created_at") or ""
            if rtype == "USER_INPUT":
                content = str(rec.get("content") or "")
                text = _extract_user_request(content)
                if text:
                    yield {"role": "user", "ts": ts, "text": text}
            elif rtype == "PLANNER_RESPONSE":
                content = str(rec.get("content") or "").strip()
                tcs = rec.get("tool_calls") or []
                tools = [
                    str(tc.get("name") or tc.get("tool") or "tool")
                    if isinstance(tc, dict)
                    else str(tc)[:40]
                    for tc in tcs
                ]
                if content or tools:
                    yield {
                        "role": "assistant",
                        "ts": ts,
                        "model": rec.get("model") or "",
                        "text": content,
                        "tools": tools,
                    }
            elif rtype == "ERROR_MESSAGE":
                err = str(rec.get("content") or "").strip()
                if err:
                    yield {"role": "error", "ts": ts, "text": err}

    def extract_human(self, cand: SessionCandidate) -> ExtractedDialogue:
        return ExtractedDialogue(turns=list(self.iter_human_turns(cand)), artifact_paths=cand.artifact_paths)

    def extract_subagent(
        self,
        cand: SessionCandidate,
        cfg: Dict[str, Any],
        vault: Optional[SecretVault] = None,
    ) -> Optional[ExtractedSubagent]:
        scfg = cfg.get("subagent") or {}
        ignore_prefixes = tuple(scfg.get("ignore_prefixes") or [])
        min_chars = int(scfg.get("min_final_chars", 600))
        if any((cand.title or cand.summary).startswith(p) for p in ignore_prefixes):
            return None

        tp = cand.raw.get("transcript_path", "")
        first_prompt = ""
        final_response = ""
        final_sent = ""
        final_ts = ""
        if tp and not os.path.islink(tp) and os.path.isfile(tp):
            for raw_line in iter_bounded_lines(tp):
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    rec = json.loads(raw_line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(rec, dict):
                    continue
                rtype = rec.get("type", "")
                ts = str(rec.get("created_at") or "")[:19].replace("T", " ")
                if rtype == "USER_INPUT" and not first_prompt:
                    first_prompt = _extract_user_request(str(rec.get("content") or ""))
                    if any(first_prompt.startswith(p) for p in ignore_prefixes):
                        return None
                elif rtype == "PLANNER_RESPONSE":
                    content = str(rec.get("content") or "").strip()
                    if content:
                        final_response = content
                        final_ts = ts
                    for tc in rec.get("tool_calls") or []:
                        if isinstance(tc, dict) and tc.get("name") == "send_message":
                            args_obj = tc.get("args") or {}
                            raw_msg = args_obj.get("Message") or args_obj.get("message") or ""
                            if isinstance(raw_msg, str) and raw_msg:
                                if raw_msg.startswith('"') and raw_msg.endswith('"'):
                                    try:
                                        raw_msg = json.loads(raw_msg)
                                    except json.JSONDecodeError:
                                        raw_msg = raw_msg[1:-1]
                                raw_msg = str(raw_msg).strip()
                                if raw_msg:
                                    final_sent = raw_msg
                                    final_ts = ts

        deliverable = final_sent if len(final_sent) >= len(final_response) else final_response
        if any(deliverable.startswith(p) for p in ignore_prefixes):
            deliverable = ""
        if not cand.artifact_paths and len(deliverable) < min_chars:
            return None

        vmeta = {"harness": "agy", "conversationId": cand.id, "title": cand.root_title[:100], "source": "subagent_deliverable"}
        # Always scrub FULL text BEFORE truncating (protects secrets straddling slice boundaries!)
        s_brief = scrub_then_truncate(first_prompt, 500, vault=vault, context_meta=vmeta)
        s_deliv = scrub_then_truncate(deliverable, 65536, vault=vault, context_meta=vmeta)

        return ExtractedSubagent(
            id=cand.id,
            root_id=cand.root_id,
            root_title=cand.root_title,
            task_brief=s_brief,
            deliverable=s_deliv,
            ts=final_ts,
            mtime=cand.mtime,
            artifact_paths=cand.artifact_paths,
        )

    def _is_still_safe_to_cull(
        self,
        cid: str,
        client: ConversationClient,
        brain_dir: str,
        conv_dir: str,
        min_idle_sec: float,
        protect_pins: bool,
    ) -> Tuple[bool, str]:
        now = time.time()
        for suf in (".db-wal", ".db-shm"):
            if os.path.exists(os.path.join(conv_dir, cid + suf)):
                return False, "wal_active"
        db_p = os.path.join(conv_dir, cid + ".db")
        try:
            if os.path.exists(db_p) and (now - os.lstat(db_p).st_mtime < min_idle_sec):
                return False, "db_modified"
        except OSError:
            pass
        bp = os.path.join(brain_dir, cid)
        if os.path.isdir(bp) and not os.path.islink(bp):
            _, b_mt = _dir_stats(bp)
            if now - b_mt < min_idle_sec:
                return False, "brain_modified"
        live = client.get(cid)
        if live:
            st = live.get("state") or {}
            ann = live.get("annotations") or {}
            if st.get("runState", "") not in ("", "RUN_STATE_IDLE"):
                return False, f"runState={st.get('runState')}"
            if protect_pins and (ann.get("pinned") or ann.get("starred")):
                return False, "newly_pinned_or_starred"
        return True, ""

    def cull_sessions(
        self,
        candidates: List[SessionCandidate],
        cfg: Dict[str, Any],
        background: bool = False,
        yield_ms: int = 0,
        deadline: Optional[float] = None,
        should_stop: Optional[Callable[[], Optional[str]]] = None,
    ) -> Tuple[int, int]:
        base, brain_dir, conv_dir, ann_dir = self._paths(cfg)
        client = self._get_client(base)
        min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
        protect_pins = bool((cfg.get("protection") or {}).get("protect_pinned_and_starred", True))
        cur_id = os.environ.get("ANTIGRAVITY_CONVERSATION_ID", "").strip()

        ok_cnt = 0
        freed = 0
        for i, cand in enumerate(candidates, 1):
            if should_stop and should_stop():
                break
            if deadline is not None and time.monotonic() >= deadline:
                break

            if background and i > 1:
                if (i - 1) % 10 == 0:
                    wal_peers = self._find_active_wal_peers(conv_dir, cur_id, time.time())
                    if wal_peers:
                        print(f"  PAUSE agy background cull: active peer WAL ({', '.join(wal_peers[:3])})")
                        break
                if (i - 1) % 40 == 0:
                    try:
                        peers = self._find_active_peers(client.list_all(deadline=deadline), conv_dir, cur_id, time.time())
                        if peers:
                            print(f"  PAUSE agy background cull: peer session(s) became active ({', '.join(peers[:3])})")
                            break
                    except Exception:
                        pass

            try:
                safe_join_under(brain_dir, cand.id, single_segment=True)
                safe_join_under(ann_dir, cand.id + ".pbtxt", single_segment=True)
            except ValueError as exc:
                print(f"  SKIP agy unsafe path for {cand.id!r}: {exc}", file=sys.stderr)
                continue

            safe, why = self._is_still_safe_to_cull(cand.id, client, brain_dir, conv_dir, min_idle_sec, protect_pins)
            if not safe:
                print(f"  SKIP agy cull({cand.id[:8]}): {why}")
                continue

            rpc_to = 45.0
            if deadline is not None:
                rpc_to = min(rpc_to, max(2.0, deadline - time.monotonic()))
            ok, err = client.delete(cand.id, timeout=rpc_to)
            if not ok and "404" in err:
                ok, err = True, ""
            elif not ok:
                time.sleep(0.5)
                try:
                    client = self._get_client(base, force_refresh=True)
                except Exception:
                    pass
                ok, err = client.delete(cand.id, timeout=rpc_to)
                if not ok and "404" in err:
                    ok, err = True, ""
            if ok:
                ok_cnt += 1
                freed += cand.size_bytes
                # TOCTOU-safe dir_fd deletion anchored under brain_dir and ann_dir
                try:
                    safe_rmtree_under(brain_dir, cand.id)
                except (ValueError, OSError) as exc:
                    print(f"  WARN agy rmtree({cand.id[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
                try:
                    safe_unlink_under(ann_dir, cand.id + ".pbtxt")
                except (ValueError, OSError) as exc:
                    print(f"  WARN agy unlink annotation({cand.id[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
            else:
                print(f"  WARN agy DeleteConversation({cand.id[:8]}) failed: {scrub_text(err)}", file=sys.stderr)

            if background and yield_ms > 0:
                time.sleep(yield_ms / 1000.0)
            if i % 100 == 0:
                print(f"    ...agy deleted {ok_cnt}/{i} of {len(candidates)}")
        return ok_cnt, freed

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
        """Persist harvested secrets to vault BEFORE dir_fd deleting every orphan dir or subagent."""
        base, brain_dir, conv_dir, _ = self._paths(cfg)
        min_idle_sec = max(3600.0, float((cfg.get("schedule") or {}).get("min_idle_hours", 24)) * 3600.0)
        protect_pins = bool((cfg.get("protection") or {}).get("protect_pinned_and_starred", True))
        freed = 0

        for cid, p, sz in extra_info.get("pb_dupes") or []:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            pb_name = os.path.basename(p)
            if not os.path.isfile(os.path.join(conv_dir, cid + ".db")):
                continue
            try:
                if safe_unlink_under(conv_dir, pb_name):
                    freed += sz
            except (ValueError, OSError) as exc:
                print(f"  WARN agy remove({pb_name}) failed: {scrub_text(str(exc))}", file=sys.stderr)

        for cid in extra_info.get("orphan_brain_dirs") or []:
            if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                break
            try:
                bp = safe_join_under(brain_dir, cid, single_segment=True)
            except ValueError:
                continue
            if os.path.exists(os.path.join(conv_dir, cid + ".db")):
                continue
            if os.path.isdir(bp) and not os.path.islink(bp):
                b_size, b_mt = _dir_stats(bp)
                if time.time() - b_mt < min_idle_sec:
                    continue
                if vault:
                    tp = os.path.join(bp, ".system_generated", "logs", "transcript.jsonl")
                    _, scan_paths = _collect_brain_files(bp, tp)
                    added = harvest_secrets_from_paths(scan_paths, "agy", cid, f"orphan:{cid[:8]}", vault, should_stop=should_stop)
                    if added > 0:
                        vault.save()
                if should_stop and should_stop():
                    break
                # Re-verify freshness right before dir_fd deletion
                _, b_mt2 = _dir_stats(bp)
                if time.time() - b_mt2 < min_idle_sec:
                    continue
                try:
                    if safe_rmtree_under(brain_dir, cid):
                        freed += b_size
                except (ValueError, OSError) as exc:
                    print(f"  WARN agy orphan rmtree({cid[:8]}) failed: {scrub_text(str(exc))}", file=sys.stderr)
                if background and yield_ms > 0:
                    time.sleep(yield_ms / 1000.0)

        orphan_subs = extra_info.get("orphan_subagents") or []
        if orphan_subs:
            client = self._get_client(base)
            for item in orphan_subs:
                if (should_stop and should_stop()) or (deadline is not None and time.monotonic() >= deadline):
                    break
                if isinstance(item, dict):
                    cid = item["id"]
                    sz = int(item.get("size_bytes", 0))
                    title = str(item.get("title") or cid[:8])
                    scan_paths = list(item.get("scan_paths") or [])
                else:
                    cid, sz = item
                    title = cid[:8]
                    scan_paths = []
                try:
                    safe_join_under(brain_dir, cid, single_segment=True)
                except ValueError:
                    continue
                safe, why = self._is_still_safe_to_cull(cid, client, brain_dir, conv_dir, min_idle_sec, protect_pins)
                if not safe:
                    print(f"  SKIP agy orphan subagent({cid[:8]}): {why}")
                    continue
                if vault and scan_paths:
                    added = harvest_secrets_from_paths(scan_paths, "agy", cid, title, vault, should_stop=should_stop)
                    if added > 0:
                        vault.save()
                if should_stop and should_stop():
                    break
                rpc_to = 45.0
                if deadline is not None:
                    rpc_to = min(rpc_to, max(2.0, deadline - time.monotonic()))
                ok, err = client.delete(cid, timeout=rpc_to)
                if not ok and "404" in err:
                    ok = True
                if ok:
                    try:
                        safe_rmtree_under(brain_dir, cid)
                    except (ValueError, OSError):
                        pass
                    freed += sz
                else:
                    print(f"  WARN agy orphan DeleteConversation({cid[:8]}) failed: {scrub_text(err)}", file=sys.stderr)
                if background and yield_ms > 0:
                    time.sleep(yield_ms / 1000.0)

        return freed
