"""Pluggable secret storage backends for kanzetl.

Architecture:
- Default backend is ``"none"`` (redact-only): detected secrets are scrubbed to
  ``[REDACTED:<LABEL>#<hash8>]`` and verified before Git upload, while ZERO
  secret values are stored on disk or exposed through kanzetl.
- Optional built-in backends can be enabled via ``secrets.backend``:
  - ``none``        : redact-only (default; zero storage, zero agent-rule reliance)
  - ``local_file``  : local chmod-600 JSON vault strictly outside any Git repo
  - ``bitwarden``   : Bitwarden CLI (``bw``) via stdin JSON (write-only by default)
  - ``keychain``    : macOS Keychain (``security -i``) / Linux ``secret-tool`` (write-only by default)
  - ``command``     : universal external CLI/plugin protocol (``kanzetl-secrets/v1`` JSON over stdin/stdout)
  - ``plugin:<id>`` : Python entry-point plugin registered under group ``kanzetl.secret_backends``
"""

from __future__ import annotations

import abc
import json
import math
import os
import re
import stat
import sys
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from .process_safety import atomic_write_text, resolve_trusted_binary, run_bounded_subprocess
from .vault import SecretVault, _is_inside_git_repo, scrub_text

BUILTIN_SECRET_BACKENDS = frozenset({"none", "local_file", "bitwarden", "keychain", "command"})
PLUGIN_BACKEND_RE = re.compile(r"^plugin:[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
# Must start with alphanumeric (prevents leading-dash CLI flag injection in `security` / `secret-tool` / `bw`)
_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SAFE_FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
_EXACT_REF_RE = re.compile(r"^[A-Z0-9_]+#[0-9a-f]{8}$")
_EXACT_HASH_RE = re.compile(r"^[0-9a-f]{8}$")
# macOS `/usr/bin/security -i` uses a fixed 4096-byte fgets() line buffer; keep full command safely below it
_MACOS_SECURITY_MAX_HEX_CHARS = 3500


def normalize_backend_name(cfg: Dict[str, Any]) -> str:
    scfg = cfg.get("secrets")
    if isinstance(scfg, dict):
        raw = str(scfg.get("backend") or "none").strip()
        return raw or "none"
    return "none"


def validate_secret_backend_config(cfg: Dict[str, Any]) -> None:
    """Validate secrets.* config keys strictly (no shell injection, valid backend name, finite timeout)."""
    scfg = cfg.get("secrets")
    if scfg is None:
        return
    if not isinstance(scfg, dict):
        raise ValueError("secrets must be a JSON object")
    bname = normalize_backend_name(cfg)
    if bname not in BUILTIN_SECRET_BACKENDS and not PLUGIN_BACKEND_RE.match(bname):
        raise ValueError(
            f"Invalid secrets.backend {bname!r}; expected one of "
            f"{sorted(BUILTIN_SECRET_BACKENDS)} or 'plugin:<name>'"
        )
    bw = scfg.get("bitwarden")
    if bw is not None:
        if not isinstance(bw, dict):
            raise ValueError("secrets.bitwarden must be a JSON object")
        folder = str(bw.get("folder") or "Kanzetl")
        if not _SAFE_FOLDER_RE.match(folder):
            raise ValueError(f"Invalid secrets.bitwarden.folder: {folder!r}")
    kc = scfg.get("keychain")
    if kc is not None:
        if not isinstance(kc, dict):
            raise ValueError("secrets.keychain must be a JSON object")
        svc = str(kc.get("service") or "kanzetl.secrets")
        if not _SAFE_SERVICE_RE.match(svc):
            raise ValueError(f"Invalid secrets.keychain.service: {svc!r}")
    cmd_cfg = scfg.get("command")
    if cmd_cfg is not None:
        if not isinstance(cmd_cfg, dict):
            raise ValueError("secrets.command must be a JSON object")
        for field in ("store", "list", "lookup"):
            argv = cmd_cfg.get(field) or []
            if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
                raise ValueError(f"secrets.command.{field} must be a list of strings")
            for tok in argv:
                if any(c in tok for c in ("\x00", "\n", "\r")):
                    raise ValueError(f"secrets.command.{field} contains forbidden control characters")
        if bname == "command":
            store_argv = cmd_cfg.get("store") or []
            if not store_argv or not store_argv[0].strip():
                raise ValueError("secrets.command.store must be a non-empty argv list when secrets.backend='command'")
        timeout_s = cmd_cfg.get("timeout_seconds", 30)
        if (
            isinstance(timeout_s, bool)
            or not isinstance(timeout_s, (int, float))
            or not math.isfinite(float(timeout_s))
            or timeout_s < 1
            or timeout_s > 300
        ):
            raise ValueError("secrets.command.timeout_seconds must be a finite number between 1 and 300")


def _assert_safe_ancestor_dirs(path: str) -> None:
    """Walk every ancestor directory of path, rejecting group/world-writable non-sticky dirs and writable symlink parents."""
    uid = os.getuid()
    cur = os.path.dirname(os.path.abspath(path))
    seen: Set[str] = set()
    while cur and cur not in seen:
        seen.add(cur)
        try:
            st = os.lstat(cur)
        except OSError as exc:
            raise RuntimeError(f"Cannot stat ancestor directory {cur!r}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            # Symlinked ancestor (e.g. /var -> /private/var on macOS) is safe ONLY if symlink's parent is non-writable
            p_st = os.stat(os.path.dirname(cur))
            if (p_st.st_mode & 0o022) or p_st.st_uid not in (0, uid):
                raise RuntimeError(f"Refusing secret plugin under writable symlink ancestor: {cur!r}")
        else:
            # Reject group/world-writable dirs unconditionally (even sticky /tmp)
            if (st.st_mode & 0o022) or st.st_uid not in (0, uid):
                raise RuntimeError(f"Refusing secret plugin inside writable or untrusted directory: {cur!r}")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def _resolve_command_argv(argv: List[str]) -> List[str]:
    """Resolve and validate the executable in a configured plugin argv list (never shell=True)."""
    if not argv or not argv[0].strip():
        raise RuntimeError("Secret plugin command argv is empty")
    exe = os.path.expanduser(argv[0].strip())
    uid = os.getuid()
    if os.sep in exe:
        if not os.path.isabs(exe):
            raise RuntimeError(f"Refusing relative secret plugin executable path: {exe!r}")
        _assert_safe_ancestor_dirs(exe)
        real_exe = os.path.realpath(exe)
        _assert_safe_ancestor_dirs(real_exe)
        st = os.stat(real_exe)
        if not stat.S_ISREG(st.st_mode) or not os.access(real_exe, os.X_OK):
            raise RuntimeError(f"Secret plugin executable is not an executable regular file: {real_exe!r}")
        if (st.st_mode & 0o022) or st.st_uid not in (0, uid):
            raise RuntimeError(f"Refusing untrusted or writable secret plugin executable: {real_exe!r}")
        resolved = real_exe
    else:
        found = resolve_trusted_binary(exe)
        if not found:
            raise RuntimeError(f"Trusted executable {exe!r} not found in non-writable PATH directories")
        resolved = found
    return [resolved, *argv[1:]]


def _validate_exact_ref_query(ref_or_hash: str) -> str:
    q = ref_or_hash.strip()
    if q.startswith("[REDACTED:") and q.endswith("]"):
        q = q[len("[REDACTED:") : -1]
    if not (_EXACT_REF_RE.match(q) or _EXACT_HASH_RE.match(q)):
        raise ValueError(
            f"Refusing imprecise secret lookup {ref_or_hash!r}; pass exact LABEL#hash8 or 8-hex hash"
        )
    return q


def _sanitize_meta_text(raw: str, max_len: int = 160) -> str:
    cleaned = scrub_text(str(raw or "")).replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:max_len]


def _ref_matches_query(ref: str, q: str) -> bool:
    if ref == q:
        return True
    if len(q) == 8 and _EXACT_HASH_RE.match(q) and ref.endswith("#" + q):
        return True
    return False


def _find_entrypoint_matches(plugin_id: str) -> List[Any]:
    from importlib import metadata as importlib_metadata

    eps_all = importlib_metadata.entry_points()
    if hasattr(eps_all, "select"):
        return list(eps_all.select(group="kanzetl.secret_backends", name=plugin_id))
    return [ep for ep in eps_all.get("kanzetl.secret_backends", []) if ep.name == plugin_id]


class SecretBackend(abc.ABC):
    """Uniform interface implemented by all built-in and plugin secret backends."""

    name: str = "none"
    stores_secrets: bool = False
    supports_list: bool = True
    supports_lookup: bool = False

    def __init__(self) -> None:
        self.new_count: int = 0
        self.redacted_count: int = 0

    @abc.abstractmethod
    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        """Record scrubbed secret captures. Returns count of newly staged/stored refs."""

    @abc.abstractmethod
    def save(self, force: bool = False) -> None:
        """Flush staged secrets atomically/durably to the configured backend."""

    def list_refs(self) -> List[Dict[str, Any]]:
        """List non-secret reference IDs and metadata (never returns raw values)."""
        return []

    def lookup(self, ref_or_hash: str) -> List[Dict[str, Any]]:
        """Return matching secret records for an exact LABEL#hash8 or 8-hex hash."""
        raise RuntimeError(f"Secret backend {self.name!r} does not allow secret lookup (write-only or disabled).")

    @abc.abstractmethod
    def health_summary(self) -> str:
        """Short non-secret status summary for `kanzetl status`."""


class NullSecretBackend(SecretBackend):
    """Default redact-only backend: scrubs credentials for Git safety and stores NOTHING."""

    name = "none"
    stores_secrets = False
    supports_list = False
    supports_lookup = False

    def __init__(self) -> None:
        super().__init__()
        self._seen_refs: Set[str] = set()

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        # Track opaque LABEL#hash8 count only; secret values are never persisted or retained.
        for item in captured_list:
            ref = str(item.get("ref") or "")
            if ref and ref not in self._seen_refs:
                self._seen_refs.add(ref)
                self.redacted_count += 1
        return 0

    def save(self, force: bool = False) -> None:
        return None

    def health_summary(self) -> str:
        return "backend=none (redact-only; zero secrets stored)"


class LocalFileSecretBackend(SecretBackend):
    """Optional local chmod-600 JSON vault backend wrapping hardened SecretVault."""

    name = "local_file"
    stores_secrets = True
    supports_list = True

    def __init__(self, vault_path: str, *, forbidden_repo_dir: Optional[str] = None, allow_lookup: bool = False) -> None:
        super().__init__()
        self.vault = SecretVault(vault_path, forbidden_repo_dir=forbidden_repo_dir)
        self.supports_lookup = bool(allow_lookup)
        self._seen_refs: Set[str] = set()

    @property
    def vault_path(self) -> str:
        return self.vault.vault_path

    @property
    def entries(self) -> Dict[str, Dict[str, Any]]:
        return self.vault.entries

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        for item in captured_list:
            ref = str(item.get("ref") or "")
            if ref and ref not in self._seen_refs:
                self._seen_refs.add(ref)
                self.redacted_count += 1
        added = self.vault.record(captured_list)
        self.new_count = self.vault.new_count
        return added

    def save(self, force: bool = False) -> None:
        self.vault.save(force=force)
        self.new_count = self.vault.new_count

    def list_refs(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for ref, entry in sorted(self.vault.entries.items()):
            occs = entry.get("occurrences") or []
            sample_title = scrub_text(str(occs[0].get("title", "")))[:45] if occs else ""
            out.append(
                {
                    "ref": ref,
                    "label": str(entry.get("label") or ""),
                    "occurrences": len(occs),
                    "sample_title": sample_title,
                }
            )
        return out

    def lookup(self, ref_or_hash: str) -> List[Dict[str, Any]]:
        if not self.supports_lookup:
            raise RuntimeError(
                "Local vault lookup is disabled (secrets.allow_lookup=false). "
                "Enable explicitly with: kanzetl config set secrets.allow_lookup true --allow-trust-root"
            )
        return self.vault.lookup(ref_or_hash)

    def merge_from_file(self, other_vault_path: str) -> int:
        added = self.vault.merge_from_file(other_vault_path)
        self.new_count = self.vault.new_count
        return added

    def health_summary(self) -> str:
        mode = "read/write" if self.supports_lookup else "write-only"
        if os.path.isfile(self.vault.vault_path):
            fmode = oct(os.stat(self.vault.vault_path).st_mode & 0o777)
            return f"backend=local_file ({len(self.vault.entries)} secrets, {mode}, mode {fmode}, {self.vault.vault_path})"
        return f"backend=local_file (0 secrets, {mode}, {self.vault.vault_path})"


class BitwardenSecretBackend(SecretBackend):
    """Bitwarden CLI (`bw`) backend — write-only by default, passes payloads strictly via stdin."""

    name = "bitwarden"
    stores_secrets = True
    supports_list = True

    def __init__(self, folder_name: str = "Kanzetl", *, allow_lookup: bool = False, timeout: float = 30.0) -> None:
        super().__init__()
        if not _SAFE_FOLDER_RE.match(folder_name):
            raise ValueError(f"Invalid Bitwarden folder name: {folder_name!r}")
        self.folder_name = folder_name
        self.supports_lookup = bool(allow_lookup)
        self.timeout = float(timeout)
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._flushed_refs: Set[str] = set()

    def _bw_bin(self) -> str:
        bw = resolve_trusted_binary("bw")
        if not bw:
            raise RuntimeError("Bitwarden CLI (`bw`) not found in trusted PATH directories")
        return bw

    def _bw_env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env["BITWARDENCLI_NO_COLOR"] = "1"
        return env

    def _parse_bw_json(self, res: Any, label: str) -> Any:
        if res.timed_out or res.returncode != 0:
            raise RuntimeError(f"Bitwarden `{label}` failed (rc={res.returncode})")
        if res.truncated:
            raise RuntimeError(f"Bitwarden `{label}` output exceeded size cap; aborting safely")
        try:
            return json.loads(res.stdout.strip() or "null")
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Bitwarden `{label}` returned invalid JSON") from exc

    def _ensure_unlocked(self, bw: str) -> None:
        res = run_bounded_subprocess([bw, "status"], timeout=self.timeout, env=self._bw_env(), label="bw")
        st = self._parse_bw_json(res, "bw status") or {}
        if not isinstance(st, dict) or st.get("status") != "unlocked":
            status_val = st.get("status", "locked") if isinstance(st, dict) else "unknown"
            raise RuntimeError(
                f"Bitwarden vault is {status_val!r}; unlock via `export BW_SESSION=$(bw unlock --raw)` before syncing"
            )

    def _find_folder_id(self, bw: str) -> str:
        res = run_bounded_subprocess(
            [bw, "list", "folders"],
            timeout=self.timeout,
            max_output_bytes=2 * 1024 * 1024,
            env=self._bw_env(),
            label="bw",
        )
        folders = self._parse_bw_json(res, "bw list folders") or []
        if not isinstance(folders, list):
            raise RuntimeError("Bitwarden `bw list folders` returned non-list payload")
        for f in folders:
            if isinstance(f, dict) and f.get("name") == self.folder_name and f.get("id"):
                return str(f["id"])
        return ""

    def _ensure_folder_id(self, bw: str) -> str:
        fid = self._find_folder_id(bw)
        if fid:
            return fid
        enc = run_bounded_subprocess(
            [bw, "encode"],
            timeout=self.timeout,
            env=self._bw_env(),
            stdin_bytes=json.dumps({"name": self.folder_name}).encode("utf-8"),
            label="bw",
        )
        if enc.timed_out or enc.returncode != 0:
            raise RuntimeError("Bitwarden `bw encode` failed creating folder")
        cr = run_bounded_subprocess(
            [bw, "create", "folder"],
            timeout=self.timeout,
            env=self._bw_env(),
            stdin_bytes=enc.stdout.strip().encode("utf-8"),
            label="bw",
        )
        created = self._parse_bw_json(cr, "bw create folder") or {}
        fid = str(created.get("id") or "") if isinstance(created, dict) else ""
        if not fid:
            raise RuntimeError("Bitwarden folder creation returned no folder ID")
        return fid

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        added = 0
        for item in captured_list:
            ref = str(item.get("ref") or "")
            if not ref or ref in self._flushed_refs:
                continue
            is_new = ref not in self._pending
            if is_new:
                self.redacted_count += 1
                added += 1
            entry = self._pending.setdefault(
                ref,
                {
                    "ref": ref,
                    "label": str(item.get("label") or ""),
                    "value": str(item.get("value") or ""),
                    "titles": [],
                    "sources": [],
                    "conversationIds": [],
                },
            )
            title = _sanitize_meta_text(str(item.get("title") or ""), 120)
            if title and title not in entry["titles"] and len(entry["titles"]) < 10:
                entry["titles"].append(title)
            src = str(item.get("source") or "")
            if src and src not in entry["sources"] and len(entry["sources"]) < 10:
                entry["sources"].append(src[:120])
            cid = str(item.get("conversationId") or "")
            if cid and cid not in entry["conversationIds"] and len(entry["conversationIds"]) < 10:
                entry["conversationIds"].append(cid[:80])
        return added

    def save(self, force: bool = False) -> None:
        if not self._pending:
            return
        bw = self._bw_bin()
        self._ensure_unlocked(bw)
        folder_id = self._ensure_folder_id(bw)

        existing_names: Set[str] = set()
        lst = run_bounded_subprocess(
            [bw, "list", "items", "--folderid", folder_id],
            timeout=self.timeout,
            max_output_bytes=4 * 1024 * 1024,
            env=self._bw_env(),
            label="bw",
        )
        items = self._parse_bw_json(lst, "bw list items") or []
        if isinstance(items, list):
            for it in items:
                if isinstance(it, dict) and isinstance(it.get("name"), str):
                    existing_names.add(it["name"])

        for ref, entry in list(self._pending.items()):
            item_name = f"kanzetl: {ref}"
            if item_name in existing_names:
                self._flushed_refs.add(ref)
                del self._pending[ref]
                continue
            notes_lines = [
                f"Kanzetl Ref: {ref}",
                f"Label: {entry['label']}",
            ]
            if entry["titles"]:
                notes_lines.append("Sessions: " + ", ".join(entry["titles"]))
            if entry["sources"]:
                notes_lines.append("Sources: " + ", ".join(entry["sources"]))
            payload = {
                "type": 2,  # Secure Note
                "folderId": folder_id,
                "name": item_name,
                "notes": "\n".join(notes_lines),
                "secureNote": {"type": 0},
                "fields": [{"name": "secret", "value": entry["value"], "type": 1}],
            }
            enc = run_bounded_subprocess(
                [bw, "encode"],
                timeout=self.timeout,
                env=self._bw_env(),
                stdin_bytes=json.dumps(payload).encode("utf-8"),
                label="bw",
            )
            if enc.timed_out or enc.returncode != 0:
                raise RuntimeError(f"Bitwarden `bw encode` failed for {ref}")
            cr = run_bounded_subprocess(
                [bw, "create", "item"],
                timeout=self.timeout,
                env=self._bw_env(),
                stdin_bytes=enc.stdout.strip().encode("utf-8"),
                label="bw",
            )
            if cr.timed_out or cr.returncode != 0:
                raise RuntimeError(f"Bitwarden `bw create item` failed for {ref}")
            self._flushed_refs.add(ref)
            del self._pending[ref]
            self.new_count += 1

    def list_refs(self) -> List[Dict[str, Any]]:
        bw = self._bw_bin()
        self._ensure_unlocked(bw)
        fid = self._find_folder_id(bw)
        if not fid:
            return []
        lst = run_bounded_subprocess(
            [bw, "list", "items", "--folderid", fid],
            timeout=self.timeout,
            max_output_bytes=4 * 1024 * 1024,
            env=self._bw_env(),
            label="bw",
        )
        items = self._parse_bw_json(lst, "bw list items") or []
        out: List[Dict[str, Any]] = []
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                nm = str(it.get("name") or "")
                if nm.startswith("kanzetl: "):
                    ref = nm[len("kanzetl: ") :]
                    lbl = ref.split("#", 1)[0] if "#" in ref else ""
                    out.append({"ref": ref, "label": lbl, "occurrences": 1, "sample_title": f"folder:{self.folder_name}"})
        return sorted(out, key=lambda r: r["ref"])

    def lookup(self, ref_or_hash: str) -> List[Dict[str, Any]]:
        if not self.supports_lookup:
            raise RuntimeError(
                "Bitwarden backend is write-only by default (retrieve directly from Bitwarden app/browser, "
                "or set secrets.allow_lookup=true)."
            )
        q = _validate_exact_ref_query(ref_or_hash)
        bw = self._bw_bin()
        self._ensure_unlocked(bw)
        fid = self._find_folder_id(bw)
        if not fid:
            return []
        # Scope strictly to configured folder so unrelated personal vault items are never loaded into memory
        lst = run_bounded_subprocess(
            [bw, "list", "items", "--folderid", fid, "--search", q],
            timeout=self.timeout,
            max_output_bytes=4 * 1024 * 1024,
            env=self._bw_env(),
            label="bw",
        )
        items = self._parse_bw_json(lst, "bw list items") or []
        matches: List[Dict[str, Any]] = []
        if isinstance(items, list):
            for it in items:
                if not isinstance(it, dict):
                    continue
                nm = str(it.get("name") or "")
                if not nm.startswith("kanzetl: "):
                    continue
                ref = nm[len("kanzetl: ") :]
                if _ref_matches_query(ref, q):
                    val = ""
                    for fld in it.get("fields") or []:
                        if isinstance(fld, dict) and fld.get("name") == "secret":
                            val = str(fld.get("value") or "")
                            break
                    matches.append({"ref": ref, "label": ref.split("#", 1)[0], "value": val, "occurrences": []})
        return matches

    def health_summary(self) -> str:
        mode = "read/write" if self.supports_lookup else "write-only"
        has_bw = "bw ok" if resolve_trusted_binary("bw") else "bw NOT installed"
        return f"backend=bitwarden (folder={self.folder_name}, {mode}, {has_bw})"


class KeychainSecretBackend(SecretBackend):
    """OS keyring backend (macOS `security -i` / Linux `secret-tool`) — write-only by default."""

    name = "keychain"
    stores_secrets = True
    supports_list = False

    def __init__(self, service: str = "kanzetl.secrets", *, allow_lookup: bool = False, timeout: float = 20.0) -> None:
        super().__init__()
        if not _SAFE_SERVICE_RE.match(service):
            raise ValueError(f"Invalid keychain service name: {service!r}")
        self.service = service
        self.supports_lookup = bool(allow_lookup)
        self.timeout = float(timeout)
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._flushed_refs: Set[str] = set()

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        added = 0
        for item in captured_list:
            ref = str(item.get("ref") or "")
            if not ref or ref in self._flushed_refs:
                continue
            is_new = ref not in self._pending
            if is_new:
                self.redacted_count += 1
                added += 1
            self._pending[ref] = {
                "ref": ref,
                "label": str(item.get("label") or ""),
                "value": str(item.get("value") or ""),
            }
        return added

    def save(self, force: bool = False) -> None:
        if not self._pending:
            return
        if sys.platform == "darwin":
            sec = resolve_trusted_binary("security")
            if not sec:
                raise RuntimeError("macOS `security` tool not found in trusted PATH")
            # Invoke ONE item per `security -i` process so partial failures can NEVER be masked by last-cmd rc=0,
            # pass `-T ""` so `/usr/bin/security` is not auto-trusted on the item ACL, and enforce the 4096-byte
            # fgets line limit explicitly rather than truncating or echoing hex bytes to stderr.
            for ref, entry in list(self._pending.items()):
                if not _EXACT_REF_RE.match(ref):
                    raise ValueError(f"Unsafe keychain ref format: {ref!r}")
                hex_val = str(entry["value"]).encode("utf-8").hex()
                if len(hex_val) > _MACOS_SECURITY_MAX_HEX_CHARS:
                    raise RuntimeError(
                        f"Secret {ref} ({len(entry['value'])} bytes) exceeds macOS `security -i` ~1.7 KB line cap; "
                        f"use 'bitwarden', 'command', or 'local_file' backend for large PEM/JWT secrets"
                    )
                line = (
                    f'add-generic-password -U -T "" -s "{self.service}" -a "{ref}" '
                    f'-l "kanzetl:{ref}" -X "{hex_val}"\n'
                ).encode("utf-8")
                res = run_bounded_subprocess([sec, "-i"], timeout=self.timeout, stdin_bytes=line, label="security")
                err_low = res.stderr.lower()
                if res.timed_out or res.returncode != 0 or "security:" in err_low or "errsec" in err_low:
                    raise RuntimeError(f"macOS Keychain store failed for {ref} (rc={res.returncode})")
                self._flushed_refs.add(ref)
                del self._pending[ref]
                self.new_count += 1
        else:
            st_bin = resolve_trusted_binary("secret-tool")
            if not st_bin:
                raise RuntimeError("Linux `secret-tool` not found in trusted PATH")
            for ref, entry in list(self._pending.items()):
                if not _EXACT_REF_RE.match(ref):
                    raise ValueError(f"Unsafe keychain ref format: {ref!r}")
                res = run_bounded_subprocess(
                    [st_bin, "store", f"--label=kanzetl:{ref}", "--", "service", self.service, "account", ref],
                    timeout=self.timeout,
                    stdin_bytes=str(entry["value"]).encode("utf-8"),
                    label="secret-tool",
                )
                if res.timed_out or res.returncode != 0:
                    raise RuntimeError(f"secret-tool store failed for {ref} (rc={res.returncode})")
                self._flushed_refs.add(ref)
                del self._pending[ref]
                self.new_count += 1

    def lookup(self, ref_or_hash: str) -> List[Dict[str, Any]]:
        if not self.supports_lookup:
            raise RuntimeError(
                "Keychain backend is write-only by default (open Keychain Access / Secret Service directly, "
                "or set secrets.allow_lookup=true)."
            )
        q = _validate_exact_ref_query(ref_or_hash)
        if not _EXACT_REF_RE.match(q):
            raise RuntimeError("Keychain lookup requires the full exact LABEL#hash8 ref.")
        if sys.platform == "darwin":
            sec = resolve_trusted_binary("security")
            if not sec:
                raise RuntimeError("macOS `security` tool not found")
            res = run_bounded_subprocess(
                [sec, "find-generic-password", "-s", self.service, "-a", q, "-w"],
                timeout=self.timeout,
                label="security",
            )
            if res.returncode != 0:
                return []
            raw_val = res.stdout.rstrip("\r\n")
            # macOS `security -w` emits hex when the stored item contains newlines or non-ASCII bytes
            if len(raw_val) >= 2 and len(raw_val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", raw_val):
                try:
                    decoded = bytes.fromhex(raw_val).decode("utf-8")
                    if any(ch in decoded for ch in ("\n", "\r")) or not decoded.isascii():
                        raw_val = decoded
                except (ValueError, UnicodeDecodeError):
                    pass
            return [{"ref": q, "label": q.split("#", 1)[0], "value": raw_val, "occurrences": []}]
        st_bin = resolve_trusted_binary("secret-tool")
        if not st_bin:
            raise RuntimeError("Linux `secret-tool` not found")
        res = run_bounded_subprocess(
            [st_bin, "lookup", "--", "service", self.service, "account", q],
            timeout=self.timeout,
            label="secret-tool",
        )
        if res.returncode != 0:
            return []
        return [{"ref": q, "label": q.split("#", 1)[0], "value": res.stdout.rstrip("\r\n"), "occurrences": []}]

    def health_summary(self) -> str:
        mode = "read/write" if self.supports_lookup else "write-only"
        tool = "security" if sys.platform == "darwin" else "secret-tool"
        avail = f"{tool} ok" if resolve_trusted_binary(tool) else f"{tool} NOT installed"
        return f"backend=keychain (service={self.service}, {mode}, {avail})"


class CommandSecretBackend(SecretBackend):
    """Universal external CLI/plugin backend (`kanzetl-secrets/v1` JSON strictly over stdin/stdout)."""

    name = "command"
    stores_secrets = True

    def __init__(
        self,
        store_argv: List[str],
        *,
        list_argv: Optional[List[str]] = None,
        lookup_argv: Optional[List[str]] = None,
        allow_lookup: bool = False,
        timeout: float = 30.0,
    ) -> None:
        super().__init__()
        if not store_argv:
            raise ValueError("secrets.command.store must be non-empty")
        self.store_argv = list(store_argv)
        self.list_argv = list(list_argv or [])
        self.lookup_argv = list(lookup_argv or [])
        self.supports_list = bool(self.list_argv)
        self.supports_lookup = bool(allow_lookup and self.lookup_argv)
        self.timeout = float(timeout)
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._flushed_refs: Set[str] = set()

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        added = 0
        for item in captured_list:
            ref = str(item.get("ref") or "")
            if not ref or ref in self._flushed_refs:
                continue
            is_new = ref not in self._pending
            if is_new:
                self.redacted_count += 1
                added += 1
            entry = self._pending.setdefault(
                ref,
                {
                    "ref": ref,
                    "label": str(item.get("label") or ""),
                    "value": str(item.get("value") or ""),
                    "occurrences": [],
                },
            )
            if len(entry["occurrences"]) < 20:
                entry["occurrences"].append(
                    {
                        "conversationId": str(item.get("conversationId") or "")[:80],
                        "title": _sanitize_meta_text(str(item.get("title") or ""), 120),
                        "source": str(item.get("source") or "")[:120],
                        "context": _sanitize_meta_text(str(item.get("context") or ""), 160),
                    }
                )
        return added

    def save(self, force: bool = False) -> None:
        if not self._pending:
            return
        cmd = _resolve_command_argv(self.store_argv)
        entries = list(self._pending.values())
        payload = json.dumps({"protocol": "kanzetl-secrets/v1", "action": "store_batch", "entries": entries}).encode("utf-8")
        res = run_bounded_subprocess(cmd, timeout=self.timeout, stdin_bytes=payload, label="secret-plugin")
        if res.timed_out or res.returncode != 0:
            # Never echo raw plugin stderr verbatim — plugins might log bare secret values without prefixes
            why = "timed out" if res.timed_out else f"rc={res.returncode}"
            raise RuntimeError(f"Secret plugin store command failed ({why}; check plugin logs directly)")
        stored = len(entries)
        if res.stdout.strip():
            try:
                parsed = json.loads(res.stdout.strip())
                if isinstance(parsed, dict) and isinstance(parsed.get("stored"), int):
                    stored = max(0, parsed["stored"])
            except json.JSONDecodeError:
                pass
        for e in entries:
            self._flushed_refs.add(e["ref"])
            self._pending.pop(e["ref"], None)
        self.new_count += stored

    def list_refs(self) -> List[Dict[str, Any]]:
        if not self.list_argv:
            raise RuntimeError("External command secret backend has no secrets.command.list configured.")
        cmd = _resolve_command_argv(self.list_argv)
        payload = json.dumps({"protocol": "kanzetl-secrets/v1", "action": "list"}).encode("utf-8")
        res = run_bounded_subprocess(cmd, timeout=self.timeout, stdin_bytes=payload, label="secret-plugin")
        if res.timed_out or res.returncode != 0 or res.truncated:
            raise RuntimeError(f"Secret plugin list command failed (rc={res.returncode})")
        try:
            data = json.loads(res.stdout.strip() or "{}")
        except json.JSONDecodeError as exc:
            raise RuntimeError("Secret plugin list command returned invalid JSON") from exc
        refs = data.get("refs") if isinstance(data, dict) else data
        if not isinstance(refs, list):
            raise RuntimeError("Secret plugin list command must return a JSON list or {'refs': [...]}")
        out: List[Dict[str, Any]] = []
        for item in refs:
            if isinstance(item, dict) and isinstance(item.get("ref"), str):
                out.append(
                    {
                        "ref": item["ref"],
                        "label": str(item.get("label") or ""),
                        "occurrences": int(item.get("occurrences", 1)),
                        "sample_title": _sanitize_meta_text(str(item.get("sample_title") or ""), 45),
                    }
                )
        return out

    def lookup(self, ref_or_hash: str) -> List[Dict[str, Any]]:
        if not self.supports_lookup:
            raise RuntimeError(
                "External command secret backend is write-only (configure secrets.command.lookup and "
                "secrets.allow_lookup=true to enable CLI lookup)."
            )
        q = _validate_exact_ref_query(ref_or_hash)
        cmd = _resolve_command_argv(self.lookup_argv)
        payload = json.dumps({"protocol": "kanzetl-secrets/v1", "action": "lookup", "ref": q}).encode("utf-8")
        res = run_bounded_subprocess(cmd, timeout=self.timeout, stdin_bytes=payload, label="secret-plugin")
        if res.timed_out or res.returncode != 0 or res.truncated:
            return []
        try:
            data = json.loads(res.stdout.strip() or "{}")
        except json.JSONDecodeError:
            return []
        raw_items = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        out: List[Dict[str, Any]] = []
        for item in raw_items:
            if not isinstance(item, dict) or "value" not in item:
                continue
            ref = str(item.get("ref") or (q if len(raw_items) == 1 else ""))
            if not ref or not _ref_matches_query(ref, q):
                continue
            raw_occs = item.get("occurrences") if isinstance(item.get("occurrences"), list) else []
            safe_occs = [
                {
                    "conversationId": str(o.get("conversationId") or "")[:80],
                    "title": _sanitize_meta_text(str(o.get("title") or ""), 120),
                    "source": str(o.get("source") or "")[:120],
                }
                for o in raw_occs
                if isinstance(o, dict)
            ]
            out.append(
                {
                    "ref": ref,
                    "label": str(item.get("label") or (ref.split("#", 1)[0] if "#" in ref else "")),
                    "value": str(item["value"]),
                    "occurrences": safe_occs,
                }
            )
        return out

    def health_summary(self) -> str:
        mode = "read/write" if self.supports_lookup else "write-only"
        exe = os.path.basename(self.store_argv[0]) if self.store_argv else "?"
        return f"backend=command (store={exe}, {mode})"


def _load_entrypoint_plugin(
    plugin_id: str, cfg: Dict[str, Any], repo_dir: Optional[str], *, allow_lookup: bool
) -> SecretBackend:
    """Load an external Python entry-point plugin registered under group `kanzetl.secret_backends`."""
    try:
        matches = _find_entrypoint_matches(plugin_id)
    except Exception as exc:
        raise RuntimeError(f"Failed inspecting entry_points for secret plugin {plugin_id!r}: {exc}") from exc
    if not matches:
        raise RuntimeError(
            f"Secret backend plugin {plugin_id!r} not found in entry_points group 'kanzetl.secret_backends'"
        )
    if len(matches) > 1:
        raise RuntimeError(
            f"Ambiguous secret backend plugin {plugin_id!r}: {len(matches)} entry points registered"
        )
    factory = matches[0].load()
    instance = factory(cfg, repo_dir=repo_dir)
    if not isinstance(instance, SecretBackend):
        raise RuntimeError(f"Secret backend plugin {plugin_id!r} did not return a SecretBackend instance")
    # Enforce global secrets.allow_lookup kill-switch even on third-party plugins
    if not allow_lookup:
        instance.supports_lookup = False
    return instance


def describe_secret_backend(cfg: Dict[str, Any], *, forbidden_repo_dir: Optional[str] = None) -> str:
    """Return non-secret status summary WITHOUT executing third-party entry-point `.load()` code."""
    validate_secret_backend_config(cfg)
    scfg = cfg.get("secrets") or {}
    bname = normalize_backend_name(cfg)
    allow_lookup = bool(scfg.get("allow_lookup", False))
    if bname.startswith("plugin:"):
        pid = bname[len("plugin:") :]
        matches = _find_entrypoint_matches(pid)
        mode = "read/write" if allow_lookup else "write-only"
        if not matches:
            return f"backend={bname} (NOT installed, {mode})"
        if len(matches) > 1:
            return f"backend={bname} (ERROR: {len(matches)} ambiguous entry points)"
        ep = matches[0]
        return f"backend={bname} (entry_point={ep.value}, {mode})"
    return create_secret_backend(cfg, forbidden_repo_dir=forbidden_repo_dir).health_summary()


def create_secret_backend(cfg: Dict[str, Any], *, forbidden_repo_dir: Optional[str] = None) -> SecretBackend:
    """Instantiate the configured secret backend (defaults to `none` / redact-only)."""
    validate_secret_backend_config(cfg)
    scfg = cfg.get("secrets") or {}
    bname = normalize_backend_name(cfg)
    allow_lookup = bool(scfg.get("allow_lookup", False))

    if bname == "none":
        return NullSecretBackend()
    if bname == "local_file":
        return LocalFileSecretBackend(
            cfg["vault_path"],
            forbidden_repo_dir=forbidden_repo_dir,
            allow_lookup=allow_lookup,
        )
    if bname == "bitwarden":
        bw = scfg.get("bitwarden") or {}
        return BitwardenSecretBackend(
            folder_name=str(bw.get("folder") or "Kanzetl"),
            allow_lookup=allow_lookup,
        )
    if bname == "keychain":
        kc = scfg.get("keychain") or {}
        return KeychainSecretBackend(
            service=str(kc.get("service") or "kanzetl.secrets"),
            allow_lookup=allow_lookup,
        )
    if bname == "command":
        cc = scfg.get("command") or {}
        return CommandSecretBackend(
            store_argv=list(cc.get("store") or []),
            list_argv=list(cc.get("list") or []),
            lookup_argv=list(cc.get("lookup") or []),
            allow_lookup=allow_lookup,
            timeout=float(cc.get("timeout_seconds", 30)),
        )
    if bname.startswith("plugin:"):
        return _load_entrypoint_plugin(bname[len("plugin:") :], cfg, forbidden_repo_dir, allow_lookup=allow_lookup)
    raise ValueError(f"Unsupported secrets.backend: {bname!r}")


def export_local_vault_to_bitwarden_json(
    vault_path: str,
    dest_path: str,
    folder_name: str = "Kanzetl Imported",
    *,
    forbidden_repo_dir: Optional[str] = None,
) -> Tuple[int, str]:
    """Export an existing local kanzetl secrets_vault.json into a chmod-600 Bitwarden JSON import file."""
    if not _SAFE_FOLDER_RE.match(folder_name):
        raise ValueError(f"Invalid Bitwarden folder name: {folder_name!r}")
    vault = SecretVault(vault_path, forbidden_repo_dir=forbidden_repo_dir)
    dest = os.path.abspath(os.path.expanduser(dest_path))
    if os.path.islink(dest):
        raise RuntimeError(f"Refusing to overwrite symlinked export destination: {dest}")
    parent_raw = os.path.dirname(dest)
    if os.path.islink(parent_raw):
        raise RuntimeError(f"Refusing symlinked export parent directory: {parent_raw}")

    real_dest = os.path.realpath(dest)
    if forbidden_repo_dir:
        real_repo = os.path.realpath(os.path.abspath(os.path.expanduser(forbidden_repo_dir)))
        if real_dest == real_repo or real_dest.startswith(real_repo + os.sep):
            raise RuntimeError(f"Refusing to export plaintext secrets inside archive repo: {dest}")
    if _is_inside_git_repo(dest) or _is_inside_git_repo(real_dest):
        raise RuntimeError(f"Refusing to export plaintext secrets inside a Git working tree: {dest}")

    # Create missing parent dirs privately without mutating permissions of existing shared dirs like $HOME or /tmp
    if not os.path.exists(parent_raw):
        os.makedirs(parent_raw, mode=0o700, exist_ok=True)
    elif not os.path.isdir(parent_raw):
        raise RuntimeError(f"Export parent path is not a directory: {parent_raw}")

    folder_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"kanzetl:bitwarden-folder:{folder_name}"))
    items: List[Dict[str, Any]] = []
    for ref, entry in sorted(vault.entries.items()):
        occs = entry.get("occurrences") or []
        titles = sorted({scrub_text(str(o.get("title", "")))[:100] for o in occs if isinstance(o, dict) and o.get("title")})
        sources = sorted({str(o.get("source", ""))[:100] for o in occs if isinstance(o, dict) and o.get("source")})
        notes_lines = [
            f"Kanzetl Ref: {ref}",
            f"Label: {entry.get('label', '')}",
            f"Occurrences: {len(occs)}",
        ]
        if titles:
            notes_lines.append("Sessions: " + ", ".join(titles[:5]))
        if sources:
            notes_lines.append("Sources: " + ", ".join(sources[:5]))
        items.append(
            {
                "id": str(uuid.uuid5(uuid.NAMESPACE_URL, f"kanzetl:bitwarden-item:{ref}")),
                "organizationId": None,
                "folderId": folder_id,
                "type": 2,  # Secure Note
                "reprompt": 0,
                "name": f"kanzetl: {ref}",
                "notes": "\n".join(notes_lines),
                "favorite": False,
                "secureNote": {"type": 0},
                "fields": [
                    {
                        "name": "secret",
                        "value": str(entry.get("value") or ""),
                        "type": 1,  # Hidden field
                        "linkedId": None,
                    }
                ],
            }
        )

    export_doc = {
        "encrypted": False,
        "folders": [{"id": folder_id, "name": folder_name}],
        "items": items,
    }
    atomic_write_text(dest, json.dumps(export_doc, indent=2) + "\n", mode=0o600, fsync=True, fsync_dir=True)
    return len(items), dest
