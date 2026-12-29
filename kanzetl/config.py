"""Configuration loader, schema defaults, security invariants, safety floors, and locked atomic mutations."""

from __future__ import annotations

import copy
import fcntl
import json
import math
import os
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlsplit

from .process_safety import atomic_write_text, bounded_flock, ensure_private_dir

DEFAULT_CONFIG_DIR = os.path.expanduser("~/.config/kanzetl")
DEFAULT_CONFIG_PATH = os.path.join(DEFAULT_CONFIG_DIR, "config.json")
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_SCP_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+@[A-Za-z0-9][A-Za-z0-9._-]{0,252}:[A-Za-z0-9._/@~-]{1,256}$")
_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_WELL_KNOWN_WEB_HOSTS = frozenset({"github.com", "gitlab.com", "codeberg.org", "bitbucket.org", "git.sr.ht"})

# Trust-root config keys cannot be silently pivoted via `kanzetl config set` without --allow-trust-root
TRUST_ROOT_KEYS = frozenset(
    {
        "archive.remote_url",
        "archive.branch",
        "archive.github_repo",
        "archive.local_repo",
        "archive.pointer_file",
        "vault_path",
        "state_dir",
        "secrets.backend",
        "secrets.allow_lookup",
        "secrets.bitwarden.folder",
        "secrets.keychain.service",
        "secrets.command.store",
        "secrets.command.list",
        "secrets.command.lookup",
        "harnesses.agy.base_dir",
        "harnesses.claude.base_dir",
        "harnesses.codex.base_dir",
    }
)

DEFAULT_CONFIG: Dict[str, Any] = {
    "enabled": True,
    "archive": {
        "remote_url": "",
        "branch": "main",
        "github_repo": "",
        "local_repo": "~/.local/share/kanzetl/archive-repo",
        "pointer_file": "~/.config/kanzetl/ARCHIVE_POINTER.md",
        "push_batch_max_mb": 25,
    },
    "state_dir": "~/.config/kanzetl/state",
    "vault_path": "~/.config/kanzetl/vault/secrets_vault.json",
    "secrets": {
        "backend": "none",
        "allow_lookup": False,
        "bitwarden": {
            "folder": "Kanzetl",
        },
        "keychain": {
            "service": "kanzetl.secrets",
        },
        "command": {
            "store": [],
            "list": [],
            "lookup": [],
            "timeout_seconds": 30,
        },
    },
    "schedule": {
        "run_interval_hours": 24,
        "failure_backoff_minutes": 60,
        "min_idle_hours": 24,
        "background_max_seconds": 90,
        "background_max_sessions": 40,
        "background_yield_ms": 50,
    },
    "disk_pressure": {
        "enabled": True,
        "low_disk_free_gb": 15.0,
        "low_disk_free_pct": 10.0,
        "min_free_mb_for_git": 1024,
        "min_free_mb_for_vault": 64,
        "min_free_inodes": 5000,
        "backoff_minutes": 60,
        "low_space_retention_days": {
            "human": 3,
            "subagent": 2,
            "automated": 1,
        },
    },
    "resources": {
        "soft_rss_mb": 256,
        "hard_rss_mb": 384,
        "max_load_ratio": 1.25,
        "min_memory_avail_pct": 20,
        "defer_on_memory_warn": True,
        "defer_on_thermal_heavy": True,
    },
    "retention_days": {
        "human": 7,
        "subagent": 7,
        "automated": 3,
    },
    "subagent": {
        "mode": "resources_only",
        "min_final_chars": 600,
        "ignore_prefixes": [
            "Read reference image(s)",
            "Could not generate",
            "Reported quota error",
        ],
    },
    "harnesses": {
        "agy": {
            "enabled": False,
            "base_dir": "~/.gemini/antigravity-cli",
            "clean_orphans": True,
            "clean_legacy_pb_duplicates": True,
        },
        "claude": {
            "enabled": False,
            "base_dir": "~/.claude",
        },
        "codex": {
            "enabled": False,
            "base_dir": "~/.codex",
        },
    },
    "protection": {
        "protect_pinned_and_starred": True,
        "protected_ids": [],
        "protected_id_prefixes": [],
        "protected_title_patterns": [],
    },
    "automated_prefixes": [
        "Call read_file",
        "Work ONLY inside",
        "You are an adversarial",
    ],
    "project_roots": [
        "~/dev",
    ],
}

# Safety floors prevent accidental misconfiguration from wiping active sessions or thrashing CPU/disk.
NUMERIC_FLOORS: Dict[str, float] = {
    "archive.push_batch_max_mb": 1,
    "schedule.run_interval_hours": 1,
    "schedule.failure_backoff_minutes": 5,
    "schedule.min_idle_hours": 1,
    "schedule.background_max_seconds": 10,
    "schedule.background_max_sessions": 1,
    "schedule.background_yield_ms": 0,
    "disk_pressure.low_disk_free_gb": 1.0,
    "disk_pressure.low_disk_free_pct": 1.0,
    "disk_pressure.min_free_mb_for_git": 256,
    "disk_pressure.min_free_mb_for_vault": 16,
    "disk_pressure.min_free_inodes": 500,
    "disk_pressure.backoff_minutes": 10,
    "disk_pressure.low_space_retention_days.human": 1,
    "disk_pressure.low_space_retention_days.subagent": 1,
    "disk_pressure.low_space_retention_days.automated": 1,
    "resources.soft_rss_mb": 64,
    "resources.hard_rss_mb": 96,
    "resources.max_load_ratio": 0.25,
    "resources.min_memory_avail_pct": 5,
    "retention_days.human": 1,
    "retention_days.subagent": 1,
    "retention_days.automated": 1,
    "subagent.min_final_chars": 50,
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def _validate_safe_path_str(label: str, raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Config path {label} must be a non-empty string")
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError(f"Config path {label} contains forbidden control characters")
    if raw.lstrip().startswith("-"):
        raise ValueError(f"Config path {label} must not start with '-'")
    return os.path.realpath(os.path.abspath(os.path.expanduser(raw)))


def _is_within_or_equal(child: str, parent: str) -> bool:
    c = os.path.realpath(child)
    p = os.path.realpath(parent)
    return c == p or c.startswith(p + os.sep)


def validate_branch_name(branch: Any) -> str:
    """Validate Git branch name strictly (blocks leading '-', '..', '//', '@{', '.lock', control chars)."""
    if not isinstance(branch, str) or not branch.strip():
        raise ValueError("archive.branch must be a non-empty string")
    b = branch.strip()
    if (
        not _SAFE_BRANCH_RE.match(b)
        or ".." in b
        or "//" in b
        or "@{" in b
        or b.endswith("/")
        or b.endswith(".lock")
        or b.endswith(".")
    ):
        raise ValueError(f"Invalid archive.branch name: {branch!r}")
    return b


def validate_remote_url(raw: Any) -> str:
    """Strictly validate Git remote URLs for any service (SSH, SCP, HTTPS without creds, or local bare path)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("archive.remote_url must be a non-empty string")
    url = raw.strip()
    if any(ch in url for ch in ("\x00", "\n", "\r", "\t", " ")):
        raise ValueError("archive.remote_url contains forbidden whitespace or control characters")
    if url.startswith("-"):
        raise ValueError("archive.remote_url must not start with '-'")
    low = url.lower()
    if low.startswith(("ext::", "fd::", "http://", "git://", "ftp://", "ftps://")):
        raise ValueError(
            f"Unsupported or insecure Git remote protocol in {url!r} "
            f"(use ssh://, user@host:path, https://, or a local bare repo path)"
        )

    if "://" in url:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme == "https":
            if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
                raise ValueError(
                    "Refusing embedded credentials in https:// remote_url; use a Git credential helper instead"
                )
            host = parsed.hostname or ""
            if not _SAFE_HOST_RE.match(host):
                raise ValueError(f"Invalid hostname in archive.remote_url: {host!r}")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError(f"Invalid port in archive.remote_url: {url!r}") from exc
            if port is not None and not (1 <= port <= 65535):
                raise ValueError(f"Invalid port in archive.remote_url: {port}")
            if not parsed.path or parsed.path == "/" or ".." in parsed.path.split("/"):
                raise ValueError(f"Invalid repository path in archive.remote_url: {url!r}")
            if parsed.query or parsed.fragment:
                raise ValueError(f"Query/fragment not permitted in archive.remote_url: {url!r}")
            return url
        if scheme == "ssh":
            if parsed.password is not None:
                raise ValueError("Refusing embedded password in ssh:// remote_url; use SSH keys")
            host = parsed.hostname or ""
            if not _SAFE_HOST_RE.match(host):
                raise ValueError(f"Invalid hostname in archive.remote_url: {host!r}")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError(f"Invalid port in archive.remote_url: {url!r}") from exc
            if port is not None and not (1 <= port <= 65535):
                raise ValueError(f"Invalid port in archive.remote_url: {port}")
            if not parsed.path or parsed.path == "/" or ".." in parsed.path.split("/"):
                raise ValueError(f"Invalid repository path in archive.remote_url: {url!r}")
            if parsed.query or parsed.fragment:
                raise ValueError(f"Query/fragment not permitted in archive.remote_url: {url!r}")
            return url
        if scheme == "file":
            if parsed.netloc not in ("", "localhost") or not parsed.path or ".." in parsed.path.split("/"):
                raise ValueError(f"Invalid file:// archive.remote_url: {url!r}")
            local_p = os.path.realpath(os.path.abspath(parsed.path))
            home_real = os.path.realpath(os.path.expanduser("~"))
            ssh_real = os.path.realpath(os.path.expanduser("~/.ssh"))
            if local_p in ("/", home_real, ssh_real) or _is_within_or_equal(local_p, ssh_real):
                raise ValueError(f"archive.remote_url cannot point to sensitive root: {local_p}")
            return url
        raise ValueError(f"Unsupported URL scheme {scheme!r} in archive.remote_url")

    # SCP-style SSH: git@gitlab.com:owner/repo.git (or custom SSH host alias like git@mybox:archive.git)
    if _SCP_REMOTE_RE.match(url):
        _, rpath = url.split(":", 1)
        if not rpath or ".." in rpath.split("/"):
            raise ValueError(f"Invalid repository path in SCP remote_url: {url!r}")
        return url

    # Local bare repository path (/path/to/archive.git or ~/path/to/archive.git)
    if url.startswith(("/", "~")):
        expanded = os.path.abspath(os.path.expanduser(url))
        if ".." in url.split("/"):
            raise ValueError(f"Path traversal rejected in archive.remote_url: {url!r}")
        real_p = os.path.realpath(expanded)
        home_real = os.path.realpath(os.path.expanduser("~"))
        ssh_real = os.path.realpath(os.path.expanduser("~/.ssh"))
        if real_p in ("/", home_real, ssh_real) or _is_within_or_equal(real_p, ssh_real):
            raise ValueError(f"archive.remote_url cannot point to sensitive root: {real_p}")
        return url

    raise ValueError(
        f"Invalid archive.remote_url {url!r}; pass owner/repo (GitHub shorthand), "
        f"git@<host>:<path>.git, ssh://..., https://..., or a local bare repo path"
    )


def normalize_remote_input(raw: str) -> Tuple[str, str]:
    """Normalize CLI `--repo` input into `(remote_url, github_repo_shorthand)`.

    Accepts GitHub shorthand (`owner/repo`), SCP SSH (`git@gitlab.com:owner/repo.git`),
    `ssh://...`, `https://...`, `file://...`, or a local bare repo path.
    """
    val = str(raw or "").strip()
    if not val:
        raise ValueError("Repository target cannot be empty")
    if (
        "://" not in val
        and "@" not in val
        and ":" not in val
        and not val.startswith(("/", "~", "."))
        and _GITHUB_REPO_RE.match(val)
        and ".." not in val
    ):
        return f"git@github.com:{val}.git", val
    validated = validate_remote_url(val)
    # Extract GitHub shorthand only if explicitly pointing at github.com
    gh_short = ""
    if validated.startswith("git@github.com:"):
        cand = validated[len("git@github.com:") :]
        if cand.endswith(".git"):
            cand = cand[:-4]
        if _GITHUB_REPO_RE.match(cand) and ".." not in cand:
            gh_short = cand
    elif validated.startswith("https://github.com/"):
        cand = validated[len("https://github.com/") :].rstrip("/")
        if cand.endswith(".git"):
            cand = cand[:-4]
        if _GITHUB_REPO_RE.match(cand) and ".." not in cand:
            gh_short = cand
    return validated, gh_short


def format_remote_display(remote_url: str, github_repo: str = "") -> str:
    """Return a clean human-readable link or remote URL for Markdown/status output."""
    url = (remote_url or "").strip()
    if not url and github_repo:
        return f"https://github.com/{github_repo.strip()}"
    if not url:
        return ""
    if _SCP_REMOTE_RE.match(url):
        user_host, rpath = url.split(":", 1)
        host = user_host.split("@", 1)[1].lower()
        clean_path = rpath[:-4] if rpath.endswith(".git") else rpath
        if host in _WELL_KNOWN_WEB_HOSTS:
            return f"https://{host}/{clean_path.lstrip('/')}"
        return url
    if url.startswith("https://"):
        return url[:-4] if url.endswith(".git") else url
    return url


def resolve_archive_remote(cfg: Dict[str, Any]) -> Tuple[str, str, str]:
    """Resolve effective `(remote_url, display_url, branch)` from config (100% backward compatible)."""
    arch = cfg.get("archive") or {}
    branch = str(arch.get("branch") or "main").strip() or "main"
    remote_url = str(arch.get("remote_url") or "").strip()
    gh = str(arch.get("github_repo") or "").strip()
    if not remote_url and gh:
        remote_url = f"git@github.com:{gh}.git"
    display = format_remote_display(remote_url, gh)
    return remote_url, display, branch


def validate_config_security(cfg: Dict[str, Any], require_remote: bool = False) -> None:
    """Enforce path containment, Git remote/branch format, and strict vault/repo isolation."""
    arch = cfg.get("archive") or {}
    gh = str(arch.get("github_repo") or "").strip()
    remote_url = str(arch.get("remote_url") or "").strip()
    branch = arch.get("branch", "main")
    validate_branch_name(branch)

    if gh:
        if not _GITHUB_REPO_RE.match(gh) or ".." in gh:
            raise ValueError(f"Invalid archive.github_repo format: {gh!r}")
    if remote_url:
        validate_remote_url(remote_url)
    elif not gh and require_remote:
        raise ValueError(
            "No Git archive remote configured yet. "
            "Run: kanzetl init --repo <git-url-or-owner/repo>"
        )

    repo_real = _validate_safe_path_str("archive.local_repo", arch.get("local_repo"))
    pointer_real = _validate_safe_path_str("archive.pointer_file", arch.get("pointer_file"))
    vault_real = _validate_safe_path_str("vault_path", cfg.get("vault_path"))
    state_real = _validate_safe_path_str("state_dir", cfg.get("state_dir"))

    home_real = os.path.realpath(os.path.expanduser("~"))
    ssh_real = os.path.realpath(os.path.expanduser("~/.ssh"))
    forbidden_roots = {"/", home_real, ssh_real}
    if repo_real in forbidden_roots or _is_within_or_equal(repo_real, ssh_real):
        raise ValueError(f"archive.local_repo cannot point to sensitive root directory: {repo_real}")
    if _is_within_or_equal(pointer_real, ssh_real):
        raise ValueError(f"archive.pointer_file cannot point inside ~/.ssh: {pointer_real}")

    # Strict disjointness: vault_path and state_dir must NEVER reside inside archive.local_repo
    if _is_within_or_equal(vault_real, repo_real):
        raise ValueError("vault_path must NOT reside inside archive.local_repo")
    if _is_within_or_equal(state_real, repo_real):
        raise ValueError("state_dir must NOT reside inside archive.local_repo")
    if _is_within_or_equal(repo_real, os.path.dirname(vault_real)):
        raise ValueError("archive.local_repo cannot reside inside the vault directory")

    # Validate harness base_dirs
    for hname, hcfg in (cfg.get("harnesses") or {}).items():
        if isinstance(hcfg, dict) and "base_dir" in hcfg:
            hreal = _validate_safe_path_str(f"harnesses.{hname}.base_dir", hcfg["base_dir"])
            if hreal in forbidden_roots or _is_within_or_equal(hreal, ssh_real):
                raise ValueError(f"harnesses.{hname}.base_dir cannot point to sensitive root: {hreal}")

    # Validate pluggable secret backend settings
    from .secret_backends import validate_secret_backend_config

    validate_secret_backend_config(cfg)


def validate_config_floors(cfg: Dict[str, Any]) -> None:
    for dotpath, floor in NUMERIC_FLOORS.items():
        try:
            val = get_by_dotpath(cfg, dotpath)
        except KeyError:
            continue
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if not math.isfinite(float(val)):
                raise ValueError(f"Config key {dotpath} must be a finite number (got {val!r})")
            if val < floor:
                raise ValueError(f"Config key {dotpath} must be >= {floor} (got {val})")
    rcfg = cfg.get("resources") or {}
    soft_rss = float(rcfg.get("soft_rss_mb", 256))
    hard_rss = float(rcfg.get("hard_rss_mb", 384))
    if not (math.isfinite(soft_rss) and math.isfinite(hard_rss)):
        raise ValueError("resources.soft_rss_mb and hard_rss_mb must be finite numbers")
    if hard_rss < soft_rss:
        raise ValueError("resources.hard_rss_mb must be >= resources.soft_rss_mb")
    validate_config_security(cfg)


def resolve_config_path(explicit: str | None = None) -> str:
    if explicit:
        return os.path.abspath(os.path.expanduser(explicit))
    env_p = os.environ.get("KANZETL_CONFIG", "").strip()
    if env_p:
        return os.path.abspath(os.path.expanduser(env_p))
    return DEFAULT_CONFIG_PATH


def load_config(path: str | None = None) -> Tuple[Dict[str, Any], str]:
    cfg_path = resolve_config_path(path)
    if os.path.isfile(cfg_path):
        if os.path.islink(cfg_path):
            raise ValueError(f"Refusing symlinked config file: {cfg_path}")
        with open(cfg_path, "r", encoding="utf-8") as f:
            user_cfg = json.load(f)
        if not isinstance(user_cfg, dict):
            raise ValueError(f"Config must be a JSON object: {cfg_path}")
        merged = deep_merge(DEFAULT_CONFIG, user_cfg)
        validate_config_floors(merged)
        return merged, cfg_path
    return copy.deepcopy(DEFAULT_CONFIG), cfg_path


def save_config(cfg: Dict[str, Any], path: str | None = None) -> str:
    validate_config_floors(cfg)
    cfg_path = resolve_config_path(path)
    parent = os.path.dirname(os.path.abspath(cfg_path))
    if os.path.islink(parent):
        raise ValueError(f"Refusing symlinked config directory: {parent}")
    # Only enforce 0700 on our own default config dir or newly created dirs (never fchmod /tmp or $HOME!)
    if not os.path.exists(parent) or os.path.realpath(parent) == os.path.realpath(DEFAULT_CONFIG_DIR):
        parent = ensure_private_dir(parent, mode=0o700)
    elif not os.path.isdir(parent):
        raise ValueError(f"Config parent path is not a directory: {parent}")
    lock_path = os.path.join(parent, os.path.basename(cfg_path) + ".lock")
    lfd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
    locked = False
    try:
        os.fchmod(lfd, 0o600)
        if not bounded_flock(lfd, timeout=10.0):
            raise RuntimeError(f"Timed out waiting for config lock: {lock_path}")
        locked = True
        atomic_write_text(
            cfg_path,
            json.dumps(cfg, indent=2, allow_nan=False) + "\n",
            mode=0o600,
            fsync=True,
            fsync_dir=True,
        )
    finally:
        if locked:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(lfd)
    return cfg_path


def parse_typed_value(raw: str, current_val: Any) -> Any:
    """Coerce CLI string input to match the schema type of an existing config key."""
    if isinstance(current_val, dict):
        raise ValueError("Cannot overwrite a config section object directly; specify a leaf key (e.g. section.key)")
    low = raw.strip().lower()
    if isinstance(current_val, bool):
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
        raise ValueError(f"Expected boolean (true/false), got {raw!r}")
    if isinstance(current_val, int):
        return int(raw)
    if isinstance(current_val, float):
        v = float(raw)
        if not math.isfinite(v):
            raise ValueError(f"Expected finite float, got {raw!r}")
        return v
    if isinstance(current_val, list):
        if raw.strip().startswith("["):
            parsed = json.loads(raw)
            if not isinstance(parsed, list):
                raise ValueError("Expected JSON array")
            return parsed
        return [item.strip() for item in raw.split(",") if item.strip()]
    return raw


def get_by_dotpath(cfg: Dict[str, Any], dotpath: str) -> Any:
    cur: Any = cfg
    for part in dotpath.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(f"Unknown config key: {dotpath}")
        cur = cur[part]
    return cur


def set_by_dotpath(cfg: Dict[str, Any], dotpath: str, raw_value: str) -> Any:
    parts = dotpath.split(".")
    cur: Any = cfg
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(f"Unknown config key: {dotpath}")
        cur = cur[part]
    leaf = parts[-1]
    if not isinstance(cur, dict) or leaf not in cur:
        raise KeyError(f"Unknown config key: {dotpath}")
    coerced = parse_typed_value(raw_value, cur[leaf])
    floor = NUMERIC_FLOORS.get(dotpath)
    if floor is not None and isinstance(coerced, (int, float)) and not isinstance(coerced, bool) and coerced < floor:
        raise ValueError(f"Config key {dotpath} must be >= {floor} (got {coerced})")
    prev = cur[leaf]
    cur[leaf] = coerced
    try:
        validate_config_floors(cfg)
        if dotpath in ("archive.github_repo", "archive.remote_url"):
            validate_config_security(cfg, require_remote=True)
    except ValueError:
        cur[leaf] = prev
        raise
    return coerced


def add_unique(items: List[str], value: str) -> bool:
    if value not in items:
        items.append(value)
        return True
    return False
