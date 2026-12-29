"""Hardened secret scrubber + durable, bounded-RAM, lock-safe, local-only chmod-600 vault for kanzetl.

Security & performance guarantees:
- Zero blind prefix-skip bypasses: every chunk is scanned via C-level literal prefilters.
- Covers plaintext, YAML, JSON, Python/JS dicts, JSONL-escaped quotes/newlines, HTTP headers,
  URLs, multi-kilobyte OIDC/Keycloak JWTs, PEM/PGP/PPK/Age private keys, and 30+ provider formats.
- Sliding overlap chunking + deduplicated capture prevents chunk-boundary splits and duplicate starvation.
- find_unscrubbed_secrets() iterates ALL matches via finditer() so early redactions never blind later leaks.
- SecretVault.lookup() requires exact LABEL#hash8 or unambiguous 8-hex hash (no wildcard vault dump).
- Scrubs both titles and adjacent-secret context snippets before persisting.
- Rejects symlinked vault files, symlinked parent directories, and placement inside any .git repo.
- Streaming 64 KiB .bak copy + direct json.dump() + O_EXCL|O_NOFOLLOW 0600-on-create temp files.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .process_safety import (
    atomic_copy_file,
    bounded_flock,
    ensure_private_dir,
    fsync_directory,
    open_atomic_tmp,
    sweep_stale_tmp_files,
)

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_SCRUB_CHUNK_CHARS = 262144
_SCRUB_OVERLAP_CHARS = 4096

_ENV_KEYWORDS_LOWER = (
    "api_key",
    "apikey",
    "api_token",
    "apitoken",
    "secret_key",
    "secretkey",
    "access_secret",
    "access_key",
    "accesskey",
    "access_token",
    "accesstoken",
    "refresh_token",
    "refreshtoken",
    "auth_token",
    "authtoken",
    "bot_token",
    "bottoken",
    "github_token",
    "private_key",
    "privatekey",
    "client_secret",
    "clientsecret",
    "session_secret",
    "jwt_secret",
    "signing_secret",
    "encryption_key",
    "master_key",
    "password",
    "pgpassword",
    "r2_secret",
    "stripe_secret",
    "webhook_secret",
    "webhooksecret",
    "bw_session",
    "x-api-key",
    "x-auth-token",
    "private-token",
)


def _has_env_secret_keyword_lower(low: str) -> bool:
    return any(kw in low for kw in _ENV_KEYWORDS_LOWER)


# (label, needs_lower, fast_prefilter_fn(text_or_lower), compiled_regex)
# Note: More specific patterns (e.g. OPENROUTER_KEY, ANTHROPIC_KEY) MUST precede broader ones (OPENAI_OR_STRIPE_KEY).
_PATTERN_SPECS: List[Tuple[str, bool, Callable[[str], bool], re.Pattern[str]]] = [
    (
        "PRIVATE_KEY",
        False,
        lambda s: ("PRIVATE KEY-----" in s or "PRIVATE KEY BLOCK-----" in s or "PuTTY-User-Key-File-" in s),
        re.compile(
            r"(?:-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]{1,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
            r"|PuTTY-User-Key-File-[23]:[\s\S]{20,8192}?Private-MAC:\s*[0-9a-fA-F]{40,128})"
        ),
    ),
    (
        "AGE_SECRET_KEY",
        False,
        lambda s: "AGE-SECRET-KEY-1" in s,
        re.compile(r"(?<![A-Z0-9_])AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b"),
    ),
    (
        "GITHUB_PAT",
        False,
        lambda s: ("ghp_" in s or "gho_" in s or "ghu_" in s or "ghs_" in s or "ghr_" in s or "github_pat_" in s),
        re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b"),
    ),
    (
        "GITLAB_TOKEN",
        False,
        lambda s: ("glpat-" in s or "glrt-" in s or "gldt-" in s or "gloas-" in s or "glptt-" in s),
        re.compile(r"(?<![A-Za-z0-9_\-])gl(?:pat|rt|dt|oas|ptt)-[A-Za-z0-9_\-]{20,128}\b"),
    ),
    (
        "GOOGLE_API_KEY",
        False,
        lambda s: "AIza" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z\-_]{35}\b"),
    ),
    (
        "GOOGLE_OAUTH_SECRET",
        False,
        lambda s: "GOCSPX-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])GOCSPX-[A-Za-z0-9_\-]{24,64}\b"),
    ),
    (
        "AWS_ACCESS_KEY",
        False,
        lambda s: (
            "AKIA" in s or "ASIA" in s or "AGPA" in s or "AIDA" in s
            or "AROA" in s or "AIPA" in s or "ANPA" in s or "ANVA" in s
        ),
        re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16}\b"),
    ),
    (
        "ANTHROPIC_KEY",
        False,
        lambda s: "sk-ant-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])sk-ant-[A-Za-z0-9\-_]{20,256}\b"),
    ),
    (
        "OPENROUTER_KEY",
        False,
        lambda s: "sk-or-v1-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])sk-or-v1-[A-Za-z0-9]{32,128}\b"),
    ),
    (
        "OPENAI_OR_STRIPE_KEY",
        False,
        lambda s: ("sk-" in s or "_live_" in s or "_test_" in s),
        re.compile(
            r"(?<![A-Za-z0-9_\-])(?:(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,256}|sk-(?:proj-)?[A-Za-z0-9\-_]{32,256})\b"
        ),
    ),
    (
        "STRIPE_WEBHOOK",
        False,
        lambda s: "whsec_" in s,
        re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9]{20,256}\b"),
    ),
    (
        "SQUARE_SECRET",
        False,
        lambda s: ("sq0csp-" in s or "EAAAl" in s),
        re.compile(r"(?<![A-Za-z0-9_\-])(?:sq0csp-[A-Za-z0-9_\-]{32,128}|EAAAl[A-Za-z0-9_\-]{50,128})\b"),
    ),
    (
        "SLACK_TOKEN",
        False,
        lambda s: ("xox" in s or "xapp-" in s),
        re.compile(r"(?<![A-Za-z0-9_])(?:xox[baprs]-[0-9A-Za-z\-]{10,256}|xapp-[0-9]-[A-Z0-9]+-[0-9]+-[A-Za-z0-9]+)\b"),
    ),
    (
        "SLACK_WEBHOOK",
        False,
        lambda s: "hooks.slack.com/services/" in s,
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{4,32}/B[A-Z0-9]{4,32}/[A-Za-z0-9]{10,64}"),
    ),
    (
        "DISCORD_WEBHOOK",
        False,
        lambda s: "discord" in s and "/api/webhooks/" in s,
        re.compile(
            r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{10,24}/[A-Za-z0-9_\-]{20,128}"
        ),
    ),
    (
        "DISCORD_BOT_TOKEN",
        False,
        lambda s: "." in s and len(s) >= 58,
        re.compile(r"(?<![A-Za-z0-9_\-])[MNO][A-Za-z\d]{23,28}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,48}\b"),
    ),
    (
        "TELEGRAM_BOT_TOKEN",
        False,
        lambda s: ":AA" in s,
        re.compile(r"(?<![A-Za-z0-9_])\d{8,11}:AA[A-Za-z0-9_\-]{33}\b"),
    ),
    (
        "HUGGINGFACE_TOKEN",
        False,
        lambda s: "hf_" in s,
        re.compile(r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{20,128}\b"),
    ),
    (
        "GROQ_KEY",
        False,
        lambda s: "gsk_" in s,
        re.compile(r"(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{20,128}\b"),
    ),
    (
        "PERPLEXITY_KEY",
        False,
        lambda s: "pplx-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])pplx-[A-Za-z0-9]{20,128}\b"),
    ),
    (
        "XAI_KEY",
        False,
        lambda s: "xai-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])xai-[A-Za-z0-9]{32,128}\b"),
    ),
    (
        "LINEAR_KEY",
        False,
        lambda s: "lin_api_" in s,
        re.compile(r"(?<![A-Za-z0-9_])lin_api_[A-Za-z0-9]{32,128}\b"),
    ),
    (
        "RESEND_KEY",
        False,
        lambda s: "re_" in s,
        re.compile(r"(?<![A-Za-z0-9_])re_[A-Za-z0-9_]{24,128}\b"),
    ),
    (
        "NPM_TOKEN",
        False,
        lambda s: "npm_" in s,
        re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{24,128}\b"),
    ),
    (
        "PYPI_TOKEN",
        False,
        lambda s: "pypi-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])pypi-[A-Za-z0-9\-_]{32,256}\b"),
    ),
    (
        "SENDGRID_KEY",
        False,
        lambda s: "SG." in s,
        re.compile(r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9\-_]{16,64}\.[A-Za-z0-9\-_]{24,128}\b"),
    ),
    (
        "TWILIO_KEY",
        False,
        lambda s: "SK" in s,
        re.compile(r"(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}\b"),
    ),
    (
        "SUPABASE_KEY",
        False,
        lambda s: ("sbp_" in s or "sb_secret_" in s),
        re.compile(r"(?<![A-Za-z0-9_])(?:sbp_[0-9a-fA-F]{32,64}|sb_secret_[A-Za-z0-9_\-]{24,128})\b"),
    ),
    (
        "CLOUDFLARE_TOKEN",
        False,
        lambda s: "cf_" in s,
        re.compile(r"(?<![A-Za-z0-9_])cf_[A-Za-z0-9_\-]{32,128}\b"),
    ),
    (
        "DIGITALOCEAN_TOKEN",
        False,
        lambda s: ("dop_v1_" in s or "doo_v1_" in s),
        re.compile(r"(?<![A-Za-z0-9_])do[po]_v1_[0-9a-f]{64}\b"),
    ),
    (
        "DOPPLER_TOKEN",
        False,
        lambda s: ("dp.pt." in s or "dp.st." in s),
        re.compile(r"(?<![A-Za-z0-9_])dp\.(?:pt|st)\.[A-Za-z0-9_\-]{32,128}\b"),
    ),
    (
        "HASHICORP_VAULT_TOKEN",
        False,
        lambda s: ("hvs." in s or "hvb." in s),
        re.compile(r"(?<![A-Za-z0-9_])hv[sb]\.[A-Za-z0-9_\-]{24,128}\b"),
    ),
    (
        "SHOPIFY_TOKEN",
        False,
        lambda s: ("shpat_" in s or "shpss_" in s),
        re.compile(r"(?<![A-Za-z0-9_])shp(?:at|ss)_[0-9a-fA-F]{32,64}\b"),
    ),
    (
        "PLANETSCALE_TOKEN",
        False,
        lambda s: ("pscale_tkn_" in s or "pscale_pw_" in s),
        re.compile(r"(?<![A-Za-z0-9_])pscale_(?:tkn|pw)_[A-Za-z0-9_\-\.]{32,128}\b"),
    ),
    (
        "REPLICATE_TOKEN",
        False,
        lambda s: "r8_" in s,
        re.compile(r"(?<![A-Za-z0-9_])r8_[A-Za-z0-9]{32,64}\b"),
    ),
    (
        "POSTMAN_KEY",
        False,
        lambda s: "PMAK-" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])PMAK-[0-9a-f]{24}-[0-9a-f]{34}\b"),
    ),
    (
        "DATABRICKS_TOKEN",
        False,
        lambda s: "dapi" in s,
        re.compile(r"(?<![A-Za-z0-9_])dapi[0-9a-f]{32}(?:-\d)?\b"),
    ),
    (
        "ATLASSIAN_TOKEN",
        False,
        lambda s: "ATATT3xFfGF0" in s,
        re.compile(r"(?<![A-Za-z0-9_])ATATT3xFfGF0[A-Za-z0-9_\-=]{40,256}\b"),
    ),
    (
        "JWT",
        False,
        lambda s: "eyJ" in s,
        re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9\-_]{10,1024}\.eyJ[A-Za-z0-9\-_]{10,3072}\.[A-Za-z0-9\-_]{10,1024}(?![A-Za-z0-9\-_])"),
    ),
    (
        "BEARER_TOKEN",
        True,
        lambda low: ("bearer " in low and "authorization" in low),
        re.compile(r'(?i)(Authorization(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?Bearer\s+)([A-Za-z0-9\-_\.~+/=]{16,4096})(?![A-Za-z0-9\-_\.~+/=])'),
    ),
    (
        "BASIC_AUTH",
        True,
        lambda low: ("basic " in low and "authorization" in low),
        re.compile(r'(?i)(Authorization(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?Basic\s+)([A-Za-z0-9+/=]{12,1024})(?![A-Za-z0-9+/=])'),
    ),
    (
        "URL_CREDENTIALS",
        False,
        lambda s: "://" in s and "@" in s,
        re.compile(
            r"((?:https?|wss?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?|smtps?|ldaps?|s?ftp)://[^/\s:@\"'\\]{1,64}:)([^/\s@\"'\\]{4,256})(@)"
        ),
    ),
    (
        "CSRF_TOKEN",
        True,
        lambda low: "csrf" in low,
        re.compile(
            r'(?i)((?:(?:\\?["\'])?(?:csrfToken|x-antigravity-csrf-token)(?:\\?["\'])?)\s*[:=]\s*(?:\\?["\'])?)([0-9a-fA-F\-]{20,128})(?![0-9a-fA-F\-])'
        ),
    ),
    (
        "ENV_SECRET_ASSIGNMENT",
        True,
        lambda low: (("=" in low or ":" in low) and _has_env_secret_keyword_lower(low)),
        re.compile(
            r'(?i)((?:\\?["\'])?\b(?:[A-Z0-9_]{0,40}(?:API_KEY|APIKEY|API_TOKEN|APITOKEN|SECRET_KEY|SECRETKEY|ACCESS_SECRET|ACCESS_KEY|ACCESSKEY|ACCESS_TOKEN|ACCESSTOKEN|REFRESH_TOKEN|REFRESHTOKEN|AUTH_TOKEN|AUTHTOKEN|BOT_TOKEN|BOTTOKEN|GITHUB_TOKEN|PRIVATE_KEY|PRIVATEKEY|CLIENT_SECRET|CLIENTSECRET|SESSION_SECRET|JWT_SECRET|SIGNING_SECRET|ENCRYPTION_KEY|MASTER_KEY|PASSWORD|PGPASSWORD|R2_SECRET_ACCESS_KEY|STRIPE_SECRET|WEBHOOK_SECRET|WEBHOOKSECRET)|BW_SESSION|X-API-Key|X-Auth-Token|PRIVATE-TOKEN)(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?)([^\s\'"`\\,;}{)&]{8,4096})'
        ),
    ),
]

_GROUP2_LABELS = {"BEARER_TOKEN", "BASIC_AUTH", "CSRF_TOKEN", "ENV_SECRET_ASSIGNMENT", "URL_CREDENTIALS"}
_SYMBOLIC_PREFIXES = ("services/", "vault:", "env:", "${", "YOUR_", "REPLACE_", "REDACTED", "EXAMPLE_")
_PLACEHOLDER_ANGLE_RE = re.compile(r"^<[A-Za-z0-9_.\-]{1,64}>$")
_MAX_LEN_BY_LABEL: Dict[str, int] = {
    "PRIVATE_KEY": 16384,
    "JWT": 4096,
    "BEARER_TOKEN": 4096,
    "ENV_SECRET_ASSIGNMENT": 4096,
    "BASIC_AUTH": 1024,
}
_STRICT_LABELS = {
    "PRIVATE_KEY",
    "AGE_SECRET_KEY",
    "GITHUB_PAT",
    "GITLAB_TOKEN",
    "GOOGLE_API_KEY",
    "GOOGLE_OAUTH_SECRET",
    "AWS_ACCESS_KEY",
    "ANTHROPIC_KEY",
    "OPENROUTER_KEY",
    "OPENAI_OR_STRIPE_KEY",
    "STRIPE_WEBHOOK",
    "SQUARE_SECRET",
    "SLACK_TOKEN",
    "SLACK_WEBHOOK",
    "DISCORD_WEBHOOK",
    "DISCORD_BOT_TOKEN",
    "TELEGRAM_BOT_TOKEN",
    "HUGGINGFACE_TOKEN",
    "GROQ_KEY",
    "PERPLEXITY_KEY",
    "XAI_KEY",
    "LINEAR_KEY",
    "RESEND_KEY",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "SENDGRID_KEY",
    "TWILIO_KEY",
    "SUPABASE_KEY",
    "CLOUDFLARE_TOKEN",
    "DIGITALOCEAN_TOKEN",
    "DOPPLER_TOKEN",
    "HASHICORP_VAULT_TOKEN",
    "SHOPIFY_TOKEN",
    "PLANETSCALE_TOKEN",
    "REPLICATE_TOKEN",
    "POSTMAN_KEY",
    "DATABRICKS_TOKEN",
    "ATLASSIAN_TOKEN",
    "JWT",
    "BEARER_TOKEN",
    "BASIC_AUTH",
    "URL_CREDENTIALS",
    "CSRF_TOKEN",
}

_EXACT_REF_RE = re.compile(r"^[A-Z0-9_]+#[0-9a-f]{8}$")
_HASH8_RE = re.compile(r"^[0-9a-f]{8}$")


def _is_symbolic_placeholder(secret_val: str) -> bool:
    if any(secret_val.startswith(pref) for pref in _SYMBOLIC_PREFIXES):
        return True
    if _PLACEHOLDER_ANGLE_RE.match(secret_val):
        return True
    return False


def _ref_id(label: str, secret_value: str) -> str:
    h = hashlib.sha256(f"{label}:{secret_value}".encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"{label}#{h}"


def _scrub_single_window(
    text: str,
    meta: Dict[str, Any],
    captured: List[Dict[str, Any]],
    seen_refs: Set[str],
    max_captures: int,
    record_context: bool = True,
) -> str:
    if not text:
        return text

    out = text
    low_cache: Optional[str] = None
    new_items: List[Dict[str, Any]] = []

    for label, needs_lower, prefilter, pat in _PATTERN_SPECS:
        if needs_lower:
            if low_cache is None:
                low_cache = out.lower()
            if not prefilter(low_cache):
                continue
        else:
            if not prefilter(out):
                continue

        changed = False
        max_len = _MAX_LEN_BY_LABEL.get(label, 512)

        def _repl(m: re.Match[str], _label: str = label, _max_len: int = max_len) -> str:
            nonlocal changed
            secret_val = m.group(2) if _label in _GROUP2_LABELS else m.group(0)

            if secret_val.startswith("[REDACTED:"):
                return m.group(0)
            if _label == "ENV_SECRET_ASSIGNMENT" and _is_symbolic_placeholder(secret_val):
                return m.group(0)
            if len(secret_val) > _max_len:
                return m.group(0)

            changed = True
            ref = _ref_id(_label, secret_val)
            # Deduplicate by ref so repeated tokens never starve unique secrets out of the vault!
            if ref not in seen_refs and len(captured) < max_captures:
                seen_refs.add(ref)
                snippet = ""
                if record_context:
                    s_idx = max(0, m.start() - 40)
                    e_idx = min(len(m.string), m.end() + 40)
                    snippet = m.string[s_idx:e_idx].replace(secret_val, f"[REDACTED:{ref}]").replace("\n", " ")
                item = {
                    "ref": ref,
                    "label": _label,
                    "value": secret_val,
                    "context": snippet[:200],
                    "harness": meta.get("harness", ""),
                    "conversationId": meta.get("conversationId", ""),
                    "title": str(meta.get("title", ""))[:120],
                    "source": meta.get("source", ""),
                    "capturedAt": datetime.now(timezone.utc).isoformat(),
                }
                captured.append(item)
                new_items.append(item)

            if _label == "URL_CREDENTIALS":
                return f"{m.group(1)}[REDACTED:{ref}]{m.group(3)}"
            if _label in _GROUP2_LABELS:
                return f"{m.group(1)}[REDACTED:{ref}]"
            return f"[REDACTED:{ref}]"

        new_out = pat.sub(_repl, out)
        if changed:
            out = new_out
            low_cache = None

    # Second-pass scrub of captured context snippets so adjacent secrets never sit plaintext in context!
    if record_context and new_items:
        for item in new_items:
            if item["context"]:
                item["context"] = _scrub_single_window(
                    item["context"], {}, [], set(), 0, record_context=False
                )[:200]

    return out


def scrub_text_and_capture(
    text: str,
    context_meta: Optional[Dict[str, Any]] = None,
    max_captures: int = 1000,
) -> Tuple[str, List[Dict[str, Any]]]:
    """Scrub secrets from text with bounded allocations and delimiter/overlap-safe chunk splitting."""
    if not text:
        return text, []

    captured: List[Dict[str, Any]] = []
    seen_refs: Set[str] = set()
    meta = context_meta or {}

    if len(text) <= _SCRUB_CHUNK_CHARS:
        return _scrub_single_window(text, meta, captured, seen_refs, max_captures), captured

    # Split safely on line or token delimiters near _SCRUB_CHUNK_CHARS; extend past PEM blocks even if single-line
    out_parts: List[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        end = min(n, pos + _SCRUB_CHUNK_CHARS)
        if end < n:
            split_at = text.rfind("\n", pos + _SCRUB_CHUNK_CHARS // 2, end)
            if split_at == -1:
                # Single-line minified JSON/code: split cleanly on whitespace or JSON structural punctuation
                for delim in ('",', "},", " ", ",", "\t"):
                    idx = text.rfind(delim, pos + _SCRUB_CHUNK_CHARS // 2, end)
                    if idx != -1:
                        split_at = idx + len(delim) - 1
                        break
            if split_at != -1:
                # Extend past any unclosed PEM/PGP private key block straddling the split
                tail_begin = text.rfind("-----BEGIN ", max(pos, split_at - 16384), split_at)
                if tail_begin != -1 and "-----END " not in text[tail_begin:split_at]:
                    pem_end = text.find("-----END ", split_at, min(n, split_at + 16384))
                    if pem_end != -1:
                        pem_tail = text.find("-----", pem_end + 9, min(n, pem_end + 80))
                        split_at = (pem_tail + 4) if pem_tail != -1 else min(n, pem_end + 64)
                end = min(n, split_at + 1)
        part = _scrub_single_window(text[pos:end], meta, captured, seen_refs, max_captures)
        # Re-scrub a +-4096 char stitch window across adjacent chunk seams so tokens straddling
        # delimiter-free or space-split boundaries (e.g. `Bearer <tok>` or `PASSWORD: <val>`) never slip through.
        if out_parts:
            stitch_half = 4096
            prev_tail = out_parts[-1][-stitch_half:]
            curr_head = part[:stitch_half]
            seam_raw = prev_tail + curr_head
            seam_clean = _scrub_single_window(seam_raw, meta, captured, seen_refs, max_captures)
            if seam_clean != seam_raw:
                out_parts[-1] = out_parts[-1][: len(out_parts[-1]) - len(prev_tail)] + seam_clean
                part = part[len(curr_head) :]
        out_parts.append(part)
        pos = end

    joined = "".join(out_parts)
    return joined, captured


def scrub_text(text: str) -> str:
    cleaned, _ = scrub_text_and_capture(text)
    return cleaned


def scrub_then_truncate(
    text: str,
    max_chars: int,
    vault: Optional["SecretVault"] = None,
    context_meta: Optional[Dict[str, Any]] = None,
) -> str:
    """Always scrub full text BEFORE truncating so secrets straddling slice edges never leak."""
    if not text:
        return ""
    cleaned, cap = scrub_text_and_capture(text, context_meta)
    if vault and cap:
        vault.record(cap)
    if len(cleaned) <= max_chars:
        return cleaned
    cut = cleaned[:max_chars]
    last_open = cut.rfind("[REDACTED:")
    if last_open != -1 and "]" not in cut[last_open:]:
        cut = cut[:last_open].rstrip()
    return cut


def find_unscrubbed_secrets(text: str) -> List[str]:
    """Verify NO high-confidence secrets remain anywhere in text (finditer prevents early-redaction blinding)."""
    if not text:
        return []
    hits: List[str] = []
    pos = 0
    n = len(text)
    step = _SCRUB_CHUNK_CHARS
    while pos < n:
        win = text[pos : min(n, pos + step + _SCRUB_OVERLAP_CHARS)] if n > step else text
        low_cache: Optional[str] = None
        for label, needs_lower, prefilter, pat in _PATTERN_SPECS:
            if label not in _STRICT_LABELS or label in hits:
                continue
            if needs_lower:
                if low_cache is None:
                    low_cache = win.lower()
                if not prefilter(low_cache):
                    continue
            else:
                if not prefilter(win):
                    continue
            for m in pat.finditer(win):
                val = m.group(2) if label in _GROUP2_LABELS else m.group(0)
                if not val.startswith("[REDACTED:"):
                    hits.append(label)
                    break
        if n <= step:
            break
        pos += step
    return hits


def _is_inside_git_repo(path: str) -> bool:
    """Return True if path or any ancestor directory contains a .git directory/file."""
    cur = os.path.realpath(os.path.dirname(os.path.abspath(os.path.expanduser(path))))
    while cur:
        if os.path.exists(os.path.join(cur, ".git")):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _open_vault_read_nofollow(path: str) -> int:
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Refusing to read non-regular secrets vault: {path}")
        return fd
    except BaseException:
        os.close(fd)
        raise


class SecretVault:
    """Local-only, chmod-600 secret vault with bounded flock, exact-ref lookup, and fail-loud loading."""

    def __init__(self, vault_path: str, forbidden_repo_dir: Optional[str] = None) -> None:
        self.vault_path = os.path.abspath(os.path.expanduser(vault_path))
        parent = os.path.dirname(self.vault_path)
        if os.path.islink(self.vault_path):
            raise RuntimeError(f"Refusing to open symlinked secrets vault: {self.vault_path}")
        if os.path.islink(parent):
            raise RuntimeError(f"Refusing to open secrets vault inside symlinked directory: {parent}")
        if forbidden_repo_dir:
            real_vault = os.path.realpath(self.vault_path)
            real_repo = os.path.realpath(os.path.expanduser(forbidden_repo_dir))
            if real_vault == real_repo or real_vault.startswith(real_repo + os.sep):
                raise RuntimeError(f"Refusing to place secrets vault inside git repo: {self.vault_path}")
        if _is_inside_git_repo(self.vault_path):
            raise RuntimeError(f"Refusing to place secrets vault inside a Git working tree: {self.vault_path}")
        self.entries: Dict[str, Dict[str, Any]] = {}
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._dirty: bool = False
        self.new_count: int = 0
        self._loaded_sig: Optional[Tuple[int, int, int]] = None
        self._load_into(self.entries)

    def _file_sig(self) -> Optional[Tuple[int, int, int]]:
        try:
            st = os.lstat(self.vault_path)
            return (st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            return None

    def _load_into(self, target: Dict[str, Dict[str, Any]]) -> None:
        if not os.path.exists(self.vault_path):
            self._loaded_sig = None
            return
        if os.path.islink(self.vault_path):
            raise RuntimeError(f"Refusing to read symlinked secrets vault: {self.vault_path}")
        try:
            self._loaded_sig = self._file_sig()
            fd = _open_vault_read_nofollow(self.vault_path)
            try:
                st = os.fstat(fd)
                if (st.st_mode & 0o077) != 0:
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                f = os.fdopen(fd, "r", encoding="utf-8")
            except BaseException:
                os.close(fd)
                raise
            with f:
                data = json.load(f)
        except Exception as exc:
            raise RuntimeError(
                f"Refusing to overwrite corrupted secrets vault at {self.vault_path}: {exc}"
            ) from exc
        if not isinstance(data, dict) or not isinstance(data.get("secrets"), dict):
            raise RuntimeError(f"Invalid secrets vault schema at {self.vault_path}")
        target.update(data["secrets"])

    def record(self, captured_list: List[Dict[str, Any]]) -> int:
        added = 0
        for item in captured_list:
            ref = item["ref"]
            if ref not in self.entries:
                entry = {
                    "ref": ref,
                    "label": item["label"],
                    "value": item["value"],
                    "firstCapturedAt": item["capturedAt"],
                    "occurrences": [],
                }
                self.entries[ref] = entry
                self._pending[ref] = entry
                added += 1
                self.new_count += 1
                self._dirty = True
            else:
                self._pending.setdefault(ref, self.entries[ref])
            # Always scrub title before storing so `kanzetl vault list` can never leak secrets
            safe_title = scrub_then_truncate(str(item.get("title", "")), 120)
            occ = {
                "harness": str(item.get("harness", "")),
                "conversationId": str(item.get("conversationId", "")),
                "title": safe_title,
                "source": str(item.get("source", "")),
                "context": str(item.get("context", ""))[:200],
            }
            existing_occs = self.entries[ref]["occurrences"]
            if occ not in existing_occs and len(existing_occs) < 10:
                existing_occs.append(occ)
                self._pending[ref] = self.entries[ref]
                self._dirty = True
        return added

    def merge_from_file(self, other_vault_path: str) -> int:
        """Import validated entries from a legacy vault file without following symlinks."""
        src = os.path.expanduser(other_vault_path)
        if not os.path.isfile(src) or os.path.islink(src):
            return 0
        fd = _open_vault_read_nofollow(src)
        try:
            f = os.fdopen(fd, "r", encoding="utf-8")
        except BaseException:
            os.close(fd)
            raise
        with f:
            data = json.load(f)
        secrets = data.get("secrets") if isinstance(data, dict) else None
        if not isinstance(secrets, dict):
            return 0
        added = 0
        for ref, entry in secrets.items():
            if (
                isinstance(ref, str)
                and _EXACT_REF_RE.match(ref)
                and ref not in self.entries
                and isinstance(entry, dict)
                and isinstance(entry.get("value"), str)
                and isinstance(entry.get("label"), str)
            ):
                clean_entry = {
                    "ref": ref,
                    "label": entry["label"],
                    "value": entry["value"],
                    "firstCapturedAt": str(entry.get("firstCapturedAt") or datetime.now(timezone.utc).isoformat()),
                    "occurrences": [],
                }
                for occ in (entry.get("occurrences") or [])[:10]:
                    if isinstance(occ, dict):
                        clean_entry["occurrences"].append(
                            {
                                "harness": str(occ.get("harness", "")),
                                "conversationId": str(occ.get("conversationId", "")),
                                "title": scrub_then_truncate(str(occ.get("title", "")), 120),
                                "source": str(occ.get("source", "")),
                                "context": scrub_then_truncate(str(occ.get("context", "")), 200),
                            }
                        )
                self.entries[ref] = clean_entry
                self._pending[ref] = clean_entry
                added += 1
                self.new_count += 1
                self._dirty = True
        return added

    def lookup(self, ref_query: str) -> List[Dict[str, Any]]:
        """Strictly match exact LABEL#hash8 or unambiguous 8-hex-char hash (prevents wildcard vault dump)."""
        q = ref_query.strip()
        if q.startswith("[REDACTED:") and q.endswith("]"):
            q = q[len("[REDACTED:") : -1]
        if q in self.entries:
            return [self.entries[q]]
        ql = q.lower()
        if _HASH8_RE.match(ql):
            return [v for k, v in self.entries.items() if k.lower().endswith(f"#{ql}")]
        return []

    def save(self, force: bool = False) -> None:
        if not self._dirty and not force and os.path.isfile(self.vault_path):
            return

        parent = ensure_private_dir(os.path.dirname(os.path.abspath(self.vault_path)), mode=0o700)
        if os.path.islink(self.vault_path):
            raise RuntimeError(f"Refusing to overwrite symlinked secrets vault: {self.vault_path}")

        lock_path = self.vault_path + ".lock"
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW, 0o600)
        locked = False
        try:
            os.fchmod(lock_fd, 0o600)
            if not bounded_flock(lock_fd, timeout=15.0):
                raise RuntimeError(f"Timed out waiting for secrets vault lock: {lock_path}")
            locked = True

            sweep_stale_tmp_files(parent, prefix=os.path.basename(self.vault_path), max_age_sec=0.0)

            cur_sig = self._file_sig()
            if cur_sig != self._loaded_sig and os.path.isfile(self.vault_path):
                disk_entries: Dict[str, Dict[str, Any]] = {}
                self._load_into(disk_entries)
                for ref, pending_entry in self._pending.items():
                    if ref not in disk_entries:
                        disk_entries[ref] = pending_entry
                    else:
                        disk_occs = disk_entries[ref].setdefault("occurrences", [])
                        for occ in pending_entry.get("occurrences") or []:
                            if occ not in disk_occs and len(disk_occs) < 10:
                                disk_occs.append(occ)
                self.entries = disk_entries

            if os.path.isfile(self.vault_path):
                atomic_copy_file(self.vault_path, self.vault_path + ".bak", mode=0o600, fsync_dir=True)

            tmp_fd, tmp_path = open_atomic_tmp(self.vault_path, mode=0o600)
            try:
                try:
                    tf = os.fdopen(tmp_fd, "w", encoding="utf-8")
                except BaseException:
                    os.close(tmp_fd)
                    raise
                with tf:
                    json.dump(
                        {
                            "updatedAt": datetime.now(timezone.utc).isoformat(),
                            "totalSecrets": len(self.entries),
                            "secrets": self.entries,
                        },
                        tf,
                        indent=2,
                        sort_keys=True,
                    )
                    tf.write("\n")
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_path, self.vault_path)
                fsync_directory(parent)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise

            self._loaded_sig = self._file_sig()
            self._pending.clear()
            self._dirty = False
        finally:
            if locked:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(lock_fd)
