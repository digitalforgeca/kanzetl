"""Unified CLI for kanzetl (usable in or out of agy, Claude Code, and Codex)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from typing import Any, Dict, List, Optional

from . import __version__
from .config import (
    DEFAULT_CONFIG_PATH,
    TRUST_ROOT_KEYS,
    add_unique,
    get_by_dotpath,
    load_config,
    normalize_remote_input,
    resolve_archive_remote,
    save_config,
    set_by_dotpath,
    validate_config_security,
)
from .git_store import (
    commit_and_push_verified,
    enrich_and_prune_index,
    ensure_repo_ready,
    fmt_bytes,
    inspect_repo_health,
    load_index,
    rebuild_index_files,
    write_pointer_file,
)
from .harnesses import ALL_ADAPTERS
from .hook_fast import handle_hook_fast
from .installers import (
    START_MARKER,
    install_agy,
    install_claude,
    install_codex,
    render_memory_agnostic_rule,
    uninstall_agy,
    uninstall_claude,
    uninstall_codex,
    upsert_fenced_block,
)
from .pressure import (
    read_recent_activity,
    sample_disk_volumes,
    sample_self_usage,
    sample_system_pressure,
)
from .process_safety import ExclusiveLock, atomic_write_text, ensure_private_dir
from .query import format_query_results, query_archive
from .runner import run_sync
from .secret_backends import (
    LocalFileSecretBackend,
    create_secret_backend,
    describe_secret_backend,
    export_local_vault_to_bitwarden_json,
    normalize_backend_name,
)
from .vault import scrub_text


def _default_bin_path() -> str:
    argv0 = sys.argv[0] if sys.argv else ""
    if argv0 and os.path.basename(argv0) == "kanzetl":
        resolved = shutil.which(argv0) if os.sep not in argv0 else os.path.abspath(argv0)
        if resolved and os.path.isfile(resolved) and os.access(resolved, os.X_OK):
            return resolved
    found = shutil.which("kanzetl")
    if found and os.path.isfile(found) and os.access(found, os.X_OK):
        return found
    installed = os.path.expanduser("~/.local/bin/kanzetl")
    if os.path.isfile(installed) and os.access(installed, os.X_OK):
        return installed
    repo_bin = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "bin", "kanzetl"))
    if os.path.isfile(repo_bin) and os.access(repo_bin, os.X_OK):
        return repo_bin
    raise RuntimeError(
        "Could not locate an executable `kanzetl` binary on PATH or in ~/.local/bin/kanzetl. "
        "Install kanzetl via Homebrew, pipx, or symlink bin/kanzetl before running `kanzetl install`."
    )


def _refresh_installed_rules_if_present(cfg: Dict[str, Any], cfg_path: str) -> None:
    """Refresh already-installed harness instruction pointers ONLY when mutating the default live config."""
    if os.path.realpath(os.path.abspath(os.path.expanduser(cfg_path))) != os.path.realpath(DEFAULT_CONFIG_PATH):
        return
    try:
        bin_path = _default_bin_path()
    except RuntimeError:
        return
    rendered = render_memory_agnostic_rule(cfg, bin_path, cfg_path=cfg_path)

    agy_rule = os.path.expanduser("~/.gemini/config/plugins/kanzetl/rules/AGENTS.md")
    if os.path.isfile(agy_rule) and not os.path.islink(agy_rule):
        try:
            atomic_write_text(agy_rule, rendered, mode=0o644)
        except OSError:
            pass

    for md_path in (os.path.expanduser("~/.claude/CLAUDE.md"), os.path.expanduser("~/.codex/AGENTS.md")):
        if os.path.isfile(md_path) and not os.path.islink(md_path):
            try:
                with open(md_path, "r", encoding="utf-8", errors="replace") as f:
                    if START_MARKER in f.read():
                        upsert_fenced_block(md_path, rendered)
            except OSError:
                pass


def cmd_status(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    repo_dir = os.path.expanduser(cfg["archive"]["local_repo"])
    state_dir = os.path.expanduser(cfg["state_dir"])
    sched = cfg.get("schedule") or {}
    dcfg = cfg.get("disk_pressure") or {}
    rcfg = cfg.get("resources") or {}

    remote_url, display_url, branch = resolve_archive_remote(cfg)
    remote_disp = (
        f"{display_url or remote_url} (branch={branch})"
        if remote_url
        else "(not configured — run: kanzetl init --repo <git-url-or-owner/repo>)"
    )
    print(f"=== kanzetl v{__version__} ===")
    print(f"Config      : {cfg_path} (enabled={cfg.get('enabled')})")
    print(f"Git Remote  : {remote_disp} -> {repo_dir}")
    print(f"Retention   : {cfg['retention_days']} (low-disk: {dcfg.get('low_space_retention_days')})")
    print(
        f"Bg Budgets  : max_seconds={sched.get('background_max_seconds', 90)}s, "
        f"max_sessions={sched.get('background_max_sessions', 40)}, "
        f"yield={sched.get('background_yield_ms', 50)}ms, "
        f"rss={rcfg.get('soft_rss_mb', 256)}/{rcfg.get('hard_rss_mb', 384)} MB"
    )

    # Live host pressure & self footprint
    pres = sample_system_pressure()
    self_u = sample_self_usage()
    disk = sample_disk_volumes(cfg)
    wh = disk["worst_harness"]
    rv = disk["repo_volume"]
    therm = pres.get("thermal_level")
    therm_str = f"thermal={therm}" if therm is not None else "thermal=n/a"
    mem_pct = f"{pres['mem_avail_pct']}%" if pres.get("mem_avail_pct") is not None else "n/a"
    print(
        f"Sys Pressure: vm={pres['vm_pressure_name']} (avail={mem_pct}), "
        f"load={pres['load1']}/{pres['cpus']} ({pres['load1_per_cpu']:.2f}/cpu), {therm_str}, "
        f"self_rss={self_u['rss_live_mb']}MB (fds={self_u['open_fds']})"
    )
    print(
        f"Disk Space  : [{disk['state'].upper()}] harness={wh['avail_gb']:.2f} GB / {wh['total_gb']:.1f} GB "
        f"({wh['free_pct']:.1f}% free, inodes={wh['avail_inodes']}) | "
        f"trigger<{dcfg.get('low_disk_free_gb', 15.0)} GB or <{dcfg.get('low_disk_free_pct', 10.0)}% | "
        f"git_floor={dcfg.get('min_free_mb_for_git', 1024)} MB (repo_free={rv['avail_mb']:.0f} MB)"
    )

    # Process lock & repo health
    lock_info = ExclusiveLock(os.path.join(state_dir, "kanzetl.lock")).inspect()
    rhealth = inspect_repo_health(repo_dir, branch=branch)
    lock_str = (
        f"LOCKED(pid={lock_info['pid']}, alive={lock_info['alive']}, age={lock_info['age_sec']}s)"
        if lock_info["locked"]
        else "idle"
    )
    if rhealth.get("exists"):
        state_lbl = "clean" if rhealth["clean"] else f"DIRTY({rhealth['dirty_count']})"
        repo_str = (
            f"{state_lbl}, "
            f"unpushed={rhealth['unpushed_commits']}, index_lock={rhealth['index_lock']}, tmps={rhealth['orphan_tmps']}"
        )
    else:
        repo_str = "not cloned yet"
    print(f"Health      : lock={lock_str} | repo={repo_str}")

    last_p = os.path.join(state_dir, "last_run.json")
    if os.path.isfile(last_p):
        try:
            with open(last_p, "r", encoding="utf-8") as f:
                st = json.load(f)
            if not isinstance(st, dict):
                st = {}
            status_val = st.get("last_status") or ("ok" if st.get("last_success_iso") else "unknown")
            print(
                f"Last Sync   : {st.get('last_success_iso') or st.get('iso') or 'never'} "
                f"[status={status_val}, trigger={st.get('last_trigger_reason') or '—'}] "
                f"(last attempt: {st.get('last_attempt_iso') or '—'})"
            )
            if st.get("last_status") == "ok":
                print(
                    f"Last Result : archived={st.get('archived_humans', 0)} humans, "
                    f"culled={st.get('culled_total', 0)}, freed={fmt_bytes(int(st.get('freed_bytes', 0)))}, "
                    f"new_secrets={st.get('new_secrets', 0)}, rss_peak={st.get('last_rss_peak_mb', '—')}MB"
                )
            elif st.get("last_status") == "deferred" and st.get("last_defer_reason"):
                print(f"Last Defer  : {st.get('last_defer_reason')}")
            elif st.get("last_status") in ("error", "disk_critical") and st.get("last_error"):
                print(f"Last Error  : {st.get('last_error')}")
        except Exception as exc:
            print(f"Last Sync   : ERROR reading {last_p}: {exc}")
    else:
        print("Last Sync   : never")

    try:
        print(f"Secrets     : {describe_secret_backend(cfg, forbidden_repo_dir=repo_dir)}")
    except Exception as exc:
        print(f"Secrets     : ERROR ({exc})")

    sessions, stats = load_index(repo_dir)
    humans = sum(1 for r in sessions.values() if r.get("category") == "human")
    digests = sum(1 for r in sessions.values() if r.get("category") == "subagent_resources")
    print(f"Cold Index  : {humans} human sessions, {digests} subagent digests ({fmt_bytes(int(stats.get('totalReclaimedBytes', 0)))} reclaimed)")

    print("\nHarnesses:")
    for name, cls in ALL_ADAPTERS.items():
        adapter = cls()
        enabled = bool(((cfg.get("harnesses") or {}).get(name) or {}).get("enabled", False))
        summ = adapter.status_summary(cfg)
        if summ.get("present"):
            print(
                f"  - {name:6s} [enabled={str(enabled):5s}] | {summ.get('sessions_on_disk', 0)} sessions, "
                f"{fmt_bytes(int(summ.get('total_bytes', 0)))} on disk ({summ.get('base_dir')})"
            )
        else:
            print(f"  - {name:6s} [enabled={str(enabled):5s}] | not detected")

    recent = read_recent_activity(state_dir, limit=5)
    if recent:
        print("\nRecent Activity:")
        for rec in recent:
            ts = rec.get("ts", "")
            st_l = rec.get("status", "?")
            trig = rec.get("trigger", "?")
            dur = f"{rec.get('duration_ms', 0)/1000:.1f}s" if "duration_ms" in rec else "—"
            rss = f"{rec.get('rss_peak_mb')}MB" if "rss_peak_mb" in rec else "—"
            freed = fmt_bytes(int(rec.get("freed_bytes", 0))) if "freed_bytes" in rec else "—"
            extra = rec.get("reason") or rec.get("pause_reason") or rec.get("error") or ""
            extra_s = f" | {extra[:70]}" if extra else ""
            print(f"  - {ts} [{st_l:10s}] trigger={trig:12s} dur={dur:6s} rss={rss:7s} freed={freed}{extra_s}")

    return 0


def cmd_config(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    sub = args.config_cmd

    if sub == "show":
        if args.key:
            try:
                val = get_by_dotpath(cfg, args.key)
            except KeyError as exc:
                print(str(exc), file=sys.stderr)
                return 2
            print(json.dumps(val, indent=2) if isinstance(val, (dict, list)) else val)
        else:
            print(json.dumps(cfg, indent=2))
        return 0

    if sub == "path":
        print(cfg_path)
        return 0

    if sub == "set":
        if args.key in TRUST_ROOT_KEYS and not getattr(args, "allow_trust_root", False):
            print(
                f"Refusing to modify trust-root key {args.key!r} without --allow-trust-root "
                f"(prevents unintended pivoting of vault/repo/harness boundaries).",
                file=sys.stderr,
            )
            return 2
        try:
            val = set_by_dotpath(cfg, args.key, args.value)
            save_config(cfg, cfg_path)
        except (KeyError, ValueError) as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return 2
        if args.key.startswith(("archive.", "vault_path", "secrets.")):
            _refresh_installed_rules_if_present(cfg, cfg_path)
        print(f"Updated {args.key} = {val!r} in {cfg_path}")
        return 0

    if sub == "protect":
        prot = cfg["protection"]
        changed = False
        for pat in args.add_pattern or []:
            if add_unique(prot["protected_title_patterns"], pat):
                changed = True
                print(f"Added protected title pattern: {pat!r}")
        for pat in args.remove_pattern or []:
            if pat in prot["protected_title_patterns"]:
                prot["protected_title_patterns"].remove(pat)
                changed = True
                print(f"Removed protected title pattern: {pat!r}")
        for cid in args.add_id or []:
            if add_unique(prot["protected_ids"], cid):
                changed = True
                print(f"Added protected ID: {cid}")
        for cid in args.remove_id or []:
            if cid in prot["protected_ids"]:
                prot["protected_ids"].remove(cid)
                changed = True
                print(f"Removed protected ID: {cid}")
        if changed:
            save_config(cfg, cfg_path)
        else:
            print(json.dumps(prot, indent=2))
        return 0

    if sub == "harness":
        if args.name not in ALL_ADAPTERS:
            print(f"Unknown harness: {args.name} (expected one of {', '.join(ALL_ADAPTERS)})", file=sys.stderr)
            return 2
        cfg["harnesses"][args.name]["enabled"] = args.action == "enable"
        save_config(cfg, cfg_path)
        print(f"Harness {args.name!r} set to enabled={cfg['harnesses'][args.name]['enabled']} in {cfg_path}")
        return 0

    return 1


def cmd_vault(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    repo_dir = os.path.expanduser(cfg["archive"]["local_repo"])
    bname = normalize_backend_name(cfg)

    if args.vault_cmd == "status":
        try:
            print(describe_secret_backend(cfg, forbidden_repo_dir=repo_dir))
            return 0
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Secrets status error: {exc}", file=sys.stderr)
            return 2

    if args.vault_cmd == "export-bitwarden":
        is_tty = bool(sys.stdin.isatty() and sys.stdout.isatty())
        allow_lookup = bool((cfg.get("secrets") or {}).get("allow_lookup", False))
        if not is_tty and not (allow_lookup and getattr(args, "reveal", False)):
            print(
                "Refusing non-interactive plaintext Bitwarden export without secrets.allow_lookup=true and --reveal "
                "(run interactively from a terminal to migrate a local vault).",
                file=sys.stderr,
            )
            return 2
        src = args.source or cfg["vault_path"]
        try:
            cnt, dest = export_local_vault_to_bitwarden_json(
                src, args.dest, folder_name=args.folder, forbidden_repo_dir=repo_dir
            )
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Export error: {exc}", file=sys.stderr)
            return 2
        print(
            f"Exported {cnt} secret(s) to Bitwarden JSON: {dest} (chmod 600). "
            f"Import via Bitwarden -> Tools -> Import Data -> Bitwarden (json), then delete {dest}."
        )
        return 0

    try:
        backend = create_secret_backend(cfg, forbidden_repo_dir=repo_dir)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"Secrets backend error: {exc}", file=sys.stderr)
        return 2

    if args.vault_cmd == "list":
        if not backend.stores_secrets:
            print("Secrets: backend=none (redact-only; zero secrets stored in kanzetl).")
            return 0
        if not backend.supports_list:
            print(
                f"Secret listing is not supported for {backend.health_summary()} "
                f"(inspect items directly in your keyring/password manager)."
            )
            return 0
        try:
            refs = backend.list_refs()
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"List error: {exc}", file=sys.stderr)
            return 2
        print(f"Secrets ({backend.health_summary()}): {len(refs)} ref(s)")
        for item in refs:
            ref = str(item.get("ref") or "")
            occs = int(item.get("occurrences", 1))
            sample_title = scrub_text(str(item.get("sample_title") or ""))[:45]
            print(f"  {ref:34s} ({occs} occ)  {sample_title}")
        return 0

    if args.vault_cmd == "lookup":
        if not backend.supports_lookup:
            print(
                f"Secret lookup is disabled for backend={bname!r} "
                f"(redact-only or write-only; retrieve credentials directly from your password manager).",
                file=sys.stderr,
            )
            return 2
        if not sys.stdout.isatty() and not getattr(args, "reveal", False):
            print(
                "Refusing to reveal plaintext secret to non-TTY stdout without --reveal "
                "(guards against accidental capture in agent transcripts).",
                file=sys.stderr,
            )
            return 2
        try:
            matches = backend.lookup(args.ref)
        except (ValueError, RuntimeError, OSError) as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if not matches:
            print(
                f"No secret found matching exact ref/hash8 {args.ref!r} "
                f"(use `kanzetl vault list` to find the exact LABEL#hash8).",
                file=sys.stderr,
            )
            return 1
        out_items = []
        include_ctx = bool(getattr(args, "with_context", False))
        for m in matches:
            item = dict(m)
            if not include_ctx:
                item["occurrences"] = [
                    {k: v for k, v in occ.items() if k != "context"}
                    for occ in (m.get("occurrences") or [])
                    if isinstance(occ, dict)
                ]
            out_items.append(item)
        print(json.dumps(out_items if len(out_items) > 1 else out_items[0], indent=2))
        return 0

    if args.vault_cmd == "migrate":
        if not isinstance(backend, LocalFileSecretBackend):
            print(
                f"`kanzetl vault migrate` requires secrets.backend='local_file' (current: {bname!r}).",
                file=sys.stderr,
            )
            return 2
        try:
            added = backend.merge_from_file(args.source)
            backend.save(force=added > 0)
        except (ValueError, RuntimeError, OSError) as exc:
            print(f"Migrate error: {exc}", file=sys.stderr)
            return 2
        print(
            f"Imported {added} secret(s) from {args.source} -> {backend.vault_path} "
            f"(total={len(backend.entries)}, chmod 600)"
        )
        return 0

    return 1


def cmd_query(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    if args.sync:
        try:
            validate_config_security(cfg, require_remote=True)
        except ValueError as exc:
            print(f"Query sync error: {exc}", file=sys.stderr)
            return 2
    remote_url, _, branch = resolve_archive_remote(cfg)
    state_dir = os.path.expanduser(cfg.get("state_dir", "~/.config/kanzetl/state"))
    lock_path = os.path.join(state_dir, "kanzetl.lock")
    res = query_archive(
        repo_dir=cfg["archive"]["local_repo"],
        github_repo=cfg["archive"].get("github_repo", ""),
        query=" ".join(args.terms).strip(),
        project=args.project,
        harness=args.harness,
        artifacts_only=args.artifacts_only,
        sync=args.sync,
        limit=args.limit,
        lock_path=lock_path,
        remote_url=remote_url,
        branch=branch,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(format_query_results(res))
    return 0


def cmd_rebuild_index(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    validate_config_security(cfg, require_remote=bool(args.push or not args.no_pull))
    repo_dir = os.path.expanduser(cfg["archive"]["local_repo"])
    github_repo = cfg["archive"].get("github_repo", "")
    remote_url, display_url, branch = resolve_archive_remote(cfg)
    bname = normalize_backend_name(cfg)
    vault_path = os.path.expanduser(cfg["vault_path"])
    state_dir = os.path.expanduser(cfg.get("state_dir", "~/.config/kanzetl/state"))
    lock = ExclusiveLock(os.path.join(state_dir, "kanzetl.lock"))
    if not lock.try_acquire():
        print("Another kanzetl sync/index process is currently running; retry shortly.", file=sys.stderr)
        return 1
    try:
        ensure_repo_ready(
            repo_dir,
            github_repo,
            pull=not args.no_pull,
            require_clean=False,
            remote_url=remote_url,
            branch=branch,
        )
        sessions, stats, pruned = enrich_and_prune_index(repo_dir, cfg, prune_noise=args.prune_noise)
        rebuild_index_files(
            repo_dir,
            sessions,
            stats,
            github_repo,
            state_dir=state_dir,
            secret_backend=bname,
            remote_url=remote_url,
            branch=branch,
        )
        write_pointer_file(
            cfg["archive"]["pointer_file"],
            repo_dir,
            github_repo,
            cfg["vault_path"],
            sessions,
            stats,
            secret_backend=bname,
            remote_url=remote_url,
            branch=branch,
        )
        print(f"Rebuilt index: {len(sessions)} entries ({len(pruned)} noise entries pruned).")
        if args.push:
            msg = (
                f"chore(index): prune {len(pruned)} eval/blank noise entries & enrich project/artifact cold-storage index"
                if pruned
                else "chore(index): rebuild enriched project/artifact cold-storage index"
            )
            sha = commit_and_push_verified(
                repo_dir,
                msg,
                github_repo=github_repo,
                vault_path=vault_path,
                remote_url=remote_url,
                branch=branch,
            )
            print(f"Pushed & verified -> {display_url or remote_url} ({branch}@{sha[:10]})")
        return 0
    finally:
        lock.release()


def cmd_init(args: argparse.Namespace) -> int:
    """First-run onboarding: configure any private Git remote (GitHub/GitLab/Codeberg/Forgejo/SSH/HTTPS/bare) & hooks."""
    cfg, cfg_path = load_config(args.config)
    try:
        new_remote_url, new_gh_short = normalize_remote_input(args.repo)
    except ValueError as exc:
        print(f"Init error: {exc}", file=sys.stderr)
        return 2

    existed = os.path.isfile(cfg_path)
    if existed:
        # Prevent `kanzetl init` from silently pivoting trust roots on an already-initialized config
        prev_remote, _, prev_branch = resolve_archive_remote(cfg)
        prev_local = str((cfg.get("archive") or {}).get("local_repo") or "")
        prev_backend = normalize_backend_name(cfg)
        prev_store = list(((cfg.get("secrets") or {}).get("command") or {}).get("store") or [])
        req_branch = (getattr(args, "branch", None) or "").strip()
        mutates_trust = (
            (prev_remote and prev_remote != new_remote_url)
            or (req_branch and req_branch != prev_branch)
            or (args.local_repo and os.path.expanduser(args.local_repo) != os.path.expanduser(prev_local))
            or (getattr(args, "secrets_backend", None) and args.secrets_backend != prev_backend)
            or (getattr(args, "command_store", None) and list(args.command_store) != prev_store)
        )
        if mutates_trust and not getattr(args, "allow_trust_root", False):
            print(
                f"Refusing to overwrite trust-root settings in existing config {cfg_path} without --allow-trust-root.",
                file=sys.stderr,
            )
            return 2

    try:
        cfg["archive"]["remote_url"] = new_remote_url
        cfg["archive"]["github_repo"] = new_gh_short
        if getattr(args, "branch", None):
            set_by_dotpath(cfg, "archive.branch", args.branch)
        if args.local_repo:
            set_by_dotpath(cfg, "archive.local_repo", args.local_repo)
        if getattr(args, "command_store", None):
            cfg["secrets"]["command"]["store"] = list(args.command_store)
        if getattr(args, "secrets_backend", None):
            set_by_dotpath(cfg, "secrets.backend", args.secrets_backend)
        for pat in args.protect or []:
            add_unique(cfg["protection"]["protected_title_patterns"], pat)
        validate_config_security(cfg, require_remote=True)
    except (KeyError, ValueError) as exc:
        print(f"Init error: {exc}", file=sys.stderr)
        return 2

    bname = normalize_backend_name(cfg)
    remote_url, display_url, branch = resolve_archive_remote(cfg)
    if bname == "local_file":
        ensure_private_dir(os.path.dirname(os.path.expanduser(cfg["vault_path"])), mode=0o700)
    ensure_private_dir(os.path.expanduser(cfg["state_dir"]), mode=0o700)
    save_config(cfg, cfg_path)
    _refresh_installed_rules_if_present(cfg, cfg_path)
    print(f"Initialized kanzetl config: {cfg_path}")
    print(f"  Private Git remote   : {remote_url} (branch={branch})")
    if display_url and display_url != remote_url:
        print(f"  Web URL              : {display_url}")
    print(f"  Local archive clone  : {os.path.expanduser(cfg['archive']['local_repo'])}")
    print(f"  Secrets backend      : {bname} ({'redact-only; zero local secret storage' if bname == 'none' else 'opt-in secret backend'})")

    installed_any = False
    install_target = args.install
    if install_target:
        bin_path = _default_bin_path()
        if install_target == "auto":
            targets = [name for name, adapter_cls in ALL_ADAPTERS.items() if adapter_cls().detect(cfg)]
            if not targets:
                print("  No supported coding harnesses detected locally (agy, claude, codex).")
        elif install_target == "all":
            targets = list(ALL_ADAPTERS.keys())
        else:
            targets = [install_target]

        for t in targets:
            if t == "agy":
                res = install_agy(cfg, bin_path, plugins_dir=args.agy_plugins_dir or "~/.gemini/config/plugins", cfg_path=cfg_path)
                cfg["harnesses"]["agy"]["enabled"] = True
                print(f"Installed agy plugin: {res}")
                installed_any = True
            elif t == "claude":
                res = install_claude(cfg, bin_path, claude_dir=args.claude_dir or "~/.claude", cfg_path=cfg_path)
                cfg["harnesses"]["claude"]["enabled"] = True
                print(f"Installed claude hooks & CLAUDE.md pointer: {res}")
                installed_any = True
            elif t == "codex":
                res = install_codex(cfg, bin_path, codex_dir=args.codex_dir or "~/.codex", cfg_path=cfg_path)
                cfg["harnesses"]["codex"]["enabled"] = True
                print(f"Installed codex hooks & AGENTS.md pointer: {res}")
                installed_any = True
        if installed_any:
            save_config(cfg, cfg_path)

    print("\nNext steps:")
    step = 1
    if new_gh_short and not remote_url.startswith("https://"):
        print(f"  {step}. Ensure private GitHub repo exists (with SSH key & github.com in ~/.ssh/known_hosts):")
        print(f"       gh repo create {new_gh_short} --private")
    elif remote_url.startswith("https://"):
        print(f"  {step}. Ensure private repo exists at {remote_url} with a non-interactive Git credential helper (e.g. `gh auth setup-git` or OS keychain).")
    elif remote_url.startswith(("/", "~", "file://")):
        print(f"  {step}. Ensure bare Git repo exists at {remote_url} (e.g. `git init --bare -b {branch} {remote_url}`).")
    else:
        print(f"  {step}. Ensure private Git repo exists at {remote_url} (with SSH key & host key in ~/.ssh/known_hosts).")
    step += 1
    if not installed_any:
        print(f"  {step}. Wire your harness hooks: kanzetl install agy   # or claude | codex | all")
        step += 1
    print(f"  {step}. Preview safely: kanzetl status && kanzetl sync --dry-run")
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    save_config(cfg, cfg_path)
    bin_path = _default_bin_path()
    targets = list(ALL_ADAPTERS.keys()) if args.target == "all" else [args.target]
    for t in targets:
        if t == "agy":
            res = install_agy(cfg, bin_path, plugins_dir=args.agy_plugins_dir or "~/.gemini/config/plugins", cfg_path=cfg_path)
            cfg["harnesses"]["agy"]["enabled"] = True
            print(f"Installed agy plugin: {res}")
        elif t == "claude":
            res = install_claude(cfg, bin_path, claude_dir=args.claude_dir or "~/.claude", cfg_path=cfg_path)
            cfg["harnesses"]["claude"]["enabled"] = True
            print(f"Installed claude hooks & CLAUDE.md pointer: {res}")
        elif t == "codex":
            res = install_codex(cfg, bin_path, codex_dir=args.codex_dir or "~/.codex", cfg_path=cfg_path)
            cfg["harnesses"]["codex"]["enabled"] = True
            print(f"Installed codex hooks & AGENTS.md pointer: {res}")
    save_config(cfg, cfg_path)
    return 0


def cmd_uninstall(args: argparse.Namespace) -> int:
    cfg, cfg_path = load_config(args.config)
    targets = list(ALL_ADAPTERS.keys()) if args.target == "all" else [args.target]
    for t in targets:
        if t == "agy":
            print(f"Uninstalled agy plugin: {uninstall_agy(plugins_dir=args.agy_plugins_dir or '~/.gemini/config/plugins')}")
            cfg["harnesses"]["agy"]["enabled"] = False
        elif t == "claude":
            print(f"Uninstalled claude integration: {uninstall_claude(claude_dir=args.claude_dir or '~/.claude')}")
            cfg["harnesses"]["claude"]["enabled"] = False
        elif t == "codex":
            print(f"Uninstalled codex integration: {uninstall_codex(codex_dir=args.codex_dir or '~/.codex')}")
            cfg["harnesses"]["codex"]["enabled"] = False
    save_config(cfg, cfg_path)
    return 0


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--config", default=argparse.SUPPRESS, help="Path to config.json (default: ~/.config/kanzetl/config.json)")

    p = argparse.ArgumentParser(prog="kanzetl", description="Harness-agnostic cold-storage archiver & context retriever.")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--config", default=None, help="Path to config.json (default: ~/.config/kanzetl/config.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    pinit = sub.add_parser("init", parents=[common], help="Initialize ~/.config/kanzetl/config.json for any private Git archive remote")
    pinit.add_argument("--repo", required=True, help="Git remote URL (git@gitlab.com:u/r.git, https://codeberg.org/u/r.git, ssh://..., /path/to/bare.git) or GitHub owner/repo shorthand")
    pinit.add_argument("--branch", default=None, help="Git archive branch name (default: main)")
    pinit.add_argument("--local-repo", help="Optional local clone directory (default: ~/.local/share/kanzetl/archive-repo)")
    pinit.add_argument(
        "--secrets-backend",
        default=None,
        help="Optional secret backend: none (default redact-only), bitwarden, keychain, local_file, command, or plugin:<name>",
    )
    pinit.add_argument(
        "--command-store",
        nargs="+",
        default=None,
        help="Store plugin executable argv when using --secrets-backend command (e.g. /usr/local/bin/my-plugin store)",
    )
    pinit.add_argument("--allow-trust-root", action="store_true", help="Required when overwriting trust-root keys in an existing config")
    pinit.add_argument("--protect", action="append", help="Protected title pattern to never cull (repeatable)")
    pinit.add_argument("--install", choices=[*ALL_ADAPTERS.keys(), "all", "auto"], help="Optionally install hooks/rules (auto installs detected harnesses)")
    pinit.add_argument("--agy-plugins-dir", help=argparse.SUPPRESS)
    pinit.add_argument("--claude-dir", help=argparse.SUPPRESS)
    pinit.add_argument("--codex-dir", help=argparse.SUPPRESS)

    sub.add_parser("status", parents=[common], help="Show config, live pressure, disk headroom, health, secret backend, and harness footprints")

    ps = sub.add_parser("sync", parents=[common], help="Archive eligible sessions to GitHub, redact/forward secrets, and cull locally")
    ps.add_argument("--harness", action="append", help="Limit to agy, claude, codex, or all")
    ps.add_argument("--dry-run", action="store_true", help="Inspect eligible sessions without modifying anything")
    ps.add_argument("--archive-only", action="store_true", help="Archive and push without deleting locally")
    ps.add_argument("--background", action="store_true", help="Launched detached from a harness hook")
    ps.add_argument("--trigger", default="manual", choices=["manual", "scheduled", "low_disk", "critical_disk"], help="Trigger cause for telemetry/prioritization")
    ps.add_argument("--force", action="store_true", help="Run even if disabled in config")
    ps.add_argument("--exclude-id", action="append", default=[], help="Extra session ID to protect")

    pq = sub.add_parser("query", parents=[common], help="Search indexed cold storage (Map: index.json -> Territory: git grep)")
    pq.add_argument("terms", nargs="*", help="Search keywords")
    pq.add_argument("--project", help="Filter by project/repo name")
    pq.add_argument("--harness", choices=list(ALL_ADAPTERS.keys()), help="Filter by harness")
    pq.add_argument("--artifacts-only", action="store_true", help="Only match sessions with markdown artifacts")
    pq.add_argument("--sync", action="store_true", help="Run git pull --ff-only before searching")
    pq.add_argument("--limit", type=int, default=10, help="Max results to return")
    pq.add_argument("--json", action="store_true", help="Emit JSON output")

    pc = sub.add_parser("config", parents=[common], help="Inspect or update ~/.config/kanzetl/config.json")
    pc_sub = pc.add_subparsers(dest="config_cmd", required=True)
    pc_show = pc_sub.add_parser("show", parents=[common], help="Show full config or a dot-path key")
    pc_show.add_argument("key", nargs="?")
    pc_sub.add_parser("path", parents=[common], help="Print resolved config file path")
    pc_set = pc_sub.add_parser("set", parents=[common], help="Set a config value by dot-path (e.g. retention_days.human 14)")
    pc_set.add_argument("key")
    pc_set.add_argument("value")
    pc_set.add_argument("--allow-trust-root", action="store_true", help="Explicitly authorize mutating trust-root paths/remotes")
    pc_prot = pc_sub.add_parser("protect", parents=[common], help="Manage protected title patterns and session IDs")
    pc_prot.add_argument("--add-pattern", action="append")
    pc_prot.add_argument("--remove-pattern", action="append")
    pc_prot.add_argument("--add-id", action="append")
    pc_prot.add_argument("--remove-id", action="append")
    pc_h = pc_sub.add_parser("harness", parents=[common], help="Enable or disable a harness")
    pc_h.add_argument("action", choices=["enable", "disable"])
    pc_h.add_argument("name", choices=list(ALL_ADAPTERS.keys()))

    pv = sub.add_parser("vault", parents=[common], help="Manage optional pluggable secret backend (default: none / redact-only)")
    pv_sub = pv.add_subparsers(dest="vault_cmd", required=True)
    pv_sub.add_parser("status", parents=[common], help="Show active secret backend status")
    pv_sub.add_parser("list", parents=[common], help="List secret ref IDs and counts (never prints raw values)")
    pv_lu = pv_sub.add_parser("lookup", parents=[common], help="Look up original secret value by exact ref ID (requires secrets.allow_lookup=true)")
    pv_lu.add_argument("ref")
    pv_lu.add_argument("--reveal", action="store_true", help="Required when outputting plaintext secrets to non-TTY stdout")
    pv_lu.add_argument("--with-context", action="store_true", help="Include scrubbed context snippets in lookup output")
    pv_mig = pv_sub.add_parser("migrate", parents=[common], help="Merge entries from a legacy vault JSON file into local_file backend")
    pv_mig.add_argument("source")
    pv_exp = pv_sub.add_parser("export-bitwarden", parents=[common], help="Export a local vault JSON file to a chmod-600 Bitwarden JSON import file")
    pv_exp.add_argument("dest", help="Output path for chmod-600 Bitwarden JSON import file")
    pv_exp.add_argument("--source", help="Source local vault path (defaults to configured vault_path)")
    pv_exp.add_argument("--folder", default="Kanzetl Imported", help="Bitwarden folder name for imported items")
    pv_exp.add_argument("--reveal", action="store_true", help="Required alongside secrets.allow_lookup=true for non-interactive exports")

    pr = sub.add_parser("rebuild-index", parents=[common], help="Enrich existing cold-storage index with projects/artifacts/auto-titles")
    pr.add_argument("--prune-noise", action="store_true", help="Remove leaked eval/blank harness entries from sessions/")
    pr.add_argument("--push", action="store_true", help="Commit and push updated index to GitHub")
    pr.add_argument("--no-pull", action="store_true", help="Skip git pull before rebuilding")

    ph = sub.add_parser("hook", parents=[common], help="Internal fast lifecycle hook entrypoint (called by harness hooks)")
    ph.add_argument("harness", choices=list(ALL_ADAPTERS.keys()))

    for name in ("install", "uninstall"):
        pi = sub.add_parser(name, parents=[common], help=f"{name.title()} thin kanzetl hooks & rules for a harness")
        pi.add_argument("target", choices=[*ALL_ADAPTERS.keys(), "all"])
        pi.add_argument("--agy-plugins-dir", help=argparse.SUPPRESS)
        pi.add_argument("--claude-dir", help=argparse.SUPPRESS)
        pi.add_argument("--codex-dir", help=argparse.SUPPRESS)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "status":
        return cmd_status(args)
    if args.cmd == "sync":
        cfg, _ = load_config(args.config)
        return run_sync(
            cfg,
            harnesses_filter=args.harness,
            dry_run=args.dry_run,
            archive_only=args.archive_only,
            exclude_ids=args.exclude_id,
            force=args.force,
            background=args.background,
            trigger=args.trigger,
        )
    if args.cmd == "query":
        return cmd_query(args)
    if args.cmd == "config":
        return cmd_config(args)
    if args.cmd == "vault":
        return cmd_vault(args)
    if args.cmd == "rebuild-index":
        return cmd_rebuild_index(args)
    if args.cmd == "hook":
        return handle_hook_fast(args.harness, config_path=args.config, cli_bin=_default_bin_path())
    if args.cmd == "install":
        return cmd_install(args)
    if args.cmd == "uninstall":
        return cmd_uninstall(args)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
