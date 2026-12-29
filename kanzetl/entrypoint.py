"""Fast CLI entrypoint shared by bin/kanzetl, Homebrew, and pyproject.toml [project.scripts].

Bypasses heavy CLI imports (argparse, regex compilations, adapters, git/runner modules)
on hot `kanzetl hook <harness>` invocations while preserving full flag parity (--help,
--config=/path, etc.).
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional


def _parse_fast_hook_argv(argv: List[str]) -> Optional[tuple[str, Optional[str]]]:
    """Return (harness, config_path) ONLY for exact hook invocations (never swallow --help/unknown flags)."""
    cfg_path: Optional[str] = None
    harness: Optional[str] = None
    i = 0
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok in ("-h", "--help", "-V", "--version"):
            return None
        if tok == "--config":
            if i + 1 >= n:
                return None
            cfg_path = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--config="):
            cfg_path = tok[len("--config=") :]
            i += 1
            continue
        if tok == "hook" and harness is None:
            if i + 1 >= n:
                return None
            cand = argv[i + 1]
            if cand not in ("agy", "claude", "codex"):
                return None
            harness = cand
            i += 2
            continue
        # Any extra/unknown token -> fall through to full argparse CLI
        return None
    if harness is None:
        return None
    return harness, cfg_path


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parsed = _parse_fast_hook_argv(raw_argv)
    if parsed is not None:
        harness, cfg_path = parsed
        from .hook_fast import handle_hook_fast

        argv0 = sys.argv[0] if sys.argv else ""
        cli_bin = os.path.abspath(argv0) if argv0 and os.sep in argv0 else None
        return handle_hook_fast(harness, config_path=cfg_path, cli_bin=cli_bin)

    from .cli import main as cli_main

    return cli_main(argv)
