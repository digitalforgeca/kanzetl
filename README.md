# Kanzetl

<img src="https://img.shields.io/badge/Python-3%20Stdlib-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3 Stdlib" width="176" height="28" /> <img src="https://img.shields.io/badge/Git-Cold%20Storage-F05032?style=for-the-badge&amp;logo=git&amp;logoColor=white" alt="Git Cold Storage" width="188" height="28" /> <img src="https://img.shields.io/badge/GitHub-Private%20Repo-181717?style=for-the-badge&amp;logo=github&amp;logoColor=white" alt="GitHub Private Repo" width="210" height="28" /> <img src="https://img.shields.io/badge/Markdown-Indexed-000000?style=for-the-badge&amp;logo=markdown&amp;logoColor=white" alt="Markdown Indexed" width="197" height="28" /> <img src="https://img.shields.io/badge/JSON-Catalog-000000?style=for-the-badge&amp;logo=json&amp;logoColor=white" alt="JSON Catalog" width="157" height="28" /> <img src="https://img.shields.io/badge/POSIX-flock-000000?style=for-the-badge&amp;logo=apple&amp;logoColor=white" alt="POSIX flock" width="145" height="28" />

<img src="https://img.shields.io/badge/Antigravity-agy-4285F4?style=for-the-badge&amp;logo=google&amp;logoColor=white" alt="Antigravity agy" width="175" height="28" /> <img src="https://img.shields.io/badge/Claude%20Code-Anthropic-D97757?style=for-the-badge&amp;logo=anthropic&amp;logoColor=white" alt="Claude Code" width="230" height="28" /> <img src="https://img.shields.io/badge/Codex-OpenAI-412991?style=for-the-badge&amp;logo=openai&amp;logoColor=white" alt="OpenAI Codex" width="141" height="28" /> <img src="https://img.shields.io/badge/Secret%20Vault-chmod%20600-2EA043?style=for-the-badge&amp;logo=gnuprivacyguard&amp;logoColor=white" alt="Secret Vault chmod 600" width="232" height="28" /> <img src="https://img.shields.io/badge/Dependencies-Zero-0E7490?style=for-the-badge" alt="Zero Dependencies" width="177" height="28" /> <img src="https://img.shields.io/badge/License-MIT-2563EB?style=for-the-badge" alt="MIT License" width="129" height="28" />

> **Kanz** (*Arabic*: treasure store) + **Tsetl** (*Yiddish*: index card)

## Purpose

Kanzetl archives old sessions from AI coding tools into a private GitHub repository.
It supports Antigravity (`agy`), Claude Code (`claude`), and OpenAI Codex (`codex`).
It frees local disk space and keeps important context available for future searches.
Kanzetl works with any active memory system, such as Sulcus, mem0, Supermemory, or Honcho.

## Installation

Requires Python 3.9+ and `git` (zero external Python packages).

### Homebrew (macOS & Linux)

```bash
brew tap digitalforgeca/tap
brew install kanzetl
```

Or in one command:

```bash
brew install digitalforgeca/tap/kanzetl
```

### pipx / uv

```bash
pipx install git+https://github.com/digitalforgeca/kanzetl.git@v1.3.0
# or
uv tool install git+https://github.com/digitalforgeca/kanzetl.git@v1.3.0
```

### From Source

```bash
git clone https://github.com/digitalforgeca/kanzetl.git
mkdir -p ~/.local/bin
ln -sf "$PWD/kanzetl/bin/kanzetl" ~/.local/bin/kanzetl
```

## Quick Start

1. Create a **private** GitHub repository for your personal session archive:

```bash
gh repo create <your-github-user>/agent-archive --private
```

2. Initialize Kanzetl and install thin hooks for your coding harness(es):

```bash
kanzetl init --repo <your-github-user>/agent-archive --install auto
# or install one harness explicitly:
kanzetl install agy      # or claude | codex | all
```

3. Verify your configuration and preview safely before any files change:

```bash
kanzetl status
kanzetl sync --dry-run
```

## Key Functions

- **Select important content**: Kanzetl stores human dialogues (`dialogue.md`), Markdown artifacts (`artifacts/*.md`), and final subagent deliverables (`subagent_resources/`).
- **Remove local noise**: Kanzetl deletes old automated runs, raw tool logs, and boilerplate subagent turns from local disk.
  It does not upload that noise to GitHub.
- **Separate secrets locally**: Kanzetl replaces credentials in uploaded files with `[REDACTED:<LABEL>#<hash8>]`.
  It saves the original values in `~/.config/kanzetl/vault/secrets_vault.json` (`0600`) with a `.bak` copy, strictly outside any Git repository.
- **Verify upload before deletion**: Kanzetl checks that local `HEAD` matches `origin/main` before it deletes any local session.
- **Protect active work**: Kanzetl skips active sessions, sessions modified in the last 24 hours, pinned sessions, starred sessions, and protected title patterns.
- **Monitor system pressure and disk space**: `SessionStart` hooks inject live `<kanzetl-status>` context, low-disk alerts, and one-time banners in ~26 ms without starting disk work. `Stop` hooks check host CPU load, VM memory pressure, thermal state, and available disk space before starting low-priority (`nice 19`, disk-throttled, memory-capped) background syncs.
- **React early to low disk space**: When free space drops below threshold (`< 15 GB` or `< 10%`), Kanzetl wakes early with anti-thrashing exponential backoff, reclaims zero-git noise first, protects against `ENOSPC` git corruption (`>= 1024 MB` floor), and archives largest sessions first in micro-batches.
- **Watch its own footprint**: Every sync streams sessions in O(1) RAM, guards child process groups against zombies/hangs, auto-recovers interrupted transactions, enforces self-RSS ceilings (`256/384 MB`), and logs telemetry in `~/.config/kanzetl/state/activity.jsonl`.
- **Require no external packages**: Kanzetl uses only the Python 3 standard library and `git`.

## Common Commands

Run these commands from any terminal or agent harness:

```bash
kanzetl --version
kanzetl status
kanzetl query "migration plan" --project my-app
kanzetl query --project my-app --artifacts-only --sync
kanzetl config show
kanzetl config set retention_days.human 14
kanzetl config protect --add-pattern "Confidential"
kanzetl vault list
kanzetl vault lookup <LABEL#hash8>
kanzetl sync --dry-run
kanzetl install agy      # or claude | codex | all
kanzetl uninstall claude # non-destructive removal
```

## License

MIT — see [LICENSE](./LICENSE).
