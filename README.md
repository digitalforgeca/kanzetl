# Kanzetl

<img src="https://img.shields.io/badge/Python-3%20Stdlib-3776AB?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python 3 Stdlib" width="176" height="28" /> <img src="https://img.shields.io/badge/Git-Cold%20Storage-F05032?style=for-the-badge&amp;logo=git&amp;logoColor=white" alt="Git Cold Storage" width="188" height="28" /> <img src="https://img.shields.io/badge/Git%20Host-Any%20Private%20Repo-181717?style=for-the-badge&amp;logo=git&amp;logoColor=white" alt="Any Private Git Repo" width="246" height="28" /> <img src="https://img.shields.io/badge/Markdown-Indexed-000000?style=for-the-badge&amp;logo=markdown&amp;logoColor=white" alt="Markdown Indexed" width="197" height="28" /> <img src="https://img.shields.io/badge/JSON-Catalog-000000?style=for-the-badge&amp;logo=json&amp;logoColor=white" alt="JSON Catalog" width="157" height="28" /> <img src="https://img.shields.io/badge/POSIX-flock-000000?style=for-the-badge&amp;logo=apple&amp;logoColor=white" alt="POSIX flock" width="145" height="28" />

<img src="https://img.shields.io/badge/Antigravity-agy-4285F4?style=for-the-badge&amp;logo=google&amp;logoColor=white" alt="Antigravity agy" width="175" height="28" /> <img src="https://img.shields.io/badge/Claude%20Code-Anthropic-D97757?style=for-the-badge&amp;logo=anthropic&amp;logoColor=white" alt="Claude Code" width="230" height="28" /> <img src="https://img.shields.io/badge/Codex-OpenAI-412991?style=for-the-badge&amp;logo=openai&amp;logoColor=white" alt="OpenAI Codex" width="141" height="28" /> <img src="https://img.shields.io/badge/Secrets-Pluggable%20Backends-2EA043?style=for-the-badge&amp;logo=gnuprivacyguard&amp;logoColor=white" alt="Pluggable Secret Backends" width="256" height="28" /> <img src="https://img.shields.io/badge/Dependencies-Zero-0E7490?style=for-the-badge" alt="Zero Dependencies" width="177" height="28" /> <img src="https://img.shields.io/badge/License-MIT-2563EB?style=for-the-badge" alt="MIT License" width="129" height="28" />

> **Kanz** (*Arabic*: treasure store) + **Tsetl** (*Yiddish*: index card)

## Purpose

Kanzetl archives old sessions from AI coding tools into any private Git repository.
It works with **GitHub, GitLab, Codeberg, Forgejo/Gitea, Bitbucket, self-hosted SSH Git servers, HTTPS remotes, or local bare/NAS repositories**.
It supports Antigravity (`agy`), Claude Code (`claude`), and OpenAI Codex (`codex`).
It frees local disk space and keeps important context available for future searches.
Kanzetl works with any active memory system, such as Sulcus, mem0, Supermemory, or Honcho.

## Installation

Requires Python 3.9+, `git` (SSH key + host in `~/.ssh/known_hosts`, or HTTPS with a non-interactive Git credential helper), and `lsof` (built into macOS; install `lsof` on minimal Linux for Claude Code/Codex open-file guards). Zero external Python packages.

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
pipx install git+https://github.com/digitalforgeca/kanzetl.git@v1.5.0
# or
uv tool install git+https://github.com/digitalforgeca/kanzetl.git@v1.5.0
```

### From Source

```bash
git clone https://github.com/digitalforgeca/kanzetl.git
mkdir -p ~/.local/bin
ln -sf "$PWD/kanzetl/bin/kanzetl" ~/.local/bin/kanzetl
```

## Quick Start

1. Create a **private** Git repository on your preferred Git service (or a bare repo on your NAS/server).

2. Initialize Kanzetl with **any** Git remote URL (or GitHub `owner/repo` shorthand) and wire your harness hooks:

```bash
# GitHub (SSH shorthand)
kanzetl init --repo <user>/agent-archive --install auto

# GitLab / Codeberg / Forgejo / Bitbucket (SSH)
kanzetl init --repo git@gitlab.com:<user>/agent-archive.git --install auto
kanzetl init --repo git@codeberg.org:<user>/agent-archive.git --install auto

# Self-hosted SSH (custom port + custom branch)
kanzetl init --repo ssh://git@git.example.com:2222/<user>/archive.git --branch archive --install auto

# HTTPS (uses your Git credential helper; inline credentials in URLs are rejected)
kanzetl init --repo https://gitlab.com/<user>/agent-archive.git --install auto

# Local / NAS bare Git repository
kanzetl init --repo /Volumes/NAS/agent-archive.git --install auto
```

3. Verify your configuration and preview safely before any files change:

```bash
kanzetl status
kanzetl sync --dry-run
```

To change the Git service, repository, or branch later:

```bash
kanzetl config set archive.remote_url git@codeberg.org:<user>/agent-archive.git --allow-trust-root
kanzetl config set archive.branch main --allow-trust-root
```

## Key Functions

- **Select important content**: Kanzetl stores human dialogues (`dialogue.md`), Markdown artifacts (`artifacts/*.md`), and final subagent deliverables (`subagent_resources/`).
- **Remove local noise**: Kanzetl deletes old automated runs, raw tool logs, and boilerplate subagent turns from local disk.
  It does not upload that noise to Git.
- **Work with any Git host or transport**: Supports SSH (`git@host:path`, `ssh://`), HTTPS (with credential helpers, blocking inline URL passwords), and local bare repositories on any branch. Disallows unsafe Git protocols (`ext::`, `fd::`, plaintext `http://`, `git://`).
- **Redact secrets by default — with pluggable secret backends**: Kanzetl replaces credentials in uploaded files with `[REDACTED:<LABEL>#<hash8>]` and verifies zero leaks before pushing.
  By default (`secrets.backend = "none"`), Kanzetl stores **zero** secrets on disk.
  Users who want to retain scrubbed credentials can opt into any pluggable backend (`bitwarden`, `keychain`, `local_file`, external `command` plugins, or Python entry-point plugins `plugin:<name>`).
- **Verify upload before deletion**: Kanzetl checks that local `HEAD` matches `origin/<branch>` through `git ls-remote` before it deletes any local session.
- **Protect active work**: Kanzetl skips active/open sessions (`lsof` fail-closed), sessions modified in the last 24 hours, pinned sessions, starred sessions, and protected title patterns.
- **Monitor system pressure and disk space**: `SessionStart` hooks inject live `<kanzetl-status>` context, low-disk alerts, and one-time banners in ~30–60 ms without starting disk work. `Stop` hooks check host CPU load, VM memory pressure, thermal state, and available disk space before starting low-priority (`nice 19`, disk-throttled, memory-capped) background syncs.
- **React early to low disk space**: When free space drops below threshold (`< 15 GB` or `< 10%`), Kanzetl wakes early with anti-thrashing exponential backoff, reclaims zero-git noise first, protects against `ENOSPC` git corruption (`>= 1024 MB` floor), and archives largest sessions first in micro-batches.
- **Watch its own footprint**: Every sync streams sessions in O(1) RAM, guards child process groups against zombies/hangs, auto-recovers interrupted transactions, enforces self-RSS ceilings (`256/384 MB`), and logs telemetry in `~/.config/kanzetl/state/activity.jsonl`.
- **Require no external packages**: Kanzetl uses only the Python 3 standard library and `git`.

## Pluggable Secret Backends

All secret backends default to **write-only** (`secrets.allow_lookup = false`), so agent hooks and sessions never read stored secrets back through Kanzetl unless you explicitly opt in.

| Backend | Behavior | Enable |
| :--- | :--- | :--- |
| `none` *(default)* | Redact-only (`[REDACTED:<LABEL>#<hash8>]`). Zero secret storage anywhere in Kanzetl. | Default |
| `bitwarden` | Forwards captured secrets write-only into a Bitwarden folder via `bw` CLI (stdin JSON, never `argv`). | `kanzetl config set secrets.backend bitwarden --allow-trust-root` |
| `keychain` | Stores write-only in macOS Keychain (`security -i`) or Linux Secret Service (`secret-tool`). | `kanzetl config set secrets.backend keychain --allow-trust-root` |
| `local_file` | Optional local `chmod 600` JSON vault (`~/.config/kanzetl/vault/secrets_vault.json`, outside Git). | `kanzetl config set secrets.backend local_file --allow-trust-root` |
| `command` | Universal external plugin protocol (`kanzetl-secrets/v1` JSON over stdin/stdout) for 1Password (`op`), `pass`, `sops`, Vault, or custom scripts. | Set `secrets.command.store` + `secrets.backend command` with `--allow-trust-root` |
| `plugin:<name>` | Third-party Python entry-point plugin registered under group `kanzetl.secret_backends`. | `kanzetl config set secrets.backend plugin:<name> --allow-trust-root` |

### External Command Plugin Protocol (`kanzetl-secrets/v1`)

Configure `secrets.command.store` as a JSON array of strings pointing to a trusted executable (never executed through a shell):

```bash
kanzetl config set secrets.command.store '["/usr/local/bin/my-secret-plugin", "store"]' --allow-trust-root
kanzetl config set secrets.backend command --allow-trust-root
```

Kanzetl writes JSON to `stdin`:

```json
{
  "protocol": "kanzetl-secrets/v1",
  "action": "store_batch",
  "entries": [
    {"ref": "OPENAI_OR_STRIPE_KEY#a1b2c3d4", "label": "OPENAI_OR_STRIPE_KEY", "value": "...", "occurrences": []}
  ]
}
```

Exit `0` on success (optionally printing `{"stored": 1}` to stdout). Leave `secrets.command.lookup` empty for strictly write-only storage.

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
kanzetl vault status
kanzetl vault export-bitwarden ~/bitwarden_import.json
kanzetl sync --dry-run
kanzetl install agy      # or claude | codex | all
kanzetl uninstall claude # non-destructive removal
```

## License

MIT — see [LICENSE](./LICENSE).
