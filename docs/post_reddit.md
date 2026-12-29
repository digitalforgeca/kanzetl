# I built Kanzetl: zero-dependency Git cold storage for Antigravity, Claude Code, and Codex sessions (46 GB -> 17 GB)

## Problem

AI coding harnesses collect large amounts of local session data over a few months. My Antigravity folder reached 46 GB across more than 3,200 session databases and 300,000 files. Only 6.75 MB of that folder held actual Markdown plans and walkthroughs.

I wanted to free local disk space, keep important session history searchable, and avoid pushing credentials into Git.

## What Kanzetl Does

**Kanzetl** (*Kanz* [Arabic: treasure store] + *Tsetl* [Yiddish: index card]) is a zero-dependency Python 3 CLI and hook bundle. It supports **Antigravity (`agy`)**, **Claude Code (`claude`)**, and **OpenAI Codex (`codex`)**.

- **Keeps important content only**: Streams clean human `dialogue.md` files in O(1) RAM, copies Markdown artifacts into `artifacts/`, and groups final subagent deliverables by root session. Excludes raw tool logs, temporary media, and automated warmup runs from Git.
- **Redacts secrets by default + pluggable secret backends**: Replaces detected keys, tokens, and passwords with `[REDACTED:<LABEL>#<hash8>]` and runs a second-pass leak verifier before commit. Defaults to `secrets.backend = "none"` (stores zero secrets in Kanzetl), with optional write-only backends for Bitwarden (`bw`), OS Keychain, local `chmod 600` JSON, external stdin-JSON `command` plugins (1Password/`pass`/`sops`/Vault), or Python entry points.
- **Works with any Git host or transport**: Archives to GitHub, GitLab, Codeberg, Forgejo/Gitea, Bitbucket, self-hosted SSH, HTTPS (with credential helpers, rejecting inline URL passwords), or a local bare/NAS repository on any branch.
- **Verifies remote storage first**: Runs `git pull --ff-only`, pushes to your private Git remote, and checks `HEAD == origin/<branch>` via `git ls-remote` before deleting any local session.
- **Protects active and sensitive chats**: Skips running/open sessions (`lsof` fail-closed), sessions modified in the last 24 hours, pinned or starred sessions, and configurable title patterns.
- **Monitors system pressure & low disk space**: `SessionStart` injects `<kanzetl-status>` workspace matches without starting disk work; `Stop` checks idle state, host CPU/VM/thermal pressure, and available disk space before starting low-priority background syncs.
- **Works with any memory layer**: Uses no vendor SDK. Installs a short instruction block so any agent can fall back to cold storage when context is absent from Sulcus, mem0, Supermemory, Honcho, or the workspace.

## Real Results

- Local storage dropped from **46 GB to 17 GB** (~29 GB freed).
- **199** human sessions, **173** Markdown artifacts, and **222** subagent deliverables compressed into **20 MB** of plain Markdown in a private GitHub repository.

## Install & Commands

```bash
# Install via Homebrew (macOS & Linux)
brew install digitalforgeca/tap/kanzetl

# Initialize with any private Git remote (GitHub shorthand, GitLab/Codeberg/SSH, HTTPS, or bare path) and wire hooks
kanzetl init --repo git@gitlab.com:<you>/agent-archive.git --install auto

# Search the project index and full archive text
kanzetl query "migration plan" --project my-app --artifacts-only

# Check live pressure, disk headroom, and harness footprints
kanzetl status

# Change settings in ~/.config/kanzetl/config.json from any shell
kanzetl config set retention_days.human 14
kanzetl config protect --add-pattern "Confidential"
kanzetl vault status
```

Happy to hear how others manage long-term cold storage and log cleanup across multiple coding harnesses.
