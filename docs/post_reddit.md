# I built Kanzetl: zero-dependency Git cold storage for Antigravity, Claude Code, and Codex sessions (46 GB -> 17 GB)

## Problem

AI coding harnesses collect large amounts of local session data over a few months. My Antigravity folder reached 46 GB across more than 3,200 session databases and 300,000 files. Only 6.75 MB of that folder held actual Markdown plans and walkthroughs.

I wanted to free local disk space, keep important session history searchable, and avoid losing credentials that appeared in old chats.

## What Kanzetl Does

**Kanzetl** (*Kanz* [Arabic: treasure store] + *Tsetl* [Yiddish: index card]) is a zero-dependency Python 3 CLI and hook bundle. It supports **Antigravity (`agy`)**, **Claude Code (`claude`)**, and **OpenAI Codex (`codex`)**.

- **Keeps important content only**: Exports clean human `dialogue.md` files, copies Markdown artifacts into `artifacts/`, and groups final subagent deliverables by root session. It excludes raw tool logs, temporary media, and automated warmup runs from Git.
- **Separates secrets locally**: Replaces detected keys, tokens, and passwords with `[REDACTED:<LABEL>#<hash8>]` before commit. Saves original values locally in `~/.config/kanzetl/vault/secrets_vault.json` (`chmod 600` with a `.bak` copy, strictly outside the Git repository).
- **Verifies remote storage first**: Runs `git pull --ff-only`, pushes to a private GitHub repository, and checks `HEAD == origin/main` via `git ls-remote` before deleting any local session.
- **Protects active and sensitive chats**: Skips running sessions, sessions modified in the last 24 hours, pinned or starred sessions, and configurable title patterns (for example, tax or legal chats).
- **Works with any memory layer**: Uses no vendor SDK. Installs a short instruction block so any agent can fall back to cold storage when context is absent from Sulcus, mem0, Supermemory, Honcho, or the workspace.
- **Runs automatically**: Non-blocking `SessionStart` and `Stop` hooks check a 24-hour interval (with 60-minute failure backoff and POSIX `flock`) in under 20 ms.

## Real Results

- Local storage dropped from **46 GB to 17 GB** (~29 GB freed).
- **199** human sessions, **173** Markdown artifacts, and **222** subagent deliverables compressed into **20 MB** of plain Markdown in a private GitHub repository.

## Commands

```bash
# Search the project index and full archive text
kanzetl query "migration plan" --project my-app --artifacts-only

# Check local disk usage across harnesses
kanzetl status

# Change settings in ~/.config/kanzetl/config.json from any shell
kanzetl config set retention_days.human 14
kanzetl config protect --add-pattern "Confidential"

# Read a separated secret locally by reference tag
kanzetl vault lookup <LABEL#hash8>

# Install hooks and rules for a harness
kanzetl install agy      # or claude | codex | all
```

Happy to hear how others manage long-term cold storage and log cleanup across multiple coding harnesses.
