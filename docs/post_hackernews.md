# Show HN: Kanzetl – Git cold storage for Antigravity, Claude Code, and Codex logs

Hello HN,

I built Kanzetl after my local agent folder reached 46 GB.

AI coding tools store large SQLite databases, raw tool outputs, screenshots, and short subagent runs on local disk. In my 46 GB folder, actual Markdown plans and reports used less than 7 MB. The rest was temporary media, raw logs, and completed subagent state.

Kanzetl moves important history to a private GitHub repository and deletes old local files. It uses only the Python 3 standard library and git. It requires no external packages, no vector database, and no LLM calls during archival.

How Kanzetl works:

1. Select high-signal records. Kanzetl streams clean user and assistant dialogues as Markdown, copies Markdown artifacts, and writes a JSON catalog with detected project names. For subagents, it extracts only final deliverables and artifacts. It deletes automated warmup and test runs locally without uploading them.

2. Redact secrets before upload (with optional pluggable secret backends). Kanzetl scans exported files for API keys, tokens, passwords, and private keys, replaces each match with `[REDACTED:<LABEL>#<hash8>]`, and verifies zero leaks before Git push. By default (`secrets.backend = "none"`), Kanzetl stores zero secrets on disk. Users who want to retain scrubbed credentials can opt into write-only backends (`bitwarden`, `keychain`, `local_file`, external stdin-JSON `command` plugins for 1Password/`pass`/`sops`, or Python entry-point plugins).

3. Verify upload before deletion. Kanzetl pulls remote changes, commits in batches, pushes to origin/main over non-interactive SSH, and checks that HEAD matches origin/main through git ls-remote. It deletes local sessions only after that check passes. It skips active/open sessions, sessions modified in the last 24 hours, pinned sessions, starred sessions, and configured title patterns.

4. Non-interrupting hooks and host pressure guards. `SessionStart` hooks inject live `<kanzetl-status>` workspace archive matches without starting disk work; `Stop` hooks verify idle state, host VM/thermal/CPU pressure, and available disk space before starting a low-priority (`nice 19`, disk-throttled, memory-capped) background sync. It works beside Sulcus, mem0, Supermemory, Honcho, or no memory system.

On my machine, the first run reduced local storage from 46 GB to 17 GB while archiving 199 human sessions and 222 subagent deliverables into 20 MB of searchable Markdown.

Adapters are implemented for Antigravity (`agy`), Claude Code (`~/.claude/projects`), and OpenAI Codex (`~/.codex/sessions`), and it installs cleanly via `brew install digitalforgeca/tap/kanzetl` or `pipx`.

I welcome technical feedback on the adapter design, hook contracts, and pluggable secret backend protocol.
