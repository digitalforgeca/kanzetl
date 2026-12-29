# Show HN: Kanzetl – Git cold storage for Antigravity, Claude Code, and Codex logs

Hello HN,

I built Kanzetl after my local AI coding folder grew to 46 GB.

AI coding tools save large SQLite databases, raw tool logs, screenshots, and short subagent runs on local disk.
In my 46 GB folder, Markdown plans and reports used less than 7 MB.
The rest was raw logs, temporary media, and finished subagent state.

Kanzetl moves useful session history to any private Git repository and deletes old local files.
It uses only the Python 3 standard library, `git`, and `lsof`.
It needs no external packages, no vector database, and no LLM calls.

Repo: https://github.com/digitalforgeca/kanzetl

How Kanzetl works:

1. Select useful records.
Kanzetl streams clean user and assistant dialogues to Markdown in O(1) RAM.
It copies Markdown artifacts and writes a JSON catalog with detected project names.
For subagents, it extracts only final deliverables and artifacts.
It deletes automated test and warmup runs locally without uploading them.

2. Use any private Git service and branch.
Kanzetl works with GitHub, GitLab, Codeberg, Forgejo, Gitea, Bitbucket, self-hosted SSH servers, HTTPS remotes, or local bare repositories.
You set any SSH URL, HTTPS URL, or bare path during setup (`kanzetl init --repo <url> --branch <name>`).
Kanzetl allows only safe Git protocols (`ssh`, `file`, and `https` when configured) and rejects inline URL passwords.

3. Redact secrets by default, with optional pluggable secret backends.
Kanzetl scans every exported file for API keys, tokens, passwords, and private keys.
It replaces each match with `[REDACTED:<LABEL>#<hash8>]` and runs a second verification pass before every commit.
By default (`secrets.backend = "none"`), Kanzetl stores zero secrets on disk.
If you want to keep redacted credentials, you can enable a write-only backend: Bitwarden (`bw`), macOS Keychain or Linux Secret Service, a local `chmod 600` file, an external stdin-JSON `command` plugin (for 1Password, `pass`, `sops`, or Vault), or a Python entry-point plugin.

4. Verify remote storage before deletion.
Kanzetl pulls remote changes with `git pull --ff-only`, commits in batches, and pushes to your configured branch.
It checks that local `HEAD` matches the remote branch through `git ls-remote`.
It deletes local session files only after that check passes.
It skips open files (`lsof` fail-closed), active sessions, recent sessions (<24 hours), pinned or starred sessions, and protected title patterns.

5. Protect host resources and low disk space.
`SessionStart` hooks inject a small `<kanzetl-status>` summary without running disk scans.
`Stop` hooks check idle state, CPU load, VM memory pressure, thermal state, and free disk space before starting a low-priority (`nice 19`, disk-throttled, memory-capped) background sync.
When free disk space drops below threshold, Kanzetl wakes early with exponential backoff, removes zero-git noise first, and stops Git writes below a 1024 MB floor to avoid repository corruption.

Real result on my machine:

Local storage dropped from 46 GB to 17 GB.
199 human sessions, 173 Markdown artifacts, and 222 subagent deliverables fit into 20 MB of searchable Markdown.

Install:

```bash
brew install digitalforgeca/tap/kanzetl
kanzetl init --repo git@gitlab.com:<user>/agent-archive.git --install auto
```

Adapters are included for Antigravity (`agy`), Claude Code (`~/.claude/projects`), and OpenAI Codex (`~/.codex/sessions`).
Kanzetl works beside Sulcus, mem0, Supermemory, Honcho, or no memory system.

I welcome technical feedback on the adapter boundaries, hook contracts, and pluggable secret backend protocol.
