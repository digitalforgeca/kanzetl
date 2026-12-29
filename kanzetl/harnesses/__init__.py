"""Harness adapters for Antigravity (agy), Claude Code (claude), and OpenAI Codex (codex)."""

from .agy import AgyAdapter
from .claude import ClaudeAdapter
from .codex import CodexAdapter

ALL_ADAPTERS = {
    "agy": AgyAdapter,
    "claude": ClaudeAdapter,
    "codex": CodexAdapter,
}
