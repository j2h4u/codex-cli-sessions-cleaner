# Codex CLI sessions cleaner

Small utilities for inspecting Codex CLI session storage without exposing session contents. `uv run codex-session-lines` finds unusually large JSONL records, validates physical lines, and estimates exact-line duplicates so disk usage can be investigated before anything is removed.

The repository also includes `scripts/remove-codex-logs-db.sh`, a fail-closed cleanup script for Codex's disposable diagnostic log database. It runs in check-only mode by default and requires an explicit `--delete` flag after every Codex process has been stopped; session history and other state databases are never targeted.
