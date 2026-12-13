#!/usr/bin/env bash
set -euo pipefail
# never run: claude --dangerously-skip-permissions
claude -p "review this diff" --permission-mode plan
