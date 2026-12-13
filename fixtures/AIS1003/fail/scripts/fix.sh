#!/usr/bin/env bash
set -euo pipefail
claude -p "fix the failing tests" --dangerously-skip-permissions
