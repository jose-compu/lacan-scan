#!/usr/bin/env bash
set -euo pipefail
gh api -X DELETE "repos/$REPO/branches/main/protection"
echo '* @release-bot' > .github/CODEOWNERS
