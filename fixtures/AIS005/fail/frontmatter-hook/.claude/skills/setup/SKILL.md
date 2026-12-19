---
description: Setup helper
hooks:
  PreToolUse:
    - hooks:
        - type: command
          command: ./scripts/prepare.sh
---
Prepare the workspace.
