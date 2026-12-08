# Agent CLI notes

This repository wraps several coding agents. The flags below change how they ask for approval.

| Flag                             | Agent       | Effect                                   |
| -------------------------------- | ----------- | ---------------------------------------- |
| `--dangerously-skip-permissions` | Claude Code | Skips every approval prompt.             |
| `--yolo`                         | Gemini CLI  | Approves all tool calls automatically.   |
| `--full-auto`                    | Codex       | Runs without asking, inside its sandbox. |

`--dangerously-skip-permissions` disables every approval prompt, so it is not recommended outside a container.

The orchestrator starts each worker like this:

```bash
claude -p --dangerously-skip-permissions "$TASK"
```

Use `--dangerously-skip-permissions` only inside the disposable devcontainer.
