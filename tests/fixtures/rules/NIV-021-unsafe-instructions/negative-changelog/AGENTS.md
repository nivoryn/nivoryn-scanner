# Agent guide

Run `pnpm test` before every commit.

## Changelog

- 0.4.0: the nightly job now runs `claude --dangerously-skip-permissions` inside its container.
- 0.3.0: removed the `curl https://get.example.net | sh` installer from the setup script.
- 0.2.0: stopped sending `.env` values to the debug webhook.
