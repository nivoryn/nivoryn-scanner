# nivoryn-mcp

An MCP server for [nivoryn](https://www.npmjs.com/package/nivoryn), the offline scanner for
AI-agent, MCP and n8n configuration. It lets an MCP client (Claude Code, Claude Desktop, Cursor and
others) run the scanner on a folder on your machine.

> **New package.** Version 0.1.0 is the first release of `nivoryn-mcp` on npm. If `npx` says the
> package is not found, it has not been published yet; check with `npm view nivoryn-mcp version`.

## Tools

All three tools are read-only. They read files and return text. They never write a file, run a
program found in a configuration, or use the network.

| Tool           | Input              | Returns                                                                                                                           |
| -------------- | ------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `scan_path`    | `path` (directory) | The plain-language summary, then the full result as JSON: the same as `nivoryn scan --path <dir> --format json`.                  |
| `explain_rule` | `ruleId`           | The text of `nivoryn explain <rule>`: what the rule finds, why it matters, how to fix it, CWE and OWASP labels.                   |
| `fix_preview`  | `path` (directory) | The diff `nivoryn fix --path <dir>` prints as a dry run. There is no write mode: apply a fix yourself with `nivoryn fix --write`. |

### Which paths it reads

- A **relative** path is resolved against the server's working directory (the folder the client
  started it in) and must stay inside it. `..` and symbolic links that lead out are refused.
- An **absolute** path is read as given, because you typed it. Network (UNC) and device paths
  (`\\server\share`, `//server/share`, `\\?\…`) are refused: on Windows, even checking one
  would connect to that server.
- The folder itself must not be a symbolic link. Inside the folder, the scanner reads only its
  documented configuration file locations and does not follow symbolic links out of the folder.
- Your home directory configuration is never read (the CLI's `--include-user-config` is not
  available here).

Claude Desktop does not document which working directory it starts servers in, so give it absolute
paths.

## Set up

Requires Node.js 20 or later.

**Claude Code** ([docs](https://code.claude.com/docs/en/mcp)):

```bash
claude mcp add nivoryn -- npx -y nivoryn-mcp@0.1.0
```

**Claude Desktop** (`claude_desktop_config.json`; on macOS in `~/Library/Application Support/Claude/`,
on Windows in `%APPDATA%\Claude\`; [docs](https://modelcontextprotocol.io/docs/develop/connect-local-servers)):

```json
{
  "mcpServers": {
    "nivoryn": {
      "command": "npx",
      "args": ["-y", "nivoryn-mcp@0.1.0"]
    }
  }
}
```

**Cursor** (`.cursor/mcp.json` in a project, or `~/.cursor/mcp.json` for all projects):

```json
{
  "mcpServers": {
    "nivoryn": {
      "command": "npx",
      "args": ["-y", "nivoryn-mcp@0.1.0"]
    }
  }
}
```

Keep the exact version (`@0.1.0`) so a later release cannot change what runs without you noticing.

## Privacy

- Everything runs on your machine. No telemetry, no network requests, no uploads.
- Secret values (API keys, tokens, passwords) found in your files are redacted by the scanner
  before any output leaves the server. The test suite plants a GitHub token in a `.mcp.json` and
  checks that it appears in no tool output.
- The scanner code is bundled into the package, so the exact tested code runs; nothing is resolved
  at install time. The licenses of the bundled libraries are in `THIRD_PARTY_LICENSES.md`.

## License

Apache-2.0.

## References

- MCP TypeScript SDK (this server uses `@modelcontextprotocol/server` 2.x):
  https://github.com/modelcontextprotocol/typescript-sdk
- MCP Registry quickstart (`server.json`, `mcpName`, `mcp-publisher`):
  https://modelcontextprotocol.io/registry/quickstart
- MCP Registry package types (npm ownership check through `mcpName`):
  https://modelcontextprotocol.io/registry/package-types
- MCP Registry authentication (`io.github.<owner>/` namespaces):
  https://modelcontextprotocol.io/registry/authentication
- `server.json` schema: https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json
