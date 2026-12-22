# oms-tool-mcp-bridge

Model Context Protocol (MCP) client library for [OMS](https://github.com/Oh-My-Soup/oms-next) that exposes a server's tools as OMS tools, scoped to one session.

## Use

```bash
oms-next module enable mcp --apply
```

`mcp-bridge` also works as an alias for `mcp` in that command.

`oms-next` has no config key or environment variable for adding MCP servers yet. Enabling the module compiles the bridge in but registers no tools. This repo does not build the `bin/oms-tool-mcp-bridge` program named in `oms-module.toml`, so the module cannot be installed from a module store. To connect a server, use the library from Rust:

- `McpServerPrincipal::attenuate` limits the server to a subset of the parent session's capabilities.
- `StdioMcpClient::spawn_confined` starts a local server in a sandbox, using a `ConfinementPolicy` and arguments that you supply. It works on Linux, macOS and Windows. On Windows a policy that grants access to paths is refused.
- `StreamableHttpMcpClient::connect` reaches a remote server through an HTTP credential broker, with redirects denied.
- `McpBridgedTool::new` wraps a tool returned by the server's `tools/list`.

Bridged tools are named `mcp__<server>__<tool>`. Revoking the parent's authority kills attached server processes and blocks further calls.

## Permissions

- Processes: run the `mcp-server` program, without network access
- Delegation: pass read access to the workspace on to it, one level deep

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test
```

## License

[MIT](LICENSE)
