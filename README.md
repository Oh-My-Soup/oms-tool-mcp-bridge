# oms-tool-mcp-bridge

Model Context Protocol (MCP) client library for [OMS](https://github.com/Oh-My-Soup/oms-next) that bridges MCP server tools into OMS with transitive capability attenuation, OS confinement, and per-session isolation.

## Use

```bash
oms-next module enable mcp --apply
```

`mcp-bridge` also works as an alias for `mcp` in that command.

The crate builds as an embeddable Rust library for in-process hosts (such as `oms-next`):

- `discover_mcp_configs` / `discover_mcp_configs_with_options`: discovers `.mcp.json` / `mcp.json` configs with fail-closed `enable_project_config` consent gating, `${VAR}` / `${VAR:-default}` env references, `disabled`/`enabled` precedence, and `only_mcp` allowlist filtering.
- `McpServerPrincipal::attenuate`: limits each MCP server to a subset of the parent session's capabilities (`oms_kernel::delegate_capabilities`).
- `StdioMcpClient::spawn_confined`: spawns local MCP servers inside `oms-confinement` with bounded auto-reconnect, `roots/list` scoped strictly to authorized workspace roots, and lifecycle notifications observed during active requests.
- `StreamableHttpMcpClient::connect`: reaches Streamable HTTP MCP servers (`application/json` and chunked `text/event-stream`) through `HttpCredentialBroker` with `RedirectPolicy::DenyAll` and `Mcp-Session-Id` tracking.
- `LegacySseMcpClient::connect`: supports legacy HTTP+SSE MCP servers (`event: endpoint` -> `POST`) with strict same-origin endpoint validation, separate long-lived SSE stream idle timeout (`sse_stream_idle_timeout`), and bounded auto-reconnect.
- `McpBridgedTool` / `McpBridgedCatalog`: wraps discovered tools as Slot 3 `oms_sdk::Tool` adapters with rich media (`ImageRef` / `ArtifactRef` emitted only when a `SharedImageResolver` is attached; otherwise omitted with a text notice) and `structuredContent` mapping, bounded `notifications/progress` forwarding, and explicit `refresh_if_changed()` catalog refresh when `notifications/tools/list_changed` is observed.

Bridged tools are named `mcp__<server>__<tool>`. Revoking the parent's authority kills attached server processes and fails closed on further calls or reconnects.

## Permissions

- Processes: run the `mcp-server` program, without network access
- Delegation: pass read access to the workspace on to it, one level deep

## Development

Requires Rust 1.100.1. Clone `oms-contracts`, `oms-engine` and `oms-platform` next to this repo.

```bash
cargo test --workspace --all-features
```

## License

[MIT](LICENSE)
