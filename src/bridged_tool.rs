//! Exposes one MCP server tool as an OMS tool.

use std::sync::Arc;

use async_trait::async_trait;
use oms_contracts::{ContentBlock, ToolDescriptor, ToolInvocation, ToolOutput};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};

use crate::{
    client::{McpToolInfo, McpTransportClient},
    error::McpError,
    scope::McpServerPrincipal,
};

/// Slot 3 [`oms_sdk::Tool`] adapter exposing a single dynamically discovered MCP tool
/// (`mcp__<server>__<tool>`) strictly scoped to its [`McpServerPrincipal`].
pub struct McpBridgedTool {
    descriptor: ToolDescriptor,
    remote_tool_name: String,
    principal: Arc<McpServerPrincipal>,
    client: Arc<dyn McpTransportClient>,
}

impl McpBridgedTool {
    /// Construct an [`McpBridgedTool`] from an MCP client and discovered [`McpToolInfo`].
    pub fn new(client: Arc<dyn McpTransportClient>, info: McpToolInfo) -> Result<Self, McpError> {
        let principal = Arc::clone(client.principal());
        principal.check_active()?;
        let descriptor =
            principal.tool_descriptor(&info.name, info.description, info.input_schema)?;

        Ok(Self {
            descriptor,
            remote_tool_name: info.name,
            principal,
            client,
        })
    }

    /// Name of the underlying remote tool advertised by the MCP server.
    pub fn remote_tool_name(&self) -> &str {
        &self.remote_tool_name
    }

    /// Authority principal governing this bridged tool.
    pub fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }
}

#[async_trait]
impl Tool for McpBridgedTool {
    fn descriptor(&self) -> ToolDescriptor {
        self.descriptor.clone()
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(format!(
                "MCP tool `{}` cancelled before dispatch",
                self.descriptor.tool_id
            )));
        }

        // Enforce strict per-session scope isolation on every call.
        if invocation.session_id != self.principal.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.principal.session_id,
                actual: invocation.session_id,
            }
            .into());
        }

        // Fail closed immediately if parent authority was revoked!
        self.principal.check_active().map_err(SdkError::from)?;

        ctx.progress
            .emit(
                format!(
                    "calling MCP tool `{}` on server `{}`",
                    self.remote_tool_name, self.principal.server_id
                ),
                None,
                None,
            )
            .await?;

        let result = self
            .client
            .call_tool(&self.remote_tool_name, invocation.arguments_json)
            .await
            .map_err(SdkError::from)?;

        let content_blocks = if result.content.is_empty() {
            vec![ContentBlock::Text {
                text: if result.is_error {
                    "MCP tool returned error without content".to_owned()
                } else {
                    String::new()
                },
            }]
        } else {
            result.content
        };

        Ok(ToolOutput {
            content_blocks,
            details_json: serde_json::json!({
                "server_id": self.principal.server_id,
                "remote_tool": self.remote_tool_name,
                "session_id": self.principal.session_id.as_u64(),
                "raw": result.raw_json,
            }),
            is_error: result.is_error,
            artifacts: Vec::new(),
        })
    }
}
