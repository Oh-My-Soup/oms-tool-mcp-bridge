//! MCP client over streamable HTTP, with every request sent through the credential broker.

use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    CapabilityEpoch, HttpBrokerRequest, LeaseEpoch, PolicyEpoch, RedirectPolicy, SecretHandleId,
};
use oms_sdk::HttpCredentialBroker;
use tokio::sync::Mutex;

use super::{
    protocol::{
        MCP_PROTOCOL_VERSION, McpCallResult, McpClientConfig, McpServerInfo, McpToolInfo,
        McpTransportClient,
    },
    response::{extract_jsonrpc_result, parse_call_result, parse_server_info, parse_tool_list},
};
use crate::{error::McpError, scope::McpServerPrincipal};

/// Fencing epochs supplied with every [`HttpBrokerRequest`] on [`StreamableHttpMcpClient`].
#[derive(Debug, Clone, Copy)]
pub struct HttpBrokerEpochs {
    pub lease_epoch: LeaseEpoch,
    pub policy_epoch: PolicyEpoch,
    pub capability_epoch: CapabilityEpoch,
}

impl Default for HttpBrokerEpochs {
    fn default() -> Self {
        Self {
            lease_epoch: LeaseEpoch::initial(),
            policy_epoch: PolicyEpoch::initial(),
            capability_epoch: CapabilityEpoch::initial(),
        }
    }
}

/// Streamable HTTP MCP JSON-RPC 2.0 client routed strictly through
/// [`oms_sdk::HttpCredentialBroker`] with [`RedirectPolicy::DenyAll`] (RFC-0001 §4.3, B5).
pub struct StreamableHttpMcpClient {
    principal: Arc<McpServerPrincipal>,
    endpoint_url: String,
    broker: Arc<dyn HttpCredentialBroker>,
    secret_handle: Option<SecretHandleId>,
    credential_header: Option<String>,
    credential_prefix: Option<String>,
    epochs: HttpBrokerEpochs,
    config: McpClientConfig,
    server_info: McpServerInfo,
    mcp_session_id: Mutex<Option<String>>,
    next_id: AtomicU64,
}

impl StreamableHttpMcpClient {
    /// Connect to a remote Streamable HTTP MCP server exclusively via `broker` with
    /// [`RedirectPolicy::DenyAll`] and complete MCP `initialize` -> `notifications/initialized`.
    #[expect(
        clippy::too_many_arguments,
        reason = "public constructor signature that callers depend on"
    )]
    pub async fn connect(
        principal: Arc<McpServerPrincipal>,
        endpoint_url: impl Into<String>,
        broker: Arc<dyn HttpCredentialBroker>,
        secret_handle: Option<SecretHandleId>,
        credential_header: Option<String>,
        credential_prefix: Option<String>,
        epochs: HttpBrokerEpochs,
        config: McpClientConfig,
    ) -> Result<Self, McpError> {
        principal.check_active()?;
        if !principal.granted_caps.flags.network_connect {
            return Err(McpError::AuthorityAmplification {
                server_id: principal.server_id.clone(),
                reason: "StreamableHttpMcpClient requires granted network_connect capability"
                    .to_owned(),
            });
        }

        let mut client = Self {
            principal,
            endpoint_url: endpoint_url.into(),
            broker,
            secret_handle,
            credential_header,
            credential_prefix,
            epochs,
            config,
            server_info: McpServerInfo {
                name: String::new(),
                version: String::new(),
                protocol_version: MCP_PROTOCOL_VERSION.to_owned(),
            },
            mcp_session_id: Mutex::new(None),
            next_id: AtomicU64::new(1),
        };

        let params = serde_json::json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": client.config.client_name,
                "version": client.config.client_version,
            }
        });
        let init_result = client.post_rpc("initialize", params).await?;
        client.server_info = parse_server_info(&init_result);
        client
            .post_notification("notifications/initialized", serde_json::json!({}))
            .await?;

        Ok(client)
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "only a timeout beyond u64::MAX milliseconds (584 million years) would truncate"
    )]
    async fn send_broker_post(&self, payload: &serde_json::Value) -> Result<Vec<u8>, McpError> {
        self.principal.check_active()?;
        let body = serde_json::to_vec(payload).map_err(|error| {
            McpError::Protocol(format!("failed serializing HTTP MCP body: {error}"))
        })?;

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        headers.insert("accept".to_owned(), "application/json".to_owned());
        if let Some(sid) = self.mcp_session_id.lock().await.clone() {
            headers.insert("mcp-session-id".to_owned(), sid);
        }

        let req = HttpBrokerRequest {
            method: "POST".to_owned(),
            url: self.endpoint_url.clone(),
            headers,
            body,
            secret_handle: self.secret_handle.clone(),
            credential_header: self.credential_header.clone(),
            credential_prefix: self.credential_prefix.clone(),
            credential_scope: None,
            // RFC-0001 §4.3 / B5: NEVER follow redirects blindly with credentials!
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: self.config.request_timeout.as_millis() as u64,
            lease_epoch: self.epochs.lease_epoch,
            policy_epoch: self.epochs.policy_epoch,
            capability_epoch: self.epochs.capability_epoch,
        };

        let resp = self
            .broker
            .execute_http(req)
            .await
            .map_err(McpError::HttpRequest)?;

        if let Some(sid) = resp
            .headers
            .get("mcp-session-id")
            .or_else(|| resp.headers.get("Mcp-Session-Id"))
        {
            *self.mcp_session_id.lock().await = Some(sid.clone());
        }

        if !(200..300).contains(&resp.status) {
            return Err(McpError::HttpBroker(format!(
                "MCP HTTP endpoint returned status {}",
                resp.status
            )));
        }
        if resp.body.len() > self.config.max_line_bytes {
            return Err(McpError::LineTooLong {
                max_bytes: self.config.max_line_bytes,
            });
        }
        Ok(resp.body)
    }

    async fn post_notification(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<(), McpError> {
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let _ = self.send_broker_post(&payload).await?;
        Ok(())
    }

    async fn post_rpc(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let bytes = self.send_broker_post(&payload).await?;
        let msg: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
            McpError::Protocol(format!("invalid HTTP JSON-RPC response: {error}"))
        })?;
        if msg.get("id").and_then(serde_json::Value::as_u64) != Some(id) {
            return Err(McpError::Protocol(format!(
                "mismatched HTTP JSON-RPC id for `{method}`"
            )));
        }
        extract_jsonrpc_result(&msg)
    }
}

#[async_trait]
impl McpTransportClient for StreamableHttpMcpClient {
    fn principal(&self) -> &Arc<McpServerPrincipal> {
        &self.principal
    }

    fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpError> {
        let result = self.post_rpc("tools/list", serde_json::json!({})).await?;
        parse_tool_list(&result)
    }

    async fn call_tool(
        &self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<McpCallResult, McpError> {
        let result = self
            .post_rpc(
                "tools/call",
                serde_json::json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;
        Ok(parse_call_result(result))
    }
}
