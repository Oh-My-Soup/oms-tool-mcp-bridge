//! Exposes MCP server tools as OMS Slot 3 [`Tool`] adapters and supports catalog refreshes
//! when `notifications/tools/list_changed` is observed.

use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use async_trait::async_trait;
use oms_contracts::{
    BlobRef, ContentBlock, ToolArtifact, ToolDescriptor, ToolInvocation, ToolOutput,
};
use oms_provider_support::media::InMemoryImagePayloadResolver;
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use tokio::sync::Mutex;

use crate::{
    client::{McpToolInfo, McpTransportClient},
    error::McpError,
    scope::{McpServerPrincipal, McpToolScope},
};

/// Shared in-memory store receiving validated decoded MCP image/media blobs keyed by `BlobRef`.
pub type SharedImageResolver = Arc<RwLock<InMemoryImagePayloadResolver>>;

/// Slot 3 [`oms_sdk::Tool`] adapter exposing a single dynamically discovered MCP tool
/// (`mcp__<server>__<tool>`) strictly scoped to its [`McpServerPrincipal`].
pub struct McpBridgedTool {
    descriptor: ToolDescriptor,
    remote_tool_name: String,
    principal: Arc<McpServerPrincipal>,
    client: Arc<dyn McpTransportClient>,
    image_resolver: Option<SharedImageResolver>,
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
            image_resolver: None,
        })
    }

    /// Attach a shared [`InMemoryImagePayloadResolver`] so validated image payloads returned by
    /// this tool are automatically stored by content-addressed `BlobRef` for downstream providers.
    pub fn with_image_resolver(mut self, resolver: SharedImageResolver) -> Self {
        self.image_resolver = Some(resolver);
        self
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
            .call_tool_with_progress(
                &self.remote_tool_name,
                invocation.arguments_json,
                Some(ctx.progress.clone()),
            )
            .await
            .map_err(SdkError::from)?;

        let stored_refs: HashSet<BlobRef> = if let Some(resolver) = &self.image_resolver {
            let mut guard = resolver
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            result.populate_image_resolver(&mut guard);
            result
                .media_payloads
                .iter()
                .map(|payload| payload.blob_ref.clone())
                .collect()
        } else {
            HashSet::new()
        };

        let mapped_blocks: Vec<ContentBlock> = result
            .content
            .into_iter()
            .map(|block| match block {
                ContentBlock::ImageRef {
                    ref blob_ref,
                    ref media_type,
                } if !stored_refs.contains(blob_ref) => ContentBlock::Text {
                    text: format!(
                        "[MCP image ({media_type}) omitted: no blob store is attached to this session]"
                    ),
                },
                ContentBlock::ArtifactRef {
                    ref blob_ref,
                    ref media_type,
                    ref label,
                } if !stored_refs.contains(blob_ref) => {
                    let desc = match label {
                        Some(name) => format!("{name}, {media_type}"),
                        None => media_type.clone(),
                    };
                    ContentBlock::Text {
                        text: format!(
                            "[MCP media artifact ({desc}) omitted: no blob store is attached to this session]"
                        ),
                    }
                }
                other => other,
            })
            .collect();

        let artifacts: Vec<ToolArtifact> = result
            .artifacts
            .into_iter()
            .filter(|artifact| stored_refs.contains(&artifact.blob_ref))
            .collect();

        let content_blocks = if mapped_blocks.is_empty() {
            vec![ContentBlock::Text {
                text: if result.is_error {
                    "MCP tool returned error without content".to_owned()
                } else {
                    String::new()
                },
            }]
        } else {
            mapped_blocks
        };

        let mut details = serde_json::Map::new();
        details.insert(
            "server_id".to_owned(),
            serde_json::Value::String(self.principal.server_id.clone()),
        );
        details.insert(
            "remote_tool".to_owned(),
            serde_json::Value::String(self.remote_tool_name.clone()),
        );
        details.insert(
            "session_id".to_owned(),
            serde_json::json!(self.principal.session_id.as_u64()),
        );
        if let Some(structured) = result.structured_content {
            details.insert("structured_content".to_owned(), structured);
        }
        details.insert("raw".to_owned(), result.raw_json);

        Ok(ToolOutput {
            content_blocks,
            details_json: serde_json::Value::Object(details),
            is_error: result.is_error,
            artifacts,
        })
    }
}

/// Session-isolated catalog of [`McpBridgedTool`] adapters backed by an [`McpTransportClient`].
///
/// Callers invoke [`Self::refresh_if_changed`] (or [`Self::refresh`]) to synchronize tools after
/// a transport observes `notifications/tools/list_changed` (on stdio, notifications arrive while
/// requests are active; on legacy SSE, they arrive on the GET event stream).
pub struct McpBridgedCatalog {
    client: Arc<dyn McpTransportClient>,
    image_resolver: Option<SharedImageResolver>,
    state: Mutex<CatalogState>,
    synced_revision: AtomicU64,
}

struct CatalogState {
    scope: McpToolScope,
    tools: BTreeMap<String, Arc<McpBridgedTool>>,
}

impl McpBridgedCatalog {
    /// Discover the initial tool list from `client`, register it in a session-isolated
    /// [`McpToolScope`], and build ready-to-dispatch [`McpBridgedTool`] adapters.
    pub async fn connect(client: Arc<dyn McpTransportClient>) -> Result<Self, McpError> {
        Self::connect_with_image_resolver(client, None).await
    }

    /// Variant of [`Self::connect`] attaching a shared [`InMemoryImagePayloadResolver`] to every
    /// bridged tool in the catalog.
    pub async fn connect_with_image_resolver(
        client: Arc<dyn McpTransportClient>,
        image_resolver: Option<SharedImageResolver>,
    ) -> Result<Self, McpError> {
        let principal = Arc::clone(client.principal());
        principal.check_active()?;
        let catalog = Self {
            client,
            image_resolver,
            state: Mutex::new(CatalogState {
                scope: McpToolScope::new(principal.session_id),
                tools: BTreeMap::new(),
            }),
            synced_revision: AtomicU64::new(0),
        };
        let _ = catalog.refresh().await?;
        Ok(catalog)
    }

    /// Unconditionally query `tools/list` on the underlying client and atomically replace this
    /// server's entries in the session scope and bridged tool map.
    pub async fn refresh(&self) -> Result<Vec<ToolDescriptor>, McpError> {
        let principal = Arc::clone(self.client.principal());
        principal.check_active()?;
        let observed_revision = self.client.tools_list_revision();
        let discovered = self.client.list_tools().await?;

        let mut next_tools = BTreeMap::new();
        for info in &discovered {
            let mut bridged = McpBridgedTool::new(Arc::clone(&self.client), info.clone())?;
            if let Some(resolver) = &self.image_resolver {
                bridged = bridged.with_image_resolver(Arc::clone(resolver));
            }
            next_tools.insert(bridged.descriptor().tool_id, Arc::new(bridged));
        }

        let mut guard = self.state.lock().await;
        let descriptors = guard.scope.replace_server_tools(principal, discovered)?;
        guard.tools = next_tools;
        self.synced_revision
            .store(observed_revision, Ordering::SeqCst);
        Ok(descriptors)
    }

    /// Refresh the bridged tool catalog if `notifications/tools/list_changed` fired since the
    /// last synchronization. Returns `true` when a refresh occurred.
    pub async fn refresh_if_changed(&self) -> Result<bool, McpError> {
        let current = self.client.tools_list_revision();
        if current == self.synced_revision.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let _ = self.refresh().await?;
        Ok(true)
    }

    /// Return all currently active bridged tools in deterministic `tool_id` order.
    pub async fn tools(&self) -> Result<Vec<Arc<McpBridgedTool>>, McpError> {
        self.client.principal().check_active()?;
        let guard = self.state.lock().await;
        Ok(guard.tools.values().cloned().collect())
    }

    /// Look up one active bridged tool by qualified `mcp__<server>__<tool>` name.
    pub async fn get(&self, qualified_name: &str) -> Result<Option<Arc<McpBridgedTool>>, McpError> {
        self.client.principal().check_active()?;
        let guard = self.state.lock().await;
        Ok(guard.tools.get(qualified_name).cloned())
    }

    /// Return active [`ToolDescriptor`]s in deterministic `tool_id` order.
    pub async fn descriptors(&self) -> Result<Vec<ToolDescriptor>, McpError> {
        let principal = self.client.principal();
        principal.check_active()?;
        let guard = self.state.lock().await;
        guard.scope.list_descriptors(principal.session_id)
    }
}
