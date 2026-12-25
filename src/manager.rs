//! Session-isolated MCP manager coordinating tools, resources (`resources/list`,
//! `resources/templates/list`, `resources/read`, `resources/subscribe` / `unsubscribe`),
//! `mcp://<server>/<uri>` resolution with bounded payload sizes (`CS-37`), prompts
//! (`prompts/list`, `prompts/get` with typed argument validation), and server notification
//! dispatch (`RFC-0001 §7.7`).

use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

use oms_contracts::SessionId;
use serde_json::Value;
use tokio::{
    sync::{Mutex, broadcast},
    task::JoinHandle,
};

use crate::{
    client::{
        DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES, HARD_MAX_RESOURCE_PAYLOAD_BYTES,
        MAX_NOTIFICATION_QUEUE, MAX_SUBSCRIBED_RESOURCES_PER_SERVER, McpProgressNotification,
        McpPromptArgValue, McpPromptInfo, McpPromptResult, McpResourceContent, McpResourceInfo,
        McpResourcePayload, McpResourceReadResult, McpResourceTemplateInfo, McpServerNotification,
        McpTransportClient, map_prompt_arguments, validate_prompt_arguments,
        validate_typed_prompt_arguments,
    },
    config::MAX_MCP_SERVERS,
    error::McpError,
    resource_uri::{
        McpResourceUri, is_bare_mcp_catalog_uri, match_uri_template, normalize_resource_uri,
    },
};

/// Typed lifecycle notification emitted by [`McpManager::subscribe_events`].
#[derive(Debug, Clone, PartialEq)]
pub enum McpManagerEvent {
    /// Server emitted `notifications/tools/list_changed`.
    ToolsListChanged { server_id: String, revision: u64 },
    /// Server emitted `notifications/resources/list_changed` and its resource cache was invalidated.
    ResourcesListChanged { server_id: String, revision: u64 },
    /// Server emitted `notifications/resources/updated` for `uri`.
    ResourceUpdated {
        server_id: String,
        uri: String,
        /// `true` when `uri` is currently tracked in this manager's subscription set.
        subscribed: bool,
    },
    /// Server emitted `notifications/prompts/list_changed` and its prompt cache was invalidated.
    PromptsListChanged { server_id: String, revision: u64 },
    /// Server emitted a validated `notifications/progress` update.
    Progress {
        server_id: String,
        progress: McpProgressNotification,
    },
    /// Any other server-initiated notification.
    Other {
        server_id: String,
        method: String,
        params: Value,
    },
}

/// Snapshot of one server's cached concrete resources and RFC 6570 URI templates.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct McpServerResourcesSnapshot {
    pub resources: Vec<McpResourceInfo>,
    pub templates: Vec<McpResourceTemplateInfo>,
}

/// Result of resolving an `mcp://<server>/<uri>` or native MCP resource URI via [`McpManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpResolvedResource {
    pub canonical_uri: String,
    pub server_id: String,
    pub resource_uri: String,
    pub result: McpResourceReadResult,
}

struct SubscriptionEntry {
    confirmed: bool,
    generation: u64,
    confirmed_seq: u64,
    in_flight: Weak<()>,
}

impl SubscriptionEntry {
    fn is_active(&self) -> bool {
        self.confirmed || self.in_flight.strong_count() > 0
    }
}

struct ManagedServer {
    client: Arc<dyn McpTransportClient>,
    resources: Option<Vec<McpResourceInfo>>,
    templates: Option<Vec<McpResourceTemplateInfo>>,
    resources_cached_revision: Option<u64>,
    resources_invalidation_epoch: u64,
    prompts: Option<Vec<McpPromptInfo>>,
    prompts_cached_revision: Option<u64>,
    prompts_invalidation_epoch: u64,
    subscriptions: BTreeMap<String, SubscriptionEntry>,
    next_subscription_seq: u64,
    listener_task: Option<JoinHandle<()>>,
}

impl ManagedServer {
    fn abort_listener(&mut self) {
        if let Some(handle) = self.listener_task.take() {
            handle.abort();
        }
    }
}

impl Drop for ManagedServer {
    fn drop(&mut self) {
        self.abort_listener();
    }
}

struct ManagerState {
    servers: BTreeMap<String, ManagedServer>,
}

/// Per-session MCP manager orchestrating connected MCP transports, resource/prompt catalogs,
/// resource subscriptions, `mcp://<server>/<uri>` resolution, and notification dispatch.
pub struct McpManager {
    session_id: SessionId,
    max_resource_bytes: usize,
    state: Arc<Mutex<ManagerState>>,
    events: broadcast::Sender<McpManagerEvent>,
}

impl McpManager {
    /// Create a fresh session-isolated [`McpManager`] bound strictly to `session_id`.
    pub fn new(session_id: SessionId) -> Self {
        let (events, _) = broadcast::channel(MAX_NOTIFICATION_QUEUE);
        Self {
            session_id,
            max_resource_bytes: DEFAULT_MAX_RESOURCE_PAYLOAD_BYTES,
            state: Arc::new(Mutex::new(ManagerState {
                servers: BTreeMap::new(),
            })),
            events,
        }
    }

    /// Override the maximum decoded payload byte cap enforced on resource reads (clamped to
    /// [`HARD_MAX_RESOURCE_PAYLOAD_BYTES`]).
    pub fn with_max_resource_bytes(mut self, max_bytes: usize) -> Self {
        self.max_resource_bytes = max_bytes.clamp(1, HARD_MAX_RESOURCE_PAYLOAD_BYTES);
        self
    }

    /// Owning [`SessionId`] enforced across every server registration and lookup.
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Maximum decoded byte size enforced on resource reads.
    pub const fn max_resource_bytes(&self) -> usize {
        self.max_resource_bytes
    }

    /// Subscribe to typed lifecycle events forwarded from all registered MCP servers.
    pub fn subscribe_events(&self) -> broadcast::Receiver<McpManagerEvent> {
        self.events.subscribe()
    }

    /// Register a connected [`McpTransportClient`] in this session's manager and wire up its
    /// server notification dispatcher.
    ///
    /// Fails closed on cross-session principals ([`McpError::SessionMismatch`]), revoked
    /// principals ([`McpError::Revoked`]), or exceeding [`MAX_MCP_SERVERS`].
    pub async fn register_server(
        &self,
        client: Arc<dyn McpTransportClient>,
    ) -> Result<(), McpError> {
        let principal = client.principal();
        if principal.session_id != self.session_id {
            return Err(McpError::SessionMismatch {
                expected: self.session_id,
                actual: principal.session_id,
            });
        }
        principal.check_active()?;

        let server_id = principal.server_id.clone();
        let listener_task = client.subscribe_notifications().map(|rx| {
            let state_ref = Arc::clone(&self.state);
            let events_tx = self.events.clone();
            let sid = server_id.clone();
            let client_weak = Arc::downgrade(&client);
            tokio::spawn(run_notification_forwarder(
                sid,
                client_weak,
                rx,
                state_ref,
                events_tx,
            ))
        });

        let mut guard = self.state.lock().await;
        if !guard.servers.contains_key(&server_id) && guard.servers.len() >= MAX_MCP_SERVERS {
            if let Some(handle) = listener_task {
                handle.abort();
            }
            return Err(McpError::InvalidDescriptor(format!(
                "MCP manager server count exceeds maximum of {MAX_MCP_SERVERS}"
            )));
        }

        if let Some(mut previous) = guard.servers.insert(
            server_id,
            ManagedServer {
                client,
                resources: None,
                templates: None,
                resources_cached_revision: None,
                resources_invalidation_epoch: 0,
                prompts: None,
                prompts_cached_revision: None,
                prompts_invalidation_epoch: 0,
                subscriptions: BTreeMap::new(),
                next_subscription_seq: 0,
                listener_task,
            },
        ) {
            previous.abort_listener();
        }
        Ok(())
    }

    /// Unregister `server_id`, issuing best-effort `resources/unsubscribe` for active
    /// subscriptions and stopping its notification listener task.
    pub async fn unregister_server(&self, server_id: &str) -> Result<bool, McpError> {
        let removed = {
            let mut guard = self.state.lock().await;
            guard.servers.remove(server_id)
        };
        let Some(mut entry) = removed else {
            return Ok(false);
        };
        entry.abort_listener();
        if !entry.client.principal().is_revoked() {
            for (uri, sub) in &entry.subscriptions {
                if sub.is_active() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort unsubscribe while tearing down a server entry"
                    )]
                    let _ = entry.client.unsubscribe_resource(uri).await;
                }
            }
        }
        Ok(true)
    }

    /// Return sorted IDs of all active (non-revoked) registered servers.
    pub async fn connected_servers(&self) -> Vec<String> {
        let guard = self.state.lock().await;
        guard
            .servers
            .iter()
            .filter(|(_, entry)| !entry.client.principal().is_revoked())
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Refresh concrete resources and URI templates for `server_id` from the remote server.
    pub async fn refresh_resources(
        &self,
        server_id: &str,
    ) -> Result<McpServerResourcesSnapshot, McpError> {
        let (client, revision_before, invalidation_before) = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            (
                Arc::clone(&entry.client),
                entry.client.resources_list_revision(),
                entry.resources_invalidation_epoch,
            )
        };

        let caps = client.server_capabilities();
        let (resources, templates) = if caps.supports_resources() {
            let list = client.list_resources().await?;
            let tmpl = client.list_resource_templates().await?;
            (list, tmpl)
        } else {
            (Vec::new(), Vec::new())
        };

        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.servers.get_mut(server_id) {
            if Arc::ptr_eq(&entry.client, &client)
                && client.resources_list_revision() == revision_before
                && entry.resources_invalidation_epoch == invalidation_before
            {
                entry.resources = Some(resources.clone());
                entry.templates = Some(templates.clone());
                entry.resources_cached_revision = Some(revision_before);
            }
        }
        Ok(McpServerResourcesSnapshot {
            resources,
            templates,
        })
    }

    /// List concrete resources for `server_id`, loading them on demand when not cached.
    pub async fn list_server_resources(
        &self,
        server_id: &str,
    ) -> Result<Vec<McpResourceInfo>, McpError> {
        let cached = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            if entry.resources_cached_revision == Some(entry.client.resources_list_revision()) {
                entry.resources.clone()
            } else {
                None
            }
        };
        if let Some(resources) = cached {
            return Ok(resources);
        }
        Ok(self.refresh_resources(server_id).await?.resources)
    }

    /// List RFC 6570 resource templates for `server_id`, loading them on demand when not cached.
    pub async fn list_server_resource_templates(
        &self,
        server_id: &str,
    ) -> Result<Vec<McpResourceTemplateInfo>, McpError> {
        let cached = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            if entry.resources_cached_revision == Some(entry.client.resources_list_revision()) {
                entry.templates.clone()
            } else {
                None
            }
        };
        if let Some(templates) = cached {
            return Ok(templates);
        }
        Ok(self.refresh_resources(server_id).await?.templates)
    }

    /// Read a resource from `server_id` after validating and normalizing `uri` and enforcing
    /// [`Self::max_resource_bytes`] (`CS-34`, `CS-37`).
    pub async fn read_server_resource(
        &self,
        server_id: &str,
        uri: &str,
    ) -> Result<McpResourceReadResult, McpError> {
        let client = self.active_client(server_id).await?;
        let normalized = normalize_resource_uri(uri)?;
        let result = client.read_resource(&normalized).await?;
        if result.total_bytes > self.max_resource_bytes {
            return Err(McpError::PayloadTooLarge {
                max_bytes: self.max_resource_bytes,
                actual_bytes: result.total_bytes,
            });
        }
        Ok(result)
    }

    /// Subscribe to update notifications for `uri` on `server_id`.
    ///
    /// Fails closed if the server does not advertise `resources.subscribe = true` or if
    /// [`MAX_SUBSCRIBED_RESOURCES_PER_SERVER`] would be exceeded.
    pub async fn subscribe_resource(&self, server_id: &str, uri: &str) -> Result<(), McpError> {
        let normalized = normalize_resource_uri(uri)?;

        let (client, attempt_gen, in_flight_token) = {
            let mut guard = self.state.lock().await;
            let entry = guard.servers.get_mut(server_id).ok_or_else(|| {
                McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            if !entry
                .client
                .server_capabilities()
                .supports_resource_subscriptions()
            {
                return Err(McpError::Protocol(format!(
                    "MCP server `{server_id}` does not support resource subscriptions"
                )));
            }

            // Prune entries whose in-flight subscribe futures were cancelled before confirmation.
            entry.subscriptions.retain(|_, sub| sub.is_active());

            if !entry.subscriptions.contains_key(&normalized)
                && entry.subscriptions.len() >= MAX_SUBSCRIBED_RESOURCES_PER_SERVER
            {
                return Err(McpError::InvalidDescriptor(format!(
                    "MCP server `{server_id}` subscription count exceeds max {MAX_SUBSCRIBED_RESOURCES_PER_SERVER}"
                )));
            }

            // Track in-flight state before RPC dispatch so notifications arriving concurrently
            // with the subscribe acknowledgement are already observed as subscribed. Roll back on
            // error only when this exact client + generation remains unconfirmed and has no other
            // in-flight attempt.
            let (attempt_gen, in_flight_token) =
                if let Some(sub) = entry.subscriptions.get_mut(&normalized) {
                    let token = sub.in_flight.upgrade().unwrap_or_else(|| {
                        let fresh = Arc::new(());
                        sub.in_flight = Arc::downgrade(&fresh);
                        fresh
                    });
                    (sub.generation, token)
                } else {
                    entry.next_subscription_seq = entry.next_subscription_seq.saturating_add(1);
                    let generation = entry.next_subscription_seq;
                    let token = Arc::new(());
                    entry.subscriptions.insert(
                        normalized.clone(),
                        SubscriptionEntry {
                            confirmed: false,
                            generation,
                            confirmed_seq: 0,
                            in_flight: Arc::downgrade(&token),
                        },
                    );
                    (generation, token)
                };

            (Arc::clone(&entry.client), attempt_gen, in_flight_token)
        };

        match client.subscribe_resource(&normalized).await {
            Ok(()) => {
                let mut guard = self.state.lock().await;
                if let Some(entry) = guard.servers.get_mut(server_id) {
                    if Arc::ptr_eq(&entry.client, &client) {
                        if let Some(sub) = entry.subscriptions.get_mut(&normalized) {
                            if sub.generation == attempt_gen {
                                entry.next_subscription_seq =
                                    entry.next_subscription_seq.saturating_add(1);
                                sub.confirmed = true;
                                sub.confirmed_seq = entry.next_subscription_seq;
                            }
                        }
                    }
                }
                drop(in_flight_token);
                Ok(())
            }
            Err(err) => {
                let mut guard = self.state.lock().await;
                drop(in_flight_token);
                if let Some(entry) = guard.servers.get_mut(server_id) {
                    if Arc::ptr_eq(&entry.client, &client) {
                        let should_remove =
                            entry.subscriptions.get(&normalized).is_some_and(|sub| {
                                sub.generation == attempt_gen
                                    && !sub.confirmed
                                    && sub.in_flight.strong_count() == 0
                            });
                        if should_remove {
                            entry.subscriptions.remove(&normalized);
                        }
                    }
                }
                Err(err)
            }
        }
    }

    /// Unsubscribe from update notifications for `uri` on `server_id`.
    pub async fn unsubscribe_resource(&self, server_id: &str, uri: &str) -> Result<(), McpError> {
        let normalized = normalize_resource_uri(uri)?;
        let (client, unsub_start_seq) = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            (Arc::clone(&entry.client), entry.next_subscription_seq)
        };

        client.unsubscribe_resource(&normalized).await?;

        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.servers.get_mut(server_id) {
            if Arc::ptr_eq(&entry.client, &client) {
                let should_remove = entry
                    .subscriptions
                    .get(&normalized)
                    .is_some_and(|sub| sub.confirmed_seq <= unsub_start_seq);
                if should_remove {
                    entry.subscriptions.remove(&normalized);
                }
            }
        }
        Ok(())
    }

    /// Return sorted URIs currently subscribed on `server_id`.
    pub async fn subscribed_resources(&self, server_id: &str) -> Vec<String> {
        let guard = self.state.lock().await;
        guard.servers.get(server_id).map_or_default(|entry| {
            entry
                .subscriptions
                .iter()
                .filter(|(_, sub)| sub.is_active())
                .map(|(uri, _)| uri.clone())
                .collect()
        })
    }

    /// Resolve an `mcp://<server>/<uri>` reference (or bare `mcp://` catalog listing) with safe
    /// URI normalization, traversal/injection refusal, and bounded payload sizes (`CS-34`, `CS-37`).
    pub async fn resolve_mcp_uri(&self, raw_uri: &str) -> Result<McpResolvedResource, McpError> {
        if is_bare_mcp_catalog_uri(raw_uri) {
            return self.resolve_catalog_listing().await;
        }
        let parsed = McpResourceUri::parse(raw_uri)?;
        let result = self
            .read_server_resource(parsed.server_id(), parsed.resource_uri())
            .await?;
        Ok(McpResolvedResource {
            canonical_uri: parsed.to_canonical_string(),
            server_id: parsed.server_id().to_owned(),
            resource_uri: parsed.resource_uri().to_owned(),
            result,
        })
    }

    /// Resolve a server-advertised resource URI across connected servers by exact URI match first,
    /// falling back to the most specific RFC 6570 URI template match when `exact_only == false`.
    pub async fn resolve_resource_by_target_uri(
        &self,
        resource_uri: &str,
        exact_only: bool,
    ) -> Result<McpResolvedResource, McpError> {
        let normalized = normalize_resource_uri(resource_uri)?;
        let server_ids = self.connected_servers().await;

        // Ensure catalogs are populated for all connected servers before routing.
        let mut snapshots = Vec::with_capacity(server_ids.len());
        for server_id in &server_ids {
            let resources = self.list_server_resources(server_id).await?;
            let templates = self.list_server_resource_templates(server_id).await?;
            snapshots.push((server_id.clone(), resources, templates));
        }

        // 1. Exact advertised URI match (deterministic sorted server order).
        for (server_id, resources, _) in &snapshots {
            if resources.iter().any(|item| item.uri == normalized) {
                let canonical = McpResourceUri::new(server_id, &normalized)?;
                let result = self.read_server_resource(server_id, &normalized).await?;
                return Ok(McpResolvedResource {
                    canonical_uri: canonical.to_canonical_string(),
                    server_id: server_id.clone(),
                    resource_uri: normalized,
                    result,
                });
            }
        }

        if exact_only {
            return Err(McpError::ResourceNotFound(format!(
                "no connected MCP server advertises exact resource `{normalized}`"
            )));
        }

        // 2. Most specific RFC 6570 URI template match (`literal_chars` desc, `expression_count` asc).
        let mut best: Option<(String, usize, usize, usize, usize)> = None;
        for (srv_idx, (server_id, _, templates)) in snapshots.iter().enumerate() {
            for (tmpl_idx, template) in templates.iter().enumerate() {
                let Some(score) = match_uri_template(&normalized, &template.uri_template) else {
                    continue;
                };
                let is_better = match &best {
                    None => true,
                    Some((_, best_lit, best_expr, best_srv, best_tmpl)) => {
                        score.literal_chars > *best_lit
                            || (score.literal_chars == *best_lit
                                && (score.expression_count < *best_expr
                                    || (score.expression_count == *best_expr
                                        && (srv_idx < *best_srv
                                            || (srv_idx == *best_srv && tmpl_idx < *best_tmpl)))))
                    }
                };
                if is_better {
                    best = Some((
                        server_id.clone(),
                        score.literal_chars,
                        score.expression_count,
                        srv_idx,
                        tmpl_idx,
                    ));
                }
            }
        }

        let Some((winner_server, _, _, _, _)) = best else {
            return Err(McpError::ResourceNotFound(format!(
                "no connected MCP server matches resource `{normalized}`"
            )));
        };

        let canonical = McpResourceUri::new(&winner_server, &normalized)?;
        let result = self
            .read_server_resource(&winner_server, &normalized)
            .await?;
        Ok(McpResolvedResource {
            canonical_uri: canonical.to_canonical_string(),
            server_id: winner_server,
            resource_uri: normalized,
            result,
        })
    }

    /// Refresh advertised prompts for `server_id` from the remote server.
    pub async fn refresh_prompts(&self, server_id: &str) -> Result<Vec<McpPromptInfo>, McpError> {
        let (client, revision_before, invalidation_before) = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::PromptNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            (
                Arc::clone(&entry.client),
                entry.client.prompts_list_revision(),
                entry.prompts_invalidation_epoch,
            )
        };

        let prompts = if client.server_capabilities().supports_prompts() {
            client.list_prompts().await?
        } else {
            Vec::new()
        };

        let mut guard = self.state.lock().await;
        if let Some(entry) = guard.servers.get_mut(server_id) {
            if Arc::ptr_eq(&entry.client, &client)
                && client.prompts_list_revision() == revision_before
                && entry.prompts_invalidation_epoch == invalidation_before
            {
                entry.prompts = Some(prompts.clone());
                entry.prompts_cached_revision = Some(revision_before);
            }
        }
        Ok(prompts)
    }

    /// List advertised prompts for `server_id`, loading them on demand when not cached.
    pub async fn list_server_prompts(
        &self,
        server_id: &str,
    ) -> Result<Vec<McpPromptInfo>, McpError> {
        let cached = {
            let guard = self.state.lock().await;
            let entry = guard.servers.get(server_id).ok_or_else(|| {
                McpError::PromptNotFound(format!("MCP server `{server_id}` is not registered"))
            })?;
            entry.client.principal().check_active()?;
            if entry.prompts_cached_revision == Some(entry.client.prompts_list_revision()) {
                entry.prompts.clone()
            } else {
                None
            }
        };
        if let Some(prompts) = cached {
            return Ok(prompts);
        }
        self.refresh_prompts(server_id).await
    }

    /// Validate string arguments against the prompt's declared schema and invoke `prompts/get`.
    pub async fn get_prompt(
        &self,
        server_id: &str,
        prompt_name: &str,
        arguments: &BTreeMap<String, String>,
    ) -> Result<McpPromptResult, McpError> {
        let prompt = self.find_prompt(server_id, prompt_name).await?;
        let validated = validate_prompt_arguments(&prompt, arguments)?;
        let client = self.active_client(server_id).await?;
        client.get_prompt(prompt_name, &validated).await
    }

    /// Validate typed arguments (`String`, `Integer`, `Float`, `Bool`) against the prompt's
    /// declared schema and invoke `prompts/get`.
    pub async fn get_prompt_typed(
        &self,
        server_id: &str,
        prompt_name: &str,
        arguments: &BTreeMap<String, McpPromptArgValue>,
    ) -> Result<McpPromptResult, McpError> {
        let prompt = self.find_prompt(server_id, prompt_name).await?;
        let validated = validate_typed_prompt_arguments(&prompt, arguments)?;
        let client = self.active_client(server_id).await?;
        client.get_prompt(prompt_name, &validated).await
    }

    /// Map CLI/command tokens (`key=value` + positional slots) against the prompt's declared
    /// arguments, validate required/unknown fields, and invoke `prompts/get`.
    pub async fn get_prompt_from_tokens<S: AsRef<str>>(
        &self,
        server_id: &str,
        prompt_name: &str,
        tokens: &[S],
    ) -> Result<McpPromptResult, McpError> {
        let prompt = self.find_prompt(server_id, prompt_name).await?;
        let mapped = map_prompt_arguments(&prompt.arguments, tokens);
        let validated = validate_prompt_arguments(&prompt, &mapped)?;
        let client = self.active_client(server_id).await?;
        client.get_prompt(prompt_name, &validated).await
    }

    /// Revoke all server principals owned by this manager and clear registered state.
    pub async fn revoke_all(&self) -> Result<(), McpError> {
        let entries: Vec<ManagedServer> = {
            let mut guard = self.state.lock().await;
            let keys: Vec<String> = guard.servers.keys().cloned().collect();
            keys.into_iter()
                .filter_map(|key| guard.servers.remove(&key))
                .collect()
        };
        let mut first_err = None;
        for mut entry in entries {
            entry.abort_listener();
            if let Err(err) = entry.client.principal().revoke_parent().await {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    async fn active_client(
        &self,
        server_id: &str,
    ) -> Result<Arc<dyn McpTransportClient>, McpError> {
        let guard = self.state.lock().await;
        let entry = guard.servers.get(server_id).ok_or_else(|| {
            McpError::ResourceNotFound(format!("MCP server `{server_id}` is not registered"))
        })?;
        entry.client.principal().check_active()?;
        Ok(Arc::clone(&entry.client))
    }

    async fn find_prompt(
        &self,
        server_id: &str,
        prompt_name: &str,
    ) -> Result<McpPromptInfo, McpError> {
        let prompts = self.list_server_prompts(server_id).await?;
        prompts
            .into_iter()
            .find(|prompt| prompt.name == prompt_name)
            .ok_or_else(|| {
                McpError::PromptNotFound(format!(
                    "MCP prompt `{prompt_name}` not found on server `{server_id}`"
                ))
            })
    }

    async fn resolve_catalog_listing(&self) -> Result<McpResolvedResource, McpError> {
        let server_ids = self.connected_servers().await;
        let mut lines = vec![
            "MCP resources (read one with mcp://<server>/<uri>; fill template {placeholders} first):"
                .to_owned(),
        ];
        let mut any_entry = false;
        for server_id in server_ids {
            let resources = self.list_server_resources(&server_id).await?;
            let templates = self.list_server_resource_templates(&server_id).await?;
            for res in resources {
                any_entry = true;
                lines.push(format!("  mcp://{server_id}/{}", res.uri));
            }
            for tmpl in templates {
                any_entry = true;
                lines.push(format!(
                    "  mcp://{server_id}/{} (template)",
                    tmpl.uri_template
                ));
            }
        }
        if !any_entry {
            lines.push("  (none)".to_owned());
        }
        let body = lines.join("\n");
        let total_bytes = body.len();
        if total_bytes > self.max_resource_bytes {
            return Err(McpError::PayloadTooLarge {
                max_bytes: self.max_resource_bytes,
                actual_bytes: total_bytes,
            });
        }
        Ok(McpResolvedResource {
            canonical_uri: "mcp://".to_owned(),
            server_id: String::new(),
            resource_uri: String::new(),
            result: McpResourceReadResult {
                contents: vec![McpResourceContent {
                    uri: "mcp://".to_owned(),
                    mime_type: Some("text/plain".to_owned()),
                    payload: McpResourcePayload::Text(body),
                }],
                total_bytes,
            },
        })
    }
}

async fn run_notification_forwarder(
    server_id: String,
    client_weak: Weak<dyn McpTransportClient>,
    mut rx: broadcast::Receiver<McpServerNotification>,
    state: Arc<Mutex<ManagerState>>,
    events: broadcast::Sender<McpManagerEvent>,
) {
    loop {
        let notification = match rx.recv().await {
            Ok(item) => item,
            Err(broadcast::error::RecvError::Lagged(_)) => {
                // Dropped notifications may include list_changed invalidations; fail safe by
                // clearing cached resource, template, and prompt snapshots for this server.
                let Some(live_client) = client_weak.upgrade() else {
                    break;
                };
                let mut guard = state.lock().await;
                if let Some(entry) = guard.servers.get_mut(&server_id) {
                    if Arc::ptr_eq(&entry.client, &live_client) {
                        entry.resources = None;
                        entry.templates = None;
                        entry.resources_cached_revision = None;
                        entry.resources_invalidation_epoch =
                            entry.resources_invalidation_epoch.saturating_add(1);
                        entry.prompts = None;
                        entry.prompts_cached_revision = None;
                        entry.prompts_invalidation_epoch =
                            entry.prompts_invalidation_epoch.saturating_add(1);
                    }
                }
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => break,
        };

        let Some(live_client) = client_weak.upgrade() else {
            break;
        };

        let event = match notification {
            McpServerNotification::ToolsListChanged { revision } => {
                McpManagerEvent::ToolsListChanged {
                    server_id: server_id.clone(),
                    revision,
                }
            }
            McpServerNotification::ResourcesListChanged { revision } => {
                let mut guard = state.lock().await;
                if let Some(entry) = guard.servers.get_mut(&server_id) {
                    if Arc::ptr_eq(&entry.client, &live_client) {
                        entry.resources = None;
                        entry.templates = None;
                        entry.resources_cached_revision = None;
                        entry.resources_invalidation_epoch =
                            entry.resources_invalidation_epoch.saturating_add(1);
                    }
                }
                McpManagerEvent::ResourcesListChanged {
                    server_id: server_id.clone(),
                    revision,
                }
            }
            McpServerNotification::ResourceUpdated { uri } => {
                let subscribed = {
                    let guard = state.lock().await;
                    guard.servers.get(&server_id).is_some_and(|entry| {
                        Arc::ptr_eq(&entry.client, &live_client)
                            && entry
                                .subscriptions
                                .get(&uri)
                                .is_some_and(SubscriptionEntry::is_active)
                    })
                };
                McpManagerEvent::ResourceUpdated {
                    server_id: server_id.clone(),
                    uri,
                    subscribed,
                }
            }
            McpServerNotification::PromptsListChanged { revision } => {
                let mut guard = state.lock().await;
                if let Some(entry) = guard.servers.get_mut(&server_id) {
                    if Arc::ptr_eq(&entry.client, &live_client) {
                        entry.prompts = None;
                        entry.prompts_cached_revision = None;
                        entry.prompts_invalidation_epoch =
                            entry.prompts_invalidation_epoch.saturating_add(1);
                    }
                }
                McpManagerEvent::PromptsListChanged {
                    server_id: server_id.clone(),
                    revision,
                }
            }
            McpServerNotification::Progress(progress) => McpManagerEvent::Progress {
                server_id: server_id.clone(),
                progress,
            },
            McpServerNotification::Other { method, params } => McpManagerEvent::Other {
                server_id: server_id.clone(),
                method,
                params,
            },
        };

        #[expect(
            clippy::let_underscore_must_use,
            reason = "having zero active manager event subscribers is normal"
        )]
        let _ = events.send(event);
    }
}
