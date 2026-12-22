//! rmcp 3.13 integration.
//!
//! [`HubHandler`] is the hand-written `ServerHandler` research/mcp.md §5
//! calls for: runtime-discovered tools cannot use `#[tool]` macros, so
//! `list_tools`/`call_tool` dispatch through the hub registry. Protocol
//! versions are narrowed to Polygate's three (`2025-06-18`, `2025-03-26`,
//! `2024-11-05`) — rmcp 3.13's `KNOWN_VERSIONS` does contain all three
//! (verified in the crate source), plus newer ones we do not advertise.
//! Capabilities advertise tools only: no resources/prompts/sampling.
//!
//! [`LegacySseTransport`] is the hand-rolled rmcp `Transport<RoleClient>`
//! for the 2024-11-05 HTTP+SSE transport rmcp deliberately does not ship.

use crate::channel::{Channel, ChannelError, ChannelEvent, HttpTransport, SseChannel};
use crate::hub::{Hub, Principal};
use crate::types::{McpServer, PROTOCOLS};
use rmcp::model::{
    CallToolRequestParams, CallToolResult, Implementation, ListToolsResult, PaginatedRequestParams,
    ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleClient, RoleServer, RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::{ErrorData as McpError, ServerHandler};
use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;
use tokio::sync::mpsc;

/// ServerHandler bound to one admitted principal + scope. The HTTP layer
/// authenticates first, then constructs this per connection/request.
pub struct HubHandler {
    hub: Arc<Hub>,
    principal: Principal,
    scope: String,
}

impl HubHandler {
    pub fn new(hub: Arc<Hub>, principal: Principal, scope: String) -> Self {
        Self {
            hub,
            principal,
            scope,
        }
    }
}

fn to_mcp_error(e: crate::channel::RpcError) -> McpError {
    McpError::new(rmcp::model::ErrorCode(e.code as i32), e.message, None)
}

impl ServerHandler for HubHandler {
    fn get_info(&self) -> ServerConfig {
        let name = if self.scope.is_empty() {
            "polygate".to_string()
        } else {
            format!("polygate-{}", self.scope)
        };
        let title = if self.scope.is_empty() {
            "Polygate MCP hub".to_string()
        } else {
            format!("{} via Polygate", self.scope)
        };
        let mut info = Implementation::new(name, self.hub.deps().version.clone());
        info.title = Some(title);
        let mut config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(info);
        config.protocol_version = ProtocolVersion::V_2025_06_18;
        if self.scope.is_empty() {
            config = config.with_instructions(
                "Tools from the MCP servers connected to Polygate. Each name starts with its server, as in server__tool; polygate__ tools report on the gateway itself.",
            );
        }
        config
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[
            ProtocolVersion::V_2025_06_18,
            ProtocolVersion::V_2025_03_26,
            ProtocolVersion::V_2024_11_05,
        ])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let tools = self
            .hub
            .list_tools(&self.principal, &self.scope)
            .await
            .map_err(to_mcp_error)?;
        let tools: Vec<Tool> = tools
            .into_iter()
            .filter_map(|t| {
                serde_json::to_value(&t)
                    .ok()
                    .and_then(|v| serde_json::from_value(v).ok())
            })
            .collect();
        Ok(ListToolsResult {
            tools,
            ..Default::default()
        })
    }

    fn get_tool(&self, _name: &str) -> Option<Tool> {
        // Dynamic registry: returning None bypasses rmcp's static
        // validation; the hub validates against live definitions.
        None
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, McpError> {
        let args = request
            .arguments
            .map(Value::Object)
            .unwrap_or_else(|| serde_json::json!({}));
        let result = self
            .hub
            .call_tool(
                &request.name,
                &args,
                Some(&self.principal),
                &self.scope,
                "client",
            )
            .await
            .map_err(to_mcp_error)?;
        let result: CallToolResult = serde_json::from_value(result)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(result.into())
    }
}

/// Sanity anchor for the version narrowing above.
pub const SUPPORTED: [&str; 3] = PROTOCOLS;

// ------------------------------------------------------------ legacy SSE

/// rmcp `Transport<RoleClient>` over the legacy HTTP+SSE channel
/// (same-origin endpoint check included). Construct, `open()` via
/// [`LegacySseTransport::connect`], then hand to rmcp's client service.
pub struct LegacySseTransport {
    channel: Arc<SseChannel>,
    events: mpsc::UnboundedReceiver<ChannelEvent>,
}

impl LegacySseTransport {
    pub async fn connect(
        server: McpServer,
        route_id: String,
        http: Arc<dyn HttpTransport>,
    ) -> Result<Self, ChannelError> {
        let (tx, rx) = mpsc::unbounded_channel();
        let channel = Arc::new(SseChannel::new(server, route_id, http, tx));
        channel.open().await?;
        Ok(Self {
            channel,
            events: rx,
        })
    }
}

#[derive(Debug)]
pub struct LegacySseError(String);
impl std::fmt::Display for LegacySseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for LegacySseError {}

impl Transport<RoleClient> for LegacySseTransport {
    type Error = LegacySseError;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        let channel = self.channel.clone();
        async move {
            let value = serde_json::to_value(&item).map_err(|e| LegacySseError(e.to_string()))?;
            channel
                .send(&value, None)
                .await
                .map_err(|e| LegacySseError(e.to_string()))
        }
    }

    // Trait signature is `impl Future`, not async fn.
    #[allow(clippy::manual_async_fn)]
    fn receive(
        &mut self,
    ) -> impl std::future::Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        async move {
            loop {
                match self.events.recv().await {
                    Some(ChannelEvent::Message(v)) => {
                        if let Ok(msg) = serde_json::from_value(v) {
                            return Some(msg);
                        }
                        // Unparseable downstream message: skip, as the
                        // original channel does with non-JSON lines.
                    }
                    Some(ChannelEvent::Closed(_)) | None => return None,
                }
            }
        }
    }

    fn close(&mut self) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send {
        let channel = self.channel.clone();
        async move {
            channel.close();
            Ok(())
        }
    }
}
