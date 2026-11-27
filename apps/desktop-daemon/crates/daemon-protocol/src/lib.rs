//! Mirror of `src/lib/agent/bridge-protocol.ts`.
//!
//! This crate is the single source of truth for the Rust wire format.
//! The TypeScript module in the main repo MUST be regenerated from
//! here when shapes change. The conversion is mechanical: serde
//! rename_all = "camelCase" matches the JSON field names exactly.
//!
//! Protocol version is hard-coded to 1; breaking changes require
//! bumping to 2 in BOTH crates in lockstep (CI guard).

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BridgeFrame {
    Hello(HelloFrame),
    HelloAck(HelloAckFrame),
    Heartbeat(HeartbeatFrame),
    HeartbeatAck(HeartbeatAckFrame),
    ActionRequest(ActionRequestFrame),
    ActionCancel(ActionCancelFrame),
    ActionResult(ActionResultFrame),
    ActionStream(ActionStreamFrame),
    ConsentPrompt(ConsentPromptFrame),
    ConsentResponse(ConsentResponseFrame),
    ScopeUpdate(ScopeUpdateFrame),
    Resume(ResumeFrame),
    Revoke(RevokeFrame),
    Error(ErrorFrame),
}

// The TS wire format (src/lib/agent/bridge-protocol.ts) is camelCase
// for EVERY field on every frame. Without this attribute the daemon
// fails to deserialize real frames from the web app (e.g.
// `conversationId` vs `conversation_id`) and silently drops them.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloFrame {
    pub v: u32,
    pub token_hash: String,
    pub fingerprint: String,
    pub device_kind: DeviceKind,
    pub device_name: String,
    pub client_version: String,
    /// OS the daemon runs on (std::env::consts::OS: windows/macos/linux/android/…).
    /// Defaulted for wire-compat with daemons that predate this field.
    #[serde(default)]
    pub os: String,
    /// CPU architecture (std::env::consts::ARCH: x86_64/aarch64/…).
    #[serde(default)]
    pub arch: String,
    /// Optional capability negotiation (protocol v1.1). Older daemons do not
    /// send this field; the web treats a missing/empty list as "legacy daemon"
    /// and only dispatches the classic v1 capability set. Never gate the
    /// CLASSIC capabilities behind this — it only unlocks NEW actions such as
    /// `desktop.fs.patch` (hashline edits). Keep in lockstep with the web's
    /// BRIDGE_FEATURES (src/lib/agent/bridge-protocol.ts).
    #[serde(default)]
    pub features: Vec<String>,
    /// How long this daemon waits for a consent answer before it abandons
    /// the action.
    ///
    /// The web used to keep a consent prompt visible for THREE MINUTES
    /// while the daemon gave up after TWO. The owner could click "approve"
    /// in the third minute and the approval was silently dropped — the
    /// prompt was still on screen, so it LOOKED like it was working.
    ///
    /// The daemon now DECLARES its own timeout and the web honours it, so
    /// the prompt's lifetime and the daemon's lifetime are the same
    /// number by construction. serde-defaulted: a daemon that predates
    /// this field declares nothing, and the web keeps its own default.
    #[serde(default)]
    pub consent_timeout_ms: u64,
    /// One-shot manifest of tools already on the user's machine (CLIs,
    /// language servers, debug adapters — daemon-core/tools_probe.rs).
    /// Protocol v1.1: serde-defaulted, older webs ignore it. Empty/missing
    /// means "unknown", never "absent" — consumers must not gate features
    /// off a missing field, only off an explicit probe result.
    #[serde(default)]
    pub tools: Vec<crate::ToolProbe>,
}

/// One probed tool (protocol v1.1). Keep in lockstep with the web's
/// BridgeToolProbe (src/lib/agent/bridge-protocol.ts).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolProbe {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub kind: crate::ToolsProbeKind,
}

/// What the probed tool powers (mirrors tools_probe::ToolKind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolsProbeKind {
    Shell,
    Vcs,
    Lsp,
    Dap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloAckFrame {
    pub v: u32,
    pub device_id: String,
    pub scopes: Scopes,
    /// Server's own heartbeat cadence (protocol v1.2). Older servers omit
    /// it; the daemon then falls back to the cadence those servers use
    /// anyway, so one field serves both without a version bump in kind.
    #[serde(default)]
    pub heartbeat_interval_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Desktop,
    Mobile,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scopes {
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub always_allow_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatFrame {
    pub v: u32,
    pub t: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeartbeatAckFrame {
    pub v: u32,
    pub t: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionRequestFrame {
    pub v: u32,
    pub id: String,
    pub capability: String,
    pub params: serde_json::Value,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub skip_consent_prompt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionCancelFrame {
    pub v: u32,
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionResultFrame {
    pub v: u32,
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ActionError>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionStreamFrame {
    pub v: u32,
    pub id: String,
    pub seq: u64,
    pub channel: StreamChannel,
    pub data: String,
    #[serde(default)]
    pub eof: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StreamChannel {
    Stdout,
    Stderr,
    Log,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentPromptFrame {
    pub v: u32,
    pub id: String,
    pub capability: String,
    pub summary: String,
    pub params_hash: String,
    /// Optional path the consent targets (protocol v1.3): the web cockpit
    /// renders it. Older servers omit it.
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentResponseFrame {
    pub v: u32,
    pub id: String,
    pub approved: bool,
    pub remember: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeUpdateFrame {
    pub v: u32,
    pub scopes: Scopes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeFrame {
    pub v: u32,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeFrame {
    pub v: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorFrame {
    pub v: u32,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close: Option<u16>,
}

/// Close codes from src/lib/agent/bridge-protocol.ts BRIDGE_CLOSE_CODES.
pub mod close_codes {
    pub const NORMAL: u16 = 1000;
    pub const GOING_AWAY: u16 = 1001;
    pub const AUTH_FAILED: u16 = 4001;
    pub const CAPABILITY_NOT_GRANTED: u16 = 4003;
    pub const RATE_LIMITED: u16 = 4029;
    pub const REVOKED: u16 = 4401;
    pub const PROTOCOL_MISMATCH: u16 = 4400;
}

/// Crockford-base32 used by the TS `bridge-codes.ts`. Both endpoints
/// of the bridge surface use this so the QR code in the web UI is
/// decodable by the Rust daemon without a translation step.
pub const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// ── Chat sync payloads (sync.chat.push) ─────────────────────────────
//
// The server pushes conversation snapshots to paired devices as
// regular `action_request` frames with capability `sync.chat.push`.
// The daemon persists them to its local SQLite store and ACKs with
// an `action_result`. Payload shapes mirror the web app's
// `saveAndSyncChat` objects (id, title, model, provider, messages,
// updatedAt) so no extra transformation lives on either side.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncMessage {
    pub id: String,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub created_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncConversation {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub workspace_ref: Option<serde_json::Value>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub is_pinned: Option<bool>,
    #[serde(default)]
    pub updated_at: Option<u64>,
    #[serde(default)]
    pub messages: Vec<ChatSyncMessage>,
}

/// Parse helper: extract `sync.chat.push` params from an opaque
/// `serde_json::Value` params bag on an ActionRequestFrame.
pub fn parse_chat_push_params(
    params: &serde_json::Value,
) -> Result<Vec<ChatSyncConversation>, String> {
    let convs = params
        .get("conversations")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "sync.chat.push params.conversations must be an array".to_string())?;
    let mut out = Vec::with_capacity(convs.len());
    for c in convs {
        match serde_json::from_value::<ChatSyncConversation>(c.clone()) {
            Ok(conv) => out.push(conv),
            Err(e) => return Err(format!("invalid conversation entry: {e}")),
        }
    }
    Ok(out)
}

// ── Sync payloads: artifacts + projects + local archive (backwards compatible) ──
//
// The web pushes these alongside conversations when the user enables sync.
// All fields defaulted so old daemons ignore them and old pushes (without
// these arrays) still parse. New daemons persist them in ChatStore v2/v3.
// `memories`/`knowledge`/`sessions` are the local-first archive mirror:
// the web never writes them to Postgres, the daemon keeps them in chats.db.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncArtifact {
    pub id: String,
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncProject {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub updated_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncMemory {
    pub id: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    pub content: String,
    #[serde(default)]
    pub created_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncKnowledge {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub created_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncSession {
    pub id: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub created_at: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChatSyncExtra {
    #[serde(default)]
    pub artifacts: Vec<ChatSyncArtifact>,
    #[serde(default)]
    pub projects: Vec<ChatSyncProject>,
    /// Local-first archive mirror (web sends, daemon persists in chats.db).
    /// All defaulted: old web pushes omit them (empty, no-op).
    #[serde(default)]
    pub memories: Vec<ChatSyncMemory>,
    #[serde(default)]
    pub knowledge: Vec<ChatSyncKnowledge>,
    #[serde(default)]
    pub sessions: Vec<ChatSyncSession>,
}

/// Parse optional `artifacts` / `projects` arrays from the same params bag.
/// Missing arrays => empty (old web pushes still parse).
pub fn parse_chat_push_extra(params: &serde_json::Value) -> Result<ChatSyncExtra, String> {
    let mut extra = ChatSyncExtra::default();
    if let Some(arr) = params.get("artifacts").and_then(|v| v.as_array()) {
        for a in arr {
            match serde_json::from_value::<ChatSyncArtifact>(a.clone()) {
                Ok(item) => extra.artifacts.push(item),
                Err(e) => return Err(format!("invalid artifact entry: {e}")),
            }
        }
    }
    if let Some(arr) = params.get("projects").and_then(|v| v.as_array()) {
        for p in arr {
            match serde_json::from_value::<ChatSyncProject>(p.clone()) {
                Ok(item) => extra.projects.push(item),
                Err(e) => return Err(format!("invalid project entry: {e}")),
            }
        }
    }
    // Local-first archive mirror. Hard caps are defense-in-depth (the web
    // already caps at 50/20/10); oversized pushes are rejected, not
    // truncated, so a buggy sender is loud instead of silently lossy.
    // Missing arrays => empty (old web pushes still parse).
    const MAX_MEMORIES: usize = 64;
    const MAX_KNOWLEDGE: usize = 32;
    const MAX_SESSIONS: usize = 16;
    if let Some(arr) = params.get("memories").and_then(|v| v.as_array()) {
        if arr.len() > MAX_MEMORIES {
            return Err(format!("too many memory entries: {}", arr.len()));
        }
        for m in arr {
            match serde_json::from_value::<ChatSyncMemory>(m.clone()) {
                Ok(item) if !item.id.is_empty() => extra.memories.push(item),
                Ok(_) => return Err("invalid memory entry: empty id".to_string()),
                Err(e) => return Err(format!("invalid memory entry: {e}")),
            }
        }
    }
    if let Some(arr) = params.get("knowledge").and_then(|v| v.as_array()) {
        if arr.len() > MAX_KNOWLEDGE {
            return Err(format!("too many knowledge entries: {}", arr.len()));
        }
        for k in arr {
            match serde_json::from_value::<ChatSyncKnowledge>(k.clone()) {
                Ok(item) if !item.id.is_empty() => extra.knowledge.push(item),
                Ok(_) => return Err("invalid knowledge entry: empty id".to_string()),
                Err(e) => return Err(format!("invalid knowledge entry: {e}")),
            }
        }
    }
    if let Some(arr) = params.get("sessions").and_then(|v| v.as_array()) {
        if arr.len() > MAX_SESSIONS {
            return Err(format!("too many session entries: {}", arr.len()));
        }
        for t in arr {
            match serde_json::from_value::<ChatSyncSession>(t.clone()) {
                Ok(item) if !item.id.is_empty() => extra.sessions.push(item),
                Ok(_) => return Err("invalid session entry: empty id".to_string()),
                Err(e) => return Err(format!("invalid session entry: {e}")),
            }
        }
    }
    Ok(extra)
}

/// Generate a 6-char pairing code (30 bits of entropy). MUST match
/// the algorithm in `src/lib/agent/bridge-codes.ts → toBase32`.
pub fn generate_pairing_code() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 5];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    to_crockford(&bytes, 6)
}

pub fn to_crockford(bytes: &[u8], chars: usize) -> String {
    let mut out = String::with_capacity(chars);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | byte as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((buffer >> bits) & 0x1f) as usize] as char);
            if out.len() == chars {
                return out;
            }
        }
    }
    if bits > 0 && out.len() < chars {
        out.push(CROCKFORD[((buffer << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cross-implementation lockstep: the TS `Scopes` (bridge-protocol.ts /
    /// DeviceRecord.scopes) uses camelCase `alwaysAllowPaths`. If the Rust
    /// side ever renames or un-camelCases the field, live scope_update
    /// frames silently lose every path (serde default = empty) and every
    /// action starts asking for consent. Seen in the wild via the E2E
    /// matrix: fresh grants applied live never took effect.
    #[test]
    fn scopes_roundtrip_from_ts_shape() {
        let ts = r#"{"capabilities":["desktop.fs.read","desktop.shell.execute"],"alwaysAllowPaths":["/tmp/work"]}"#;
        let scopes: Scopes = serde_json::from_str(ts).expect("TS scopes JSON must deserialize");
        assert_eq!(scopes.capabilities.len(), 2);
        assert_eq!(scopes.always_allow_paths.len(), 1, "camelCase alwaysAllowPaths must map to always_allow_paths");
        assert_eq!(scopes.always_allow_paths[0], "/tmp/work");
        // And the daemon must emit the same shape back.
        let wire = serde_json::to_string(&scopes).unwrap();
        assert!(wire.contains("alwaysAllowPaths"), "wire format must stay camelCase: {wire}");
        // Missing field (older server) = empty, never an error.
        let minimal: Scopes = serde_json::from_str("{}").unwrap();
        assert!(minimal.always_allow_paths.is_empty() && minimal.capabilities.is_empty());
    }

    #[test]
    fn chat_push_extra_parses_archive_mirror_and_stays_backwards_compatible() {
        // New web shape: memories/knowledge/sessions ride alongside.
        let full = serde_json::json!({
            "conversations": [],
            "artifacts": [],
            "projects": [],
            "memories": [{"id": "m1", "agentId": "default", "role": "user", "content": "hola", "createdAt": 1}],
            "knowledge": [{"id": "k1", "name": "doc", "bytes": 10, "createdAt": 1}],
            "sessions": [{"id": "s1", "title": "T", "provider": "openrouter", "model": "openrouter/free", "createdAt": 1}]
        });
        let extra = parse_chat_push_extra(&full).expect("full shape parses");
        assert_eq!(extra.memories.len(), 1);
        assert_eq!(extra.knowledge.len(), 1);
        assert_eq!(extra.sessions.len(), 1);
        assert_eq!(extra.memories[0].agent_id.as_deref(), Some("default"));
        // Old web shape (no new arrays) => empty, never an error.
        let old = serde_json::json!({"conversations": []});
        let extra = parse_chat_push_extra(&old).expect("old shape parses");
        assert!(extra.memories.is_empty() && extra.knowledge.is_empty() && extra.sessions.is_empty());
        assert!(extra.artifacts.is_empty() && extra.projects.is_empty());
        // Defense in depth: oversized pushes are loud, not silently lossy.
        let big_mem: Vec<_> = (0..65).map(|i| serde_json::json!({"id": format!("m{i}"), "content": "x"})).collect();
        let evil = serde_json::json!({"conversations": [], "memories": big_mem});
        assert!(parse_chat_push_extra(&evil).is_err());
        let evil_id = serde_json::json!({"conversations": [], "memories": [{"id": "", "content": "x"}]});
        assert!(parse_chat_push_extra(&evil_id).is_err());
    }
}
