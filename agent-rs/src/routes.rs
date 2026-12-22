//! Route table for `backend/agent.ts` `agentApi` (plus the engine routes
//! in `backend/admin.ts:772-780` that gate it). Every route is
//! desktop-only: admin.ts refuses `/admin/agent/*` off-desktop with
//! 404 "The agent runs in the desktop app only".

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub method: &'static str,
    pub path: &'static str,
    /// Operation name dispatched to [`crate::service::AgentService`].
    pub op: &'static str,
}

pub const ROUTES: &[Route] = &[
    // admin.ts engine lifecycle (agent-engine.ts / opencode-rs engine.rs)
    Route {
        method: "GET",
        path: "/admin/agent/engine",
        op: "engine_status",
    },
    Route {
        method: "POST",
        path: "/admin/agent/engine/install",
        op: "engine_install",
    },
    Route {
        method: "POST",
        path: "/admin/agent/engine/install/cancel",
        op: "engine_install_cancel",
    },
    Route {
        method: "POST",
        path: "/admin/agent/engine/start",
        op: "engine_start",
    },
    // agent.ts agentApi
    Route {
        method: "GET",
        path: "/admin/agent/session/forms",
        op: "session_forms",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/form",
        op: "session_form",
    },
    Route {
        method: "GET",
        path: "/admin/agent/trust",
        op: "trust_inspect",
    },
    Route {
        method: "POST",
        path: "/admin/agent/trust/allow",
        op: "trust_allow",
    },
    Route {
        method: "POST",
        path: "/admin/agent/trust/revoke",
        op: "trust_revoke",
    },
    Route {
        method: "GET",
        path: "/admin/agent/folders",
        op: "folders",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/git",
        op: "session_git",
    },
    Route {
        method: "GET",
        path: "/admin/agent/session/terminal",
        op: "terminal_state",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/terminal/run",
        op: "terminal_run",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/terminal/stop",
        op: "terminal_stop",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/terminal/clear",
        op: "terminal_clear",
    },
    Route {
        method: "GET",
        path: "/admin/agent/library",
        op: "library_get",
    },
    Route {
        method: "POST",
        path: "/admin/agent/library",
        op: "library_save",
    },
    Route {
        method: "GET",
        path: "/admin/agent/skills",
        op: "skills",
    },
    Route {
        method: "GET",
        path: "/admin/agent/mcp",
        op: "mcp_catalog",
    },
    Route {
        method: "POST",
        path: "/admin/agent/mcp",
        op: "mcp_save_selection",
    },
    Route {
        method: "POST",
        path: "/admin/agent/models/sync",
        op: "models_sync",
    },
    Route {
        method: "GET",
        path: "/admin/agent/models",
        op: "models",
    },
    Route {
        method: "GET",
        path: "/admin/agent/sessions",
        op: "sessions",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/delete",
        op: "session_delete",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/create",
        op: "session_create",
    },
    Route {
        method: "GET",
        path: "/admin/agent/session",
        op: "session_get",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/inbox/cancel",
        op: "inbox_cancel",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/inbox/steer",
        op: "inbox_steer",
    },
    Route {
        method: "GET",
        path: "/admin/agent/session/children",
        op: "session_children",
    },
    Route {
        method: "GET",
        path: "/admin/agent/session/project",
        op: "project_get",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/project/source",
        op: "project_source",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/project",
        op: "project_save",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/prompt",
        op: "session_prompt",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/approve",
        op: "session_approve",
    },
    Route {
        method: "GET",
        path: "/admin/agent/session/changes",
        op: "session_changes",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/recording/resolve",
        op: "recording_resolve",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/undo",
        op: "session_undo",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/model",
        op: "session_model",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/rename",
        op: "session_rename",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/cancel",
        op: "session_cancel",
    },
    Route {
        method: "POST",
        path: "/admin/agent/session/mode",
        op: "session_mode",
    },
    Route {
        method: "GET",
        path: "/admin/agent/rules",
        op: "rules",
    },
    Route {
        method: "POST",
        path: "/admin/agent/rules/remove",
        op: "rules_remove",
    },
    Route {
        method: "GET",
        path: "/admin/agent/events",
        op: "events",
    },
];

pub fn lookup(method: &str, path: &str) -> Option<&'static Route> {
    ROUTES.iter().find(|r| r.method == method && r.path == path)
}

/// Engine modes (agent-engine.ts `ENGINE_MODES`): mode -> engine agent
/// name + description. Permission rules live in opencode-rs config.
pub const ENGINE_MODES: &[(&str, &str, &str)] = &[
    ("ask", "polygate-ask", "Ask for approval: reading is allowed; edits, commands and anything outside the working folder ask first."),
    ("accept-edits", "polygate-accept-edits", "Accept edits: reading and edits are allowed; commands and anything outside the working folder ask first."),
    ("plan", "polygate-plan", "Plan: reading only; no edits and no commands until the plan is approved."),
    ("rules", "polygate-rules", "Rules-based approvals: project edits are allowed; exact hardened inspections and project rules are checked by Polygate. Unknown commands ask."),
    ("full", "polygate-full", "Full access: no ordinary approval prompts until you change the mode, or the app or engine restarts. Commands have your account access. Requires explicit consent."),
];

pub const FULL_CONSENT: &str = "Full access needs explicit confirmation: commands can access your files, network and Polygate data with your account access.";

pub fn check_mode(raw: Option<&str>) -> Result<&'static str, (u16, String, &'static str)> {
    match raw.and_then(|m| ENGINE_MODES.iter().find(|(mode, _, _)| *mode == m)) {
        Some((mode, _, _)) => Ok(mode),
        None => Err((
            400,
            format!(
                "Unknown mode. Use one of: {}.",
                ENGINE_MODES
                    .iter()
                    .map(|(m, _, _)| *m)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "agent_mode",
        )),
    }
}

pub fn mode_of(agent: &str) -> &'static str {
    ENGINE_MODES
        .iter()
        .find(|(_, name, _)| *name == agent)
        .map(|(mode, _, _)| *mode)
        .unwrap_or("")
}

/// Original `noteFor`: consent note on an approval card.
pub fn note_for(action: &str, resources: &[String]) -> &'static str {
    if action.starts_with("polygate_shared_") {
        return "This calls a shared MCP tool. It can access the server’s files or services with its configured credentials. Sharing a tool does not make it read-only or sandboxed.";
    }
    if action == "shell" {
        return if resources.iter().any(|r| runs_project_code(r)) {
            "This runs the project's code with your account's access: whatever its scripts do, they can do as you."
        } else {
            "This command runs with your account's access."
        };
    }
    if action == "external_directory" {
        return "This is outside the working folder.";
    }
    if action == "webfetch" || action == "websearch" {
        return "This goes to the internet.";
    }
    ""
}

fn runs_project_code(resource: &str) -> bool {
    // /\b(npm|pnpm|yarn|bunx?|npx|node|deno|tsx|ts-node|python3?|py|pip3?|pytest|jest|vitest|mocha|make|cmake|cargo|go|dotnet|gradlew?|mvn|php|composer|ruby|bundle|rake|java)\b|(^|[\s;&|(])\.{1,2}[\/]/i
    const WORDS: &[&str] = &[
        "npm", "pnpm", "yarn", "bun", "bunx", "npx", "node", "deno", "tsx", "ts-node", "python",
        "python3", "py", "pip", "pip3", "pytest", "jest", "vitest", "mocha", "make", "cmake",
        "cargo", "go", "dotnet", "gradle", "gradlew", "mvn", "php", "composer", "ruby", "bundle",
        "rake", "java",
    ];
    let lower = resource.to_lowercase();
    let word_hit = lower
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .any(|w| WORDS.contains(&w));
    if word_hit {
        return true;
    }
    let bytes = lower.as_bytes();
    for i in 0..bytes.len() {
        let at_boundary =
            i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b';' | b'&' | b'|' | b'(');
        if at_boundary && bytes[i] == b'.' {
            let rest = &lower[i..];
            if rest.starts_with("./")
                || rest.starts_with(".\\")
                || rest.starts_with("../")
                || rest.starts_with("..\\")
            {
                return true;
            }
        }
    }
    false
}

/// Original `sessionTitle`: strip markup, collapse space, cap 120 chars,
/// fall back to a dated label. `created_label` is the caller's locale
/// date string for `created` ("" if none) — formatting stays with the
/// coordinator so this stays pure.
pub fn session_title(raw: Option<&str>, created_label: &str) -> String {
    let raw = raw.unwrap_or_default();
    let mut clean = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '<' {
            // </?[A-Za-z_][\w.-]*[^>]*>
            let rest: String = chars.clone().collect();
            if let Some(end) = rest.find('>') {
                let inner = &rest[..end];
                let inner = inner.strip_prefix('/').unwrap_or(inner);
                if inner
                    .chars()
                    .next()
                    .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
                {
                    for _ in 0..=end {
                        chars.next();
                    }
                    clean.push(' ');
                    continue;
                }
            }
        }
        clean.push(c);
    }
    let clean: String = clean
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect();
    if clean.chars().any(|c| c.is_alphanumeric()) {
        clean
    } else {
        format!("Session {created_label}").trim().to_string()
    }
}
