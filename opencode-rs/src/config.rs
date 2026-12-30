//! The configuration and environment Polygate writes for the engine
//! (`agent-engine.ts`: `ENGINE_PERMISSIONS`, `ENGINE_MODES`,
//! `engineConfig`, `engineEnv`, `enginePaths`, `freeIdentityProblem`,
//! `selfTest` evaluation).

use crate::api::{AgentInfo, ConfigDoc, EngineModelInfo, PermissionRule, SkillInfo};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Pinned engine version. Upgraded to OpenCode 2.7.0 (npm `latest`,
/// 2026-12-29) ahead of upstream Polygate's 2.3.0 pin (ADR-019 amendment);
/// the bridge identity recipe's presented version is a separate concern.
pub const ENGINE_VERSION: &str = "2.7.0";
pub const BUILTIN_ENGINE_SKILLS: [&str; 3] = ["opencode", "report", "browser"];
/// Assumed output limit for a model whose limits Polygate does not know.
pub const UNKNOWN_OUTPUT: u64 = 32000;
/// Longest data path before Git snapshot paths break on Windows.
/// Only enforced on Windows; unix paths have no such limit.
pub const MAX_DATA_PATH: usize = 110;

fn rule(action: &str, resource: &str, effect: &str) -> PermissionRule {
    PermissionRule {
        action: action.to_string(),
        resource: resource.to_string(),
        effect: effect.to_string(),
    }
}

/// Shared permission rules, in order (later rules win in OpenCode 2.x).
pub fn engine_permissions() -> Vec<PermissionRule> {
    vec![
        rule("*", "*", "ask"),
        rule("read", "*", "allow"),
        rule("read", "*.env", "ask"),
        rule("read", "*.env.*", "ask"),
        rule("glob", "*", "allow"),
        rule("grep", "*", "allow"),
        rule("question", "*", "allow"),
        rule("skill", "*", "allow"),
        rule("edit", "*", "ask"),
        rule("shell", "*", "ask"),
        // 2.7.0: Code Mode scripts call the engine API under this
        // action, no longer covered by shell rules; ask explicitly.
        rule("opencode_api", "*", "ask"),
        rule("external_directory", "*", "ask"),
        rule("webfetch", "*", "allow"),
        rule("websearch", "*", "allow"),
        rule("subagent", "*", "ask"),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ask,
    AcceptEdits,
    Plan,
    Rules,
    Full,
}

impl Mode {
    pub const ALL: [Mode; 5] = [
        Mode::Ask,
        Mode::AcceptEdits,
        Mode::Plan,
        Mode::Rules,
        Mode::Full,
    ];
    pub fn id(&self) -> &'static str {
        match self {
            Mode::Ask => "ask",
            Mode::AcceptEdits => "accept-edits",
            Mode::Plan => "plan",
            Mode::Rules => "rules",
            Mode::Full => "full",
        }
    }
    pub fn agent_id(&self) -> &'static str {
        match self {
            Mode::Ask => "polygate-ask",
            Mode::AcceptEdits => "polygate-accept-edits",
            Mode::Plan => "polygate-plan",
            Mode::Rules => "polygate-rules",
            Mode::Full => "polygate-full",
        }
    }
    pub fn description(&self) -> &'static str {
        match self {
            Mode::Ask => "Ask for approval: reading is allowed; edits, commands and anything outside the working folder ask first.",
            Mode::AcceptEdits => "Accept edits: reading and edits are allowed; commands and anything outside the working folder ask first.",
            Mode::Plan => "Plan: reading only; no edits and no commands until the plan is approved.",
            Mode::Rules => "Rules-based approvals: project edits are allowed; exact hardened inspections and project rules are checked by Polygate. Unknown commands ask.",
            Mode::Full => "Full access: no ordinary approval prompts until you change the mode, or the app or engine restarts. Commands have your account access. Requires explicit consent.",
        }
    }
    /// The mode's own rules, appended after the shared ones. Full access
    /// deliberately adds none: only the live controller answers yes, so a
    /// persisted session cannot keep it across a restart.
    pub fn permissions(&self) -> Vec<PermissionRule> {
        match self {
            Mode::AcceptEdits | Mode::Rules => vec![rule("edit", "*", "allow")],
            Mode::Plan => vec![
                rule("edit", "*", "deny"),
                rule("shell", "*", "deny"),
                rule("opencode_api", "*", "deny"),
                rule("subagent", "*", "deny"),
                rule("polygate_shared_*", "*", "deny"),
            ],
            Mode::Ask | Mode::Full => Vec::new(),
        }
    }
    pub fn from_agent_id(agent: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.agent_id() == agent)
    }
}

/// Deny rules keeping file tools out of Polygate's own folders. `folders`
/// must already be resolved absolute paths; they are normalised to forward
/// slashes with no trailing slash, de-duplicated, order preserved.
pub fn protected_rules(folders: &[String]) -> Vec<PermissionRule> {
    let mut seen: Vec<String> = Vec::new();
    for f in folders {
        let norm = f.replace('\\', "/");
        let norm = norm.trim_end_matches('/').to_string();
        if !seen.contains(&norm) {
            seen.push(norm);
        }
    }
    seen.iter()
        .flat_map(|f| {
            ["external_directory", "read", "edit"]
                .into_iter()
                .map(move |action| rule(action, &format!("{f}/*"), "deny"))
        })
        .collect()
}

/// One model offered to the engine (from Polygate's catalog/chains).
#[derive(Debug, Clone, PartialEq)]
pub struct EngineModel {
    pub id: String,
    pub name: String,
    pub context: u64,
    pub output: u64,
    pub reasoning: bool,
}

pub struct EngineConfigOptions<'a> {
    pub gateway_url: &'a str,
    pub models: &'a [EngineModel],
    pub protect: &'a [String],
    pub shell: Option<&'a str>,
    pub mcp: bool,
    pub skills: Option<&'a str>,
}

fn rules_json(rules: &[PermissionRule]) -> Value {
    Value::Array(
        rules
            .iter()
            .map(|r| json!({ "action": r.action, "resource": r.resource, "effect": r.effect }))
            .collect(),
    )
}

/// `engineConfig()` exactly: one provider (`polygate`, OpenAI-compatible,
/// key from env), provider-use policies denying everything else, the five
/// mode agents, the env-scrub plugin, Exa web search, optional skills dir
/// and optional shared-MCP remote server.
pub fn engine_config(o: &EngineConfigOptions) -> Value {
    let mut models = Map::new();
    for m in o.models {
        let window = if m.context > 0 { m.context } else { 32000 };
        let output = if m.output > 0 {
            m.output
        } else {
            UNKNOWN_OUTPUT.min(window / 2)
        };
        let mut entry = Map::new();
        entry.insert(
            "name".to_string(),
            json!(if m.name.is_empty() { &m.id } else { &m.name }),
        );
        entry.insert(
            "limit".to_string(),
            json!({ "context": window, "output": output }),
        );
        entry.insert("capabilities".to_string(), json!({ "tools": true }));
        if m.reasoning {
            entry.insert(
                "variants".to_string(),
                Value::Array(
                    ["low", "medium", "high"]
                        .into_iter()
                        .map(|id| json!({ "id": id, "body": { "reasoning_effort": id } }))
                        .collect(),
                ),
            );
        }
        models.insert(m.id.clone(), Value::Object(entry));
    }
    let guard = protected_rules(o.protect);
    let shared: Vec<PermissionRule> = engine_permissions()
        .into_iter()
        .chain(guard.iter().cloned())
        .collect();
    let mut agents = Map::new();
    for mode in Mode::ALL {
        let own: Vec<PermissionRule> = mode
            .permissions()
            .into_iter()
            .chain(guard.iter().cloned())
            .collect();
        agents.insert(
            mode.agent_id().to_string(),
            json!({
                "description": mode.description(),
                "mode": "primary",
                "permissions": rules_json(&own),
            }),
        );
    }
    let gateway = o.gateway_url.trim_end_matches('/');
    let mut cfg = Map::new();
    cfg.insert(
        "$schema".to_string(),
        json!("https://opencode.ai/config.json"),
    );
    cfg.insert("update".to_string(), json!("disable"));
    cfg.insert("share".to_string(), json!("disabled"));
    cfg.insert("snapshots".to_string(), json!(true));
    if let Some(shell) = o.shell {
        cfg.insert("shell".to_string(), json!(shell));
    }
    cfg.insert(
        "providers".to_string(),
        json!({
            "polygate": {
                "name": "Polygate",
                "package": "@ai-sdk/openai-compatible",
                "env": ["POLYGATE_AGENT_KEY"],
                "settings": {
                    "baseURL": format!("{gateway}/v1"),
                    "apiKey": "{env:POLYGATE_AGENT_KEY}",
                },
                "models": Value::Object(models),
            }
        }),
    );
    cfg.insert(
        "policies".to_string(),
        json!([
            { "action": "provider.use", "resource": "*", "effect": "deny" },
            { "action": "provider.use", "resource": "polygate", "effect": "allow" },
        ]),
    );
    cfg.insert("permissions".to_string(), rules_json(&shared));
    cfg.insert("agents".to_string(), Value::Object(agents));
    cfg.insert("plugins".to_string(), json!(["./polygate-scrub"]));
    cfg.insert("websearch".to_string(), json!({ "provider": "exa" }));
    if let Some(skills) = o.skills {
        cfg.insert("skills".to_string(), json!([skills]));
    }
    if o.mcp {
        cfg.insert(
            "mcp".to_string(),
            json!({
                "servers": {
                    "polygate_shared": {
                        "type": "remote",
                        "url": format!("{gateway}/mcp"),
                        "headers": { "Authorization": "Bearer {env:POLYGATE_AGENT_KEY}" },
                        "oauth": false,
                        "codemode": false,
                    }
                }
            }),
        );
    }
    Value::Object(cfg)
}

/// The env-scrub plugin Polygate writes next to the config: shell commands
/// the agent runs must not inherit the engine password or the agent key.
/// (JavaScript the engine loads; a native core would need an equivalent
/// guarantee, not this file.)
pub const PLUGIN_NAME: &str = "polygate-scrub";
pub const PLUGIN_SOURCE: &str = r#"// Written by Polygate. Commands the agent runs must not inherit the engine's password or the agent's key.
const SECRETS = ["OPENCODE_PASSWORD", "OPENCODE_SERVER_PASSWORD", "POLYGATE_AGENT_KEY"];
export default {
  id: "polygate.scrub-env",
  setup(context) {
    return context.shell.hook("create.before", (input) => { for (const name of SECRETS) input.env[name] = undefined; })
      .then((registration) => () => registration.dispose());
  },
};
"#;

/// Engine filesystem layout under the agent root (`enginePaths`).
#[derive(Debug, Clone, PartialEq)]
pub struct EnginePaths {
    pub root: PathBuf,
    pub bin: PathBuf,
    pub exe: PathBuf,
    pub manifest: PathBuf,
    pub home: PathBuf,
    pub config: PathBuf,
    pub config_dir: PathBuf,
    pub cache: PathBuf,
    pub state: PathBuf,
    pub userhome: PathBuf,
    pub data: PathBuf,
    pub log: PathBuf,
    pub skills: PathBuf,
}

impl EnginePaths {
    /// On Windows, `data` is shortened when it would exceed
    /// [`MAX_DATA_PATH`]: `%LOCALAPPDATA%\PolygateAgent`, then
    /// `<drive root>\PolygateAgent`. The caller supplies the
    /// fallbacks so this stays pure/testable. On Linux/macOS the
    /// data folder always stays under the agent root.
    pub fn new(root: &Path, local_app_data: Option<&Path>, home_dir: &Path) -> Self {
        let home = root.join("home");
        let config = home.join("config");
        let bin = root.join("engine").join(ENGINE_VERSION);
        let mut data = root.join("data");
        if cfg!(windows) && data.to_string_lossy().len() > MAX_DATA_PATH {
            data = local_app_data.unwrap_or(home_dir).join("PolygateAgent");
        }
        if cfg!(windows) && data.to_string_lossy().len() > MAX_DATA_PATH {
            let drive_root = root
                .ancestors()
                .last()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/"));
            data = drive_root.join("PolygateAgent");
        }
        EnginePaths {
            exe: bin.join(crate::install::exe_name_for_os(std::env::consts::OS)),
            manifest: bin.join("manifest.json"),
            config_dir: config.join("opencode"),
            cache: home.join("cache"),
            state: home.join("state"),
            userhome: home.join("userhome"),
            log: root.join("engine.log"),
            skills: root.join("skills"),
            root: root.to_path_buf(),
            bin,
            home,
            config,
            data,
        }
    }
}

/// `engineEnv`: the user's environment minus Polygate/OpenCode/XDG keys,
/// plus isolated XDG homes, the engine password, the agent key, and the
/// disable switches (project config, Claude Code files, auto-update,
/// model-list download).
pub fn engine_env(
    paths: &EnginePaths,
    password: &str,
    agent_key: &str,
    parent: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = parent
        .iter()
        .filter(|(k, _)| {
            let upper = k.to_ascii_uppercase();
            !(upper.starts_with("POLYGATE_")
                || upper.starts_with("OPENCODE_")
                || upper.starts_with("XDG_"))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let set = |env: &mut BTreeMap<String, String>, k: &str, v: String| {
        env.insert(k.to_string(), v);
    };
    set(
        &mut env,
        "XDG_CONFIG_HOME",
        paths.config.to_string_lossy().into_owned(),
    );
    set(
        &mut env,
        "XDG_DATA_HOME",
        paths.data.to_string_lossy().into_owned(),
    );
    set(
        &mut env,
        "XDG_CACHE_HOME",
        paths.cache.to_string_lossy().into_owned(),
    );
    set(
        &mut env,
        "XDG_STATE_HOME",
        paths.state.to_string_lossy().into_owned(),
    );
    set(
        &mut env,
        "OPENCODE_TEST_HOME",
        paths.userhome.to_string_lossy().into_owned(),
    );
    set(&mut env, "OPENCODE_PASSWORD", password.to_string());
    set(&mut env, "POLYGATE_AGENT_KEY", agent_key.to_string());
    for k in [
        "OPENCODE_DISABLE_PROJECT_CONFIG",
        "OPENCODE_CONFIG_PROJECT_DISABLE",
        "OPENCODE_DISABLE_CLAUDE_CODE",
        "OPENCODE_DISABLE_CLAUDE_CODE_SKILLS",
        "OPENCODE_DISABLE_AUTOUPDATE",
        "OPENCODE_DISABLE_MODELS_FETCH",
    ] {
        set(&mut env, k, "1".to_string());
    }
    env
}

/// The agent's shell: PowerShell 7 if present, else Windows PowerShell.
/// `which` is injected (`Bun.which` in the original).
pub fn choose_shell(which: impl Fn(&str) -> Option<String>, system_root: &str) -> String {
    which("pwsh").unwrap_or_else(|| {
        format!(
            "{}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            system_root.trim_end_matches('\\')
        )
    })
}

/// The agent's shell on Linux/macOS: the user's `$SHELL` when it is
/// an absolute path to an existing file, else the first of
/// bash/zsh/sh on PATH, else `/bin/sh`. `which`/`exists` are
/// injected so this stays pure/testable. (Omitting `shell` would
/// leave the choice to OpenCode's own detection; pinning it keeps
/// the scrub plugin and permission rules on a known shell.)
pub fn choose_unix_shell(
    shell_env: Option<&str>,
    which: impl Fn(&str) -> Option<String>,
    exists: impl Fn(&str) -> bool,
) -> String {
    if let Some(shell) = shell_env.map(str::trim).filter(|s| !s.is_empty()) {
        if shell.starts_with('/') && exists(shell) {
            return shell.to_string();
        }
    }
    for name in ["bash", "zsh", "sh"] {
        if let Some(found) = which(name) {
            return found;
        }
    }
    "/bin/sh".to_string()
}

/// OpenCode Free gate: the bridge-presented version must equal the pinned
/// engine version, unless the user allowed drift. Empty `presented`
/// (unknown) is not a problem. Returns `""` when usable.
pub fn free_identity_problem(presented: &str, allow_drift: bool) -> String {
    if allow_drift || presented.is_empty() || presented == ENGINE_VERSION {
        return String::new();
    }
    format!(
        "OpenCode Free is blocked by Polygate's Agent compatibility check: the bridge reports OpenCode {presented}, but the Agent engine is pinned to {ENGINE_VERSION}. Resync models does not change engine versions. Use another provider until a validated engine update is available."
    )
}

/// Evaluate the post-start self-test (`selfTest`) over already-fetched
/// payloads. Any problem means the engine must be stopped, never used.
/// `expected_mcp` is the MCP block as the engine reports it back (agent key
/// substituted); pass `None` when MCP is not configured.
#[allow(clippy::too_many_arguments)]
pub fn self_test_problems(
    info_version: &str,
    config_docs: &[ConfigDoc],
    skills: &[SkillInfo],
    models: &[EngineModelInfo],
    agents: &[AgentInfo],
    cfg: &Value,
    paths: &EnginePaths,
    expected_mcp: Option<&Value>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if info_version != ENGINE_VERSION {
        problems.push(format!(
            "it is OpenCode {info_version}, not {ENGINE_VERSION}"
        ));
    }
    let norm = |p: &str| p.replace('\\', "/").to_lowercase();
    let ours: Vec<String> = [
        paths.config_dir.to_string_lossy().into_owned(),
        paths
            .config_dir
            .join("opencode.json")
            .to_string_lossy()
            .into_owned(),
    ]
    .iter()
    .map(|p| norm(p))
    .collect();
    for doc in config_docs {
        let path = doc.path.clone().unwrap_or_default();
        if !ours.contains(&norm(&path)) {
            problems.push(format!("it read configuration from {path}"));
        }
        if norm(&path) == ours[1] {
            let reported = doc
                .info
                .as_ref()
                .and_then(|i| i.get("mcp"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let expected = expected_mcp.cloned().unwrap_or_else(|| json!({}));
            if reported != expected {
                problems
                    .push("its MCP connections are not the ones Polygate configured".to_string());
            }
        }
    }
    let skill_root = format!("{}/", norm(&paths.skills.to_string_lossy()));
    for skill in skills {
        let path = skill.path.clone().unwrap_or_default();
        if !norm(&path).starts_with(&skill_root) && !crate::api::is_builtin_engine_skill(skill) {
            problems.push(format!(
                "it offers the skill {} from {}, outside Polygate's skills",
                skill.id, path
            ));
        }
    }
    for model in models {
        if model.provider_id.as_deref() != Some("polygate") {
            problems.push(format!(
                "it offers {}/{}, a provider Polygate did not configure",
                model.provider_id.clone().unwrap_or_default(),
                model.id
            ));
        }
    }
    // Expected rule tails: build = shared; each mode agent = shared + own.
    let parse_rules = |v: Option<&Value>| -> Vec<PermissionRule> {
        v.and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| {
                        Some(PermissionRule {
                            action: r.get("action")?.as_str()?.to_string(),
                            resource: r.get("resource")?.as_str()?.to_string(),
                            effect: r.get("effect")?.as_str()?.to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let shared = parse_rules(cfg.get("permissions"));
    let mut expected: Vec<(String, Vec<PermissionRule>)> =
        vec![("build".to_string(), shared.clone())];
    if let Some(agents_cfg) = cfg.get("agents").and_then(Value::as_object) {
        for (id, agent_cfg) in agents_cfg {
            let mut rules = shared.clone();
            rules.extend(parse_rules(agent_cfg.get("permissions")));
            expected.push((id.clone(), rules));
        }
    }
    for (id, want) in &expected {
        let rules: Vec<PermissionRule> = agents
            .iter()
            .find(|a| &a.id == id)
            .map(|a| a.permissions.clone())
            .unwrap_or_default();
        // Find the last position where `want` appears as a contiguous tail
        // segment; nothing after it may allow more.
        let mut end: Option<usize> = None;
        if want.len() <= rules.len() {
            for i in (0..=rules.len() - want.len()).rev() {
                if &rules[i..i + want.len()] == want.as_slice() {
                    end = Some(i + want.len());
                    break;
                }
            }
        }
        let ok = end.is_some_and(|e| rules[e..].iter().all(|r| r.effect != "allow"));
        if !ok {
            problems.push(format!(
                "the permission rules of its {id} agent are not the ones Polygate wrote"
            ));
        }
    }
    problems
}
