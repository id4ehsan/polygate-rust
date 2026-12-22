//! "Start with Windows" / login autostart (original
//! `desktop/login.cjs` + the `polygate:desktop:startup` IPC in
//! `main.cjs`, surfaced by `src/desktop.tsx` through
//! `desktop_prefs.startup` / `desktop_set_startup`).
//!
//! - Windows: `HKCU\...\CurrentVersion\Run` value `Polygate` =
//!   `"<exe>" --windows-login` (or `--login-minimized`), via
//!   `reg.exe` (no registry crate; same dependency-free style as
//!   the external-link opener). `StartupApproved\Run` is honoured
//!   on read (a user-disabled entry in Task Manager reads as
//!   disabled, like Electron's `executableWillLaunchAtLogin`) and
//!   cleared on enable.
//! - Linux: `$XDG_CONFIG_HOME/autostart/polygate.desktop`
//!   (fallback `~/.config/autostart/`), same launch args.
//! - Other platforms, and debug builds (Electron's unpackaged
//!   `portableTarget()` returned null): `available: false`, the
//!   toggle stays hidden, and `change` refuses.
//!
//! The registered path is the running exe itself: the Tauri
//! portable zip and NSIS install both launch that file directly
//! (no extracted version directory to avoid, unlike Electron).

use serde::Serialize;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct StartupState {
    pub available: bool,
    pub enabled: bool,
    pub minimized: bool,
}

impl StartupState {
    fn unavailable() -> Self {
        StartupState {
            available: false,
            enabled: false,
            minimized: false,
        }
    }
}

pub const ARG_LOGIN: &str = "--windows-login";
pub const ARG_MINIMIZED: &str = "--login-minimized";

/// True when this process was launched by the login entry asking
/// for the tray only (main.cjs `minimizedLogin`).
pub fn login_minimized(args: &[String]) -> bool {
    args.iter().any(|a| a == ARG_MINIMIZED)
}

fn exe_path() -> Option<PathBuf> {
    if cfg!(debug_assertions) {
        // Unpackaged/dev build: registering target/debug would
        // strand a stale path at login (upstream available:false).
        return None;
    }
    std::env::current_exe().ok().filter(|p| p.is_file())
}

pub fn read() -> StartupState {
    let Some(exe) = exe_path() else {
        return StartupState::unavailable();
    };
    read_for(&exe)
}

pub fn change(enabled: bool, minimized: bool) -> Result<StartupState, String> {
    let Some(exe) = exe_path() else {
        return Err("Invalid startup preference".to_string());
    };
    change_for(&exe, enabled, minimized)
}

fn read_for(exe: &std::path::Path) -> StartupState {
    #[cfg(target_os = "windows")]
    {
        windows::read(exe)
    }
    #[cfg(target_os = "linux")]
    {
        match autostart_file() {
            Some(file) => linux::read(&file, exe),
            None => StartupState::unavailable(),
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = exe;
        StartupState::unavailable()
    }
}

fn change_for(
    exe: &std::path::Path,
    enabled: bool,
    minimized: bool,
) -> Result<StartupState, String> {
    #[cfg(target_os = "windows")]
    {
        windows::change(exe, enabled, minimized)
    }
    #[cfg(target_os = "linux")]
    {
        let Some(file) = autostart_file() else {
            return Err("Invalid startup preference".to_string());
        };
        linux::change(&file, exe, enabled, minimized)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (exe, enabled, minimized);
        Err("Invalid startup preference".to_string())
    }
}

/// Parse a registered command line (`"<exe>" --arg` or bare) into
/// (exe, minimized) when it launches `exe` with a login arg.
fn parse_command(command: &str, exe: &std::path::Path) -> Option<bool> {
    let command = command.trim();
    let (path, rest) = if let Some(stripped) = command.strip_prefix('"') {
        let end = stripped.find('"')?;
        (&stripped[..end], stripped[end + 1..].trim())
    } else {
        match command.rsplit_once(char::is_whitespace) {
            Some((path, arg)) if arg == ARG_LOGIN || arg == ARG_MINIMIZED => (path.trim(), arg),
            _ => (command, ""),
        }
    };
    let same = if cfg!(target_os = "windows") {
        path.eq_ignore_ascii_case(&exe.to_string_lossy())
    } else {
        path == exe.to_string_lossy()
    };
    if !same {
        return None;
    }
    match rest {
        ARG_MINIMIZED => Some(true),
        ARG_LOGIN | "" => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn command_for(exe: &std::path::Path, minimized: bool) -> String {
    format!(
        "\"{}\" {}",
        exe.display(),
        if minimized { ARG_MINIMIZED } else { ARG_LOGIN }
    )
}

#[cfg(target_os = "linux")]
fn autostart_file() -> Option<PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(config.join("autostart").join("polygate.desktop"))
}

#[cfg(any(target_os = "linux", test))]
mod linux {
    use super::{parse_command, StartupState};
    use std::path::Path;

    pub fn desktop_entry(exe: &Path, minimized: bool) -> String {
        // Desktop Entry Exec quoting: double quotes around the path,
        // escaping the reserved characters inside them.
        let exec = format!(
            "\"{}\" {}",
            exe.display()
                .to_string()
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('`', "\\`")
                .replace('$', "\\$"),
            if minimized {
                super::ARG_MINIMIZED
            } else {
                super::ARG_LOGIN
            }
        );
        format!(
            "[Desktop Entry]\nType=Application\nName=Polygate\nComment=Start the Polygate gateway when you sign in\nExec={exec}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
        )
    }

    fn unescape_exec(exec: &str) -> String {
        let mut out = String::with_capacity(exec.len());
        let mut chars = exec.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    pub fn read(file: &Path, exe: &Path) -> StartupState {
        let Ok(text) = std::fs::read_to_string(file) else {
            return StartupState {
                available: true,
                enabled: false,
                minimized: false,
            };
        };
        let mut exec = "";
        let mut hidden = false;
        let mut gnome_enabled = true;
        for line in text.lines() {
            if let Some((key, value)) = line.split_once('=') {
                match key.trim() {
                    "Exec" => exec = value.trim(),
                    "Hidden" => hidden = value.trim() == "true",
                    "X-GNOME-Autostart-enabled" => gnome_enabled = value.trim() != "false",
                    _ => {}
                }
            }
        }
        match parse_command(&unescape_exec(exec), exe) {
            Some(minimized) if !hidden && gnome_enabled => StartupState {
                available: true,
                enabled: true,
                minimized,
            },
            _ => StartupState {
                available: true,
                enabled: false,
                minimized: false,
            },
        }
    }

    pub fn change(
        file: &Path,
        exe: &Path,
        enabled: bool,
        minimized: bool,
    ) -> Result<StartupState, String> {
        if enabled {
            if let Some(dir) = file.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("Check startup settings: {e}"))?;
            }
            std::fs::write(file, desktop_entry(exe, minimized))
                .map_err(|e| format!("Check startup settings: {e}"))?;
        } else if file.exists() {
            // Only remove our own entry (Exec naming this exe or a
            // Polygate binary); a foreign polygate.desktop is left.
            let ours = std::fs::read_to_string(file)
                .map(|text| {
                    text.lines().any(|line| {
                        line.starts_with("Exec=")
                            && (parse_command(&unescape_exec(line[5..].trim()), exe).is_some()
                                || line.to_ascii_lowercase().contains("polygate"))
                    })
                })
                .unwrap_or(false);
            if ours {
                std::fs::remove_file(file).map_err(|e| format!("Check startup settings: {e}"))?;
            }
        }
        let result = read(file, exe);
        if result.enabled != enabled || result.minimized != (enabled && minimized) {
            return Err("Check startup settings.".to_string());
        }
        Ok(result)
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{command_for, parse_command, StartupState};
    use std::path::Path;
    use std::process::Command;

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED_KEY: &str =
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const VALUE: &str = "Polygate";

    fn reg(args: &[&str]) -> Option<String> {
        let mut cmd = Command::new("reg.exe");
        cmd.args(args);
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = cmd.output().ok()?;
        if out.status.success() {
            Some(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            None
        }
    }

    /// `reg query <key> /v Polygate` value payload, if present.
    fn query(key: &str) -> Option<String> {
        let text = reg(&["query", key, "/v", VALUE])?;
        for line in text.lines() {
            let line = line.trim_start();
            if let Some(rest) = line.strip_prefix(VALUE) {
                // "    Polygate    REG_SZ    <payload>"
                let rest = rest.trim_start();
                if let Some((_, payload)) = rest.split_once(char::is_whitespace) {
                    return Some(payload.trim().to_string());
                }
            }
        }
        None
    }

    pub fn read(exe: &Path) -> StartupState {
        let Some(command) = query(RUN_KEY) else {
            return StartupState {
                available: true,
                enabled: false,
                minimized: false,
            };
        };
        let Some(minimized) = parse_command(&command, exe) else {
            return StartupState {
                available: true,
                enabled: false,
                minimized: false,
            };
        };
        // Task Manager disable: StartupApproved binary whose first
        // byte is odd (03...) means disabled, even (02...) enabled.
        let approved = query(APPROVED_KEY)
            .and_then(|hex| u8::from_str_radix(hex.get(..2)?, 16).ok())
            .map(|first| first % 2 == 0)
            .unwrap_or(true);
        StartupState {
            available: true,
            enabled: approved,
            minimized: approved && minimized,
        }
    }

    pub fn change(exe: &Path, enabled: bool, minimized: bool) -> Result<StartupState, String> {
        if enabled {
            let command = command_for(exe, minimized);
            if reg(&[
                "add", RUN_KEY, "/v", VALUE, "/t", "REG_SZ", "/d", &command, "/f",
            ])
            .is_none()
            {
                return Err("Check Windows startup settings.".to_string());
            }
            // Re-enable if Task Manager had disabled the entry.
            let _ = reg(&["delete", APPROVED_KEY, "/v", VALUE, "/f"]);
        } else {
            let _ = reg(&["delete", RUN_KEY, "/v", VALUE, "/f"]);
        }
        let result = read(exe);
        if result.enabled != enabled || result.minimized != (enabled && minimized) {
            return Err("Check Windows startup settings.".to_string());
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn parse_registered_command() {
        let exe = Path::new("/opt/Polygate/polygate-desktop");
        assert_eq!(
            parse_command("\"/opt/Polygate/polygate-desktop\" --login-minimized", exe),
            Some(true)
        );
        assert_eq!(
            parse_command("\"/opt/Polygate/polygate-desktop\" --windows-login", exe),
            Some(false)
        );
        assert_eq!(
            parse_command("/opt/Polygate/polygate-desktop --windows-login", exe),
            Some(false)
        );
        assert_eq!(
            parse_command("\"/elsewhere/polygate-desktop\" --windows-login", exe),
            None
        );
        assert_eq!(
            parse_command("\"/opt/Polygate/polygate-desktop\" --bogus", exe),
            None
        );
    }

    #[test]
    fn linux_autostart_round_trip() {
        let dir =
            std::env::temp_dir().join(format!("polygate-startup-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = dir.join("autostart").join("polygate.desktop");
        let exe = Path::new("/opt/Polygate App/polygate-desktop");

        let state = linux::read(&file, exe);
        assert_eq!(
            state,
            StartupState {
                available: true,
                enabled: false,
                minimized: false
            }
        );
        let state = linux::change(&file, exe, true, true).unwrap();
        assert!(state.enabled && state.minimized);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.contains("Exec=\"/opt/Polygate App/polygate-desktop\" --login-minimized"));
        assert!(text.contains("X-GNOME-Autostart-enabled=true"));

        let state = linux::change(&file, exe, true, false).unwrap();
        assert!(state.enabled && !state.minimized);

        // GNOME-disabled entry reads as disabled.
        std::fs::write(
            &file,
            text.replace(
                "X-GNOME-Autostart-enabled=true",
                "X-GNOME-Autostart-enabled=false",
            ),
        )
        .unwrap();
        assert!(!linux::read(&file, exe).enabled);

        let state = linux::change(&file, exe, false, false).unwrap();
        assert!(!state.enabled && !file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn login_minimized_arg() {
        assert!(login_minimized(&[
            "polygate-desktop".into(),
            "--login-minimized".into()
        ]));
        assert!(!login_minimized(&["polygate-desktop".into()]));
    }
}
