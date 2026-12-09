use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command as AsyncCommand;
use tokio::time::timeout;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Detects PowerShell 7+ (`pwsh.exe` / `pwsh`) in standard install roots, WindowsApps, or `PATH`.
pub fn detect_pwsh_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for key in ["ProgramFiles", "ProgramW6432"] {
            if let Ok(pf) = std::env::var(key) {
                for sub in ["PowerShell\\7", "PowerShell\\7-preview"] {
                    let cand = PathBuf::from(&pf).join(sub).join("pwsh.exe");
                    if cand.is_file() {
                        return Some(cand);
                    }
                }
            }
        }
        let std_default = PathBuf::from(r"C:\Program Files\PowerShell\7\pwsh.exe");
        if std_default.is_file() {
            return Some(std_default);
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let app_alias = PathBuf::from(local)
                .join("Microsoft")
                .join("WindowsApps")
                .join("pwsh.exe");
            if app_alias.is_file() {
                return Some(app_alias);
            }
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join("pwsh.exe");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let cand = dir.join("pwsh");
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        None
    }
}

/// Returns PowerShell 7+ (`pwsh.exe`) when installed, otherwise falls back to `powershell.exe`.
pub fn preferred_powershell_exe() -> String {
    if let Some(p) = detect_pwsh_path() {
        return p.to_string_lossy().into_owned();
    }
    #[cfg(windows)]
    {
        "powershell.exe".to_string()
    }
    #[cfg(not(windows))]
    {
        "pwsh".to_string()
    }
}

/// Configures a std::process::Command so zero visible console windows appear on Windows.
pub fn configure_hidden_std(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// Configures a tokio::process::Command so zero visible console windows appear on Windows.
pub fn configure_hidden_tokio(cmd: &mut AsyncCommand) {
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}

/// Runs a subprocess with `CREATE_NO_WINDOW` (on Windows) and a strict timeout,
/// returning combined stdout/stderr text.
pub async fn run_hidden_command(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    limit: Duration,
) -> Result<(bool, String), String> {
    let mut cmd = AsyncCommand::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let prog_name = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program);
    if prog_name.eq_ignore_ascii_case("powershell") || prog_name.eq_ignore_ascii_case("powershell.exe")
    {
        // Strip PowerShell 7 PSModulePath so Windows PowerShell 5.1 built-in cmdlets do not fail or noop.
        cmd.env_remove("PSModulePath");
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    configure_hidden_tokio(&mut cmd);

    let child = cmd.spawn().map_err(|e| format!("spawn {program}: {e}"))?;
    let output = match timeout(limit, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(format!("wait {program}: {e}")),
        Err(_) => return Err(format!("{program} timed out after {}ms", limit.as_millis())),
    };

    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(stderr.trim_end());
    }
    Ok((output.status.success(), text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferred_powershell_resolves_cleanly() {
        let exe = preferred_powershell_exe();
        assert!(!exe.is_empty());
        let lower = exe.to_ascii_lowercase();
        assert!(
            lower.ends_with("pwsh.exe")
                || lower.ends_with("powershell.exe")
                || lower.ends_with("pwsh")
        );
    }
}
