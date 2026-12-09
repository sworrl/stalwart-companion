use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command as AsyncCommand;
use tokio::time::timeout;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x08000000;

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
