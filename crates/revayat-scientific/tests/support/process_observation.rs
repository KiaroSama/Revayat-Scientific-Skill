use anyhow::{Context, Result, ensure};

#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
pub(super) fn linux_stat_exited(stat: std::io::Result<String>) -> Result<bool> {
    let text = match stat {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error.into()),
    };
    let (name, tail) = text.rsplit_once(") ").context("malformed process stat")?;
    let (pid, _) = name
        .split_once(" (")
        .context("malformed process identity")?;
    ensure!(pid.parse::<u32>().is_ok(), "invalid process identity");
    let mut fields = tail.split_whitespace();
    let state = fields.next().context("missing process state")?;
    ensure!(
        matches!(
            state,
            "R" | "S" | "D" | "Z" | "T" | "t" | "X" | "I" | "W" | "P"
        ),
        "invalid process state"
    );
    let fields: Vec<_> = fields.collect();
    ensure!(
        fields.len() >= 49 && fields.iter().all(|value| value.parse::<i128>().is_ok()),
        "truncated or invalid process stat"
    );
    Ok(state == "Z")
}

pub(super) fn exited(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    return linux_stat_exited(std::fs::read_to_string(format!("/proc/{pid}/stat")))
        .expect("read process liveness");

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut command = revayat_scientific::runtime::CommandSpec::new("ps").args([
            "-o",
            "stat=",
            "-p",
            &pid.to_string(),
        ]);
        command.timeout = std::time::Duration::from_secs(5);
        command.max_output = 4096;
        let output = revayat_scientific::runtime::run(&command).expect("read process liveness");
        let state = std::str::from_utf8(&output.stdout)
            .expect("invalid process status")
            .trim();
        if output.code == 1 && state.is_empty() && output.stderr.is_empty() {
            return true;
        }
        assert_eq!(output.code, 0, "process observation failed");
        assert!(!state.is_empty(), "missing process state");
        assert!(
            state.starts_with(['R', 'S', 'D', 'Z', 'T', 'I', 'U', 'W']),
            "invalid process state"
        );
        state.starts_with('Z')
    }
    #[cfg(windows)]
    return revayat_scientific::windows_security::native::process_exited(pid)
        .expect("read process liveness");
}
