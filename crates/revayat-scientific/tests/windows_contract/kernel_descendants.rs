use super::*;
use revayat_scientific::windows_security::{kernel_controls as kernel, quota_controls as quota};

#[test]
fn portable_kernel_and_quota_validation_covers_closed_plans_and_records() -> anyhow::Result<()> {
    quota::check_validation()
}

fn fixed_kernel_plan() -> kernel::KernelPlan {
    kernel::KernelPlan {
        role: kernel::Role::KernelPrimary,
        quota: quota::WorkerPlan {
            role: quota::Role::Primary,
            run: "0123456789abcdef0123456789abcdef".into(),
            scratch: r"X:\".into(),
            package: "S-1-15-2-1-2-3-4-5-6-7".into(),
            readonly_root: r"C:\approved\runtime".into(),
            auxiliary_image: r"C:\approved\aux\worker.exe".into(),
            host_canary: r"C:\approved\host-canary".into(),
            profile_ac: r"C:\profiles\owned\AC".into(),
        },
        system_root: r"C:\Windows".into(),
        chromium: r"C:\browser\علم\chromium.exe".into(),
        tcp_port: 1,
        udp_port: 65_535,
    }
}

#[test]
fn kernel_environment_has_exact_utf16_values_and_no_ambient_fields() -> anyhow::Result<()> {
    let plan = fixed_kernel_plan();
    let entries = [
        r"APPDATA=X:\home",
        r"DOTNET_CLI_HOME=X:\home",
        r"HOME=X:\home",
        r"LOCALAPPDATA=X:\home",
        r"PATH=C:\approved\runtime;C:\approved\aux",
        "PYTHONIOENCODING=utf-8",
        r"REVAYAT_CHROMIUM=C:\browser\علم\chromium.exe",
        r"SYSTEMROOT=C:\Windows",
        r"TEMP=X:\temp",
        r"TMP=X:\temp",
        r"USERPROFILE=X:\home",
        r"WINDIR=C:\Windows",
        r"XDG_CACHE_HOME=X:\home\cache",
    ];
    let expected: Vec<u16> = (entries.join("\0") + "\0\0").encode_utf16().collect();
    assert_eq!(plan.environment_block()?, expected);

    let arguments = plan.arguments(kernel::Role::TokenChild)?;
    assert_eq!(arguments[0], "--kernel-token-child");
    assert_eq!(arguments[9], r"C:\browser\علم\chromium.exe");
    assert_eq!(&arguments[10..], ["1", "65535"]);
    let decoded = kernel::KernelPlan::parse(&arguments)?;
    assert_eq!(decoded.role, kernel::Role::TokenChild);
    assert_eq!(decoded.environment_block()?, expected);
    Ok(())
}

#[test]
fn kernel_and_quota_reject_text_beyond_native_utf16_path_bound() -> anyhow::Result<()> {
    let plan = fixed_kernel_plan();
    let at_bound = format!("C:\\{}", "🧪".repeat(254));
    assert_eq!(at_bound.encode_utf16().count(), 511);
    let beyond_bound = format!("{at_bound}x");

    let mut kernel_args = plan.arguments(kernel::Role::KernelPrimary)?;
    let mut quota_args = plan.quota.arguments(quota::Role::Primary)?;
    kernel_args[9] = at_bound.clone();
    quota_args[4] = at_bound;
    assert!(kernel::KernelPlan::parse(&kernel_args).is_ok());
    assert!(quota::WorkerPlan::parse(&quota_args).is_ok());

    kernel_args[9] = beyond_bound.clone();
    quota_args[4] = beyond_bound;
    assert!(kernel::KernelPlan::parse(&kernel_args).is_err());
    assert!(quota::WorkerPlan::parse(&quota_args).is_err());
    Ok(())
}

#[test]
fn token_capture_keeps_role_and_cap() {
    let child = authority::record("descendant", 2, 0).unwrap();
    assert_eq!(authority::child_record(child.as_bytes()).unwrap(), child);
    assert!(authority::child_record(&vec![b'X'; 1025]).is_err());
}
#[test]
fn capture_failure_retains_original_and_redacts_private_stderr() {
    let mut value = Capture::default();
    value.append(b"private sentinel", OUTPUT_LIMIT).unwrap();
    value.clear();
    value.end();
    assert_eq!(value.finish(OUTPUT_LIMIT).unwrap(), "");
    assert!(!frame().wire().unwrap().contains("sentinel"));
}
#[test]
fn child_roles_retain_exact_allowlist() {
    for role in ["sleep", "pid", "host", "descendant ", ""] {
        assert!(authority::record(role, 0, 0).is_err());
    }
    assert!(authority::record("descendant", 0, 0).is_ok());
}
#[test]
fn partial_acquisition_and_close_failures_remain_fatal() {
    let mut value = Receipt::new(Phase::Create, Fault::Native);
    value.retain(Phase::Close, Fault::Cleanup);
    assert_eq!(value.failures[0], (Phase::Create, Fault::Native));
    assert_eq!(
        Receipt::parse(value.wire().unwrap().as_bytes())
            .unwrap()
            .failures
            .len(),
        2
    );
}
#[test]
fn extra_pid_denial_cannot_be_reported_as_success() {
    assert!(Receipt::parse(b"{\"failures\":[],\"child_exit\":0}\n").is_err());
    assert!(authority::child_record(b"0\n").is_err());
}
