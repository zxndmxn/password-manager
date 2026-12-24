use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn stock_memlock_limit_is_rejected_before_any_prompt() {
    let directory = tempfile::tempdir().unwrap();
    let vault = directory.path().join("unused");
    let mut command = Command::new(env!("CARGO_BIN_EXE_password-manager"));
    command.arg("add").env("PASSWORD_MANAGER_DIR", &vault);
    // SAFETY: Only the child changes its limit. The pre-exec hook uses Linux
    // resource-limit syscalls and does not allocate or access shared Rust state.
    unsafe {
        command.pre_exec(|| {
            let mut limits = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limits) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limits.rlim_cur = limits.rlim_max.min(8 * 1024 * 1024);
            if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limits) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error = std::str::from_utf8(&output.stderr).unwrap();
    assert!(error.contains("96 MiB"));
    assert!(error.contains("ulimit -Sl 98304"));
    assert!(!vault.exists());
}
