//! `trust-registry --version` / `-V` prints the crate version and exits 0
//! without starting the server.
//!
//! Runs with an empty environment, so a server start would fail on missing
//! configuration instead of printing the version.
#![cfg(feature = "standalone")]
#![allow(clippy::expect_used)]

use std::process::Command;
use std::time::Duration;

#[test]
fn version_flag_prints_the_version_and_exits_zero() {
    let dir = tempfile::tempdir().expect("tempdir");
    for flag in ["--version", "-V"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_trust-registry"))
            // No `.env` above a fresh temp dir is picked up by `dotenvy`.
            .current_dir(dir.path())
            .env_clear()
            .arg(flag)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("binary starts");

        // A server that started anyway would not exit: bound the wait.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while child.try_wait().expect("wait").is_none() {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("`trust-registry {flag}` did not exit");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let out = child.wait_with_output().expect("output");
        assert!(out.status.success(), "{flag}: {:?}", out.status);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("trust-registry {}", env!("CARGO_PKG_VERSION")),
            "{flag}"
        );
    }
}
