#![allow(clippy::unwrap_used)]
//! The seccomp profile for the browser container (`deploy/seccomp/bosun-browser.json`): well formed, blocks what a
//! browser never needs, and leaves what Chromium's own sandbox and a network client do need.

use serde_json::Value;

fn profile() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/seccomp/bosun-browser.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).expect("profile exists")).expect("profile is JSON")
}

fn denied(p: &Value) -> Vec<String> {
    let rules = p["syscalls"].as_array().expect("syscalls");
    let mut out = Vec::new();
    for r in rules {
        assert_eq!(r["action"], "SCMP_ACT_ERRNO", "only denials are listed: {r}");
        assert_eq!(r["errnoRet"], 1, "EPERM: {r}");
        out.extend(
            r["names"]
                .as_array()
                .expect("names")
                .iter()
                .map(|n| n.as_str().expect("name").to_string()),
        );
    }
    out
}

#[test]
fn the_profile_denies_what_a_browser_never_makes() {
    let p = profile();
    assert_eq!(p["defaultAction"], "SCMP_ACT_ALLOW");
    let d = denied(&p);
    for must in [
        "ptrace",
        "process_vm_readv",
        "process_vm_writev",
        "bpf",
        "perf_event_open",
        "keyctl",
        "add_key",
        "init_module",
        "finit_module",
        "delete_module",
        "kexec_load",
        "reboot",
        "settimeofday",
        "open_by_handle_at",
        "userfaultfd",
        "swapon",
        "io_uring_setup",
    ] {
        assert!(d.iter().any(|n| n == must), "{must} is not denied");
    }
}

#[test]
fn the_profile_leaves_what_chromiums_sandbox_and_networking_need() {
    let d = denied(&profile());
    // Verified by running Chromium's namespace sandbox as a non-root user under Docker with this profile: the
    // stock profile refuses these without CAP_SYS_ADMIN, and the sandbox cannot start without them.
    for needed in [
        "clone",
        "clone3",
        "unshare",
        "setns",
        "mount",
        "umount2",
        "pivot_root",
        "chroot",
        "prctl",
        "seccomp",
        "execve",
        "socket",
        "connect",
        "mmap",
        "futex",
    ] {
        assert!(!d.iter().any(|n| n == needed), "{needed} must stay allowed");
    }
    let mut sorted = d.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), d.len(), "a name is listed twice");
}
