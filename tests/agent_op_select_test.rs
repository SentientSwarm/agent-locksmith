//! AGENT-477 F-012 — `locksmith agent set-credential --op-bearer` and
//! `--op-header` select `op://` references on a real daemon and CLI. The
//! daemon's `op` is a fake script on its PATH: it answers one reference and
//! fails every other, as `op` does for an item it cannot find.

#![allow(dead_code)]
#[path = "native_process/fixture.rs"]
mod fixture;
#[path = "native_process/observations.rs"]
mod observations;
#[path = "native_process/pki.rs"]
mod pki;
#[path = "explicit_binding_smoke/process.rs"]
mod process;

use fixture::Fixture;
use serde_json::Value;

const GOOD: &str = "op://vault/item/field";
const VALUE: &str = "fake-op-secret-value-7f3a";

/// A directory with an executable `op` that resolves only `GOOD`.
fn fake_op_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("op");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\n[ \"$1\" = read ] && [ \"$2\" = '{GOOD}' ] && {{ echo '{VALUE}'; exit 0; }}\nexit 1\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

/// Runs the CLI; returns exit code, stdout and stderr.
fn run(f: &Fixture, args: &[&str], with_token: bool) -> (Option<i32>, String, String) {
    let mut c = f.command(args);
    if !with_token {
        c.env_remove("LOCKSMITH_OP_TOKEN");
    }
    let o = process::run(c);
    (
        o.status.code(),
        String::from_utf8(o.stdout).unwrap(),
        String::from_utf8(o.stderr).unwrap(),
    )
}

fn overrides(f: &Fixture, id: &str) -> Vec<Value> {
    let (code, out, _) = run(f, &["agent", "credentials", "list", id], true);
    assert_eq!(code, Some(0));
    serde_json::from_str::<Value>(&out)
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn op_references_are_selected_and_a_bad_one_is_reported() {
    let op_dir = fake_op_dir();
    let mut f = Fixture::new();
    let path = format!(
        "{}:{}",
        op_dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    f.daemon_env.push(("PATH".into(), path.into()));
    f.start(process::DAEMON).await;
    f.op(&[
        "tool",
        "put",
        "acct",
        "--upstream",
        "http://127.0.0.1:9",
        "--auth",
        "bearer=UNSET_ENV",
        "--egress",
        "direct",
    ]);
    f.op(&[
        "tool",
        "put",
        "keyed",
        "--upstream",
        "http://127.0.0.1:9",
        "--auth",
        "header:X-Api-Key=UNSET_ENV",
        "--egress",
        "direct",
    ]);
    let a = f.op(&[
        "agent",
        "register",
        "--name",
        "opsel",
        "--allowlist",
        "acct,keyed",
    ]);
    let id = a["public_id"].as_str().unwrap();

    // Step 1: an op_bearer selection stores the reference, never a value.
    let (code, out, err) = run(
        &f,
        &["agent", "set-credential", id, "acct", "--op-bearer", GOOD],
        true,
    );
    assert_eq!(code, Some(0), "stdout={out} stderr={err}");
    let resp: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(resp["auth_spec"]["kind"], "op_bearer");
    assert_eq!(resp["op_status"], "resolved");
    let (_, listed, _) = run(&f, &["agent", "credentials", "list", id], true);
    assert!(listed.contains(GOOD), "list shows the reference: {listed}");
    assert!(!listed.contains(VALUE) && !out.contains(VALUE), "no value");

    // Step 2: an op_header selection.
    let (code, out, err) = run(
        &f,
        &[
            "agent",
            "set-credential",
            id,
            "keyed",
            "--op-header",
            &format!("X-Api-Key:{GOOD}"),
        ],
        true,
    );
    assert_eq!(code, Some(0), "stdout={out} stderr={err}");
    let rows = overrides(&f, id);
    let keyed = rows.iter().find(|r| r["registration"] == "keyed").unwrap();
    assert_eq!(keyed["auth_spec"]["kind"], "op_header");
    assert_eq!(keyed["auth_spec"]["header"], "X-Api-Key");
    assert_eq!(keyed["auth_spec"]["reference"], GOOD);

    // Step 3: a non-op:// reference exits 64 before any admin call. With no
    // operator token an admin call path would exit 3, so 64 shows the order.
    for bad in [
        &["--op-bearer", "https://example.com/x"][..],
        &["--op-bearer", "op://"],
        &["--op-bearer", "plain-secret-value"],
        &["--op-header", "X-Api-Key:not-a-ref"],
        &["--op-header", "no-colon-here"],
    ] {
        let mut args = vec!["agent", "set-credential", id, "acct"];
        args.extend_from_slice(bad);
        let (code, out, err) = run(&f, &args, false);
        assert_eq!(code, Some(64), "{bad:?}: stdout={out} stderr={err}");
        assert!(
            !err.contains("plain-secret-value"),
            "refusal echoes no input"
        );
    }
    assert_eq!(overrides(&f, id).len(), 2, "refusals changed nothing");

    // Ending: a well-formed reference op cannot resolve is stored, and the
    // command says so and exits non-zero.
    let missing = "op://vault/item/missing";
    let (code, out, err) = run(
        &f,
        &[
            "agent",
            "set-credential",
            id,
            "acct",
            "--op-bearer",
            missing,
        ],
        true,
    );
    assert_eq!(code, Some(1), "degraded exits non-zero: {out} {err}");
    assert!(err.contains("degraded"), "stderr says degraded: {err}");
    let resp: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(resp["op_status"], "degraded");
    let rows = overrides(&f, id);
    let api = rows.iter().find(|r| r["registration"] == "acct").unwrap();
    assert_eq!(
        api["auth_spec"]["reference"], missing,
        "the selection is stored"
    );
    f.stop();
}
