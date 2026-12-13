mod common;

use common::{TestEnv, wait_for};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn ops(env: &TestEnv) -> CoreOps {
    CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap()
}

#[test]
fn ca_generation_enable_and_start_gating() {
    let env = TestEnv::new();
    let ops = ops(&env);

    ops.submit(OpRequest::CaStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::CaStatus { .. }));
    assert!(matches!(
        status,
        OpOutcome::CaStatus {
            info: None,
            interception_enabled: false,
            certificate_pem: None
        }
    ));

    // Enabling before generation fails and mentions the CA.
    ops.submit(OpRequest::SetTlsInterception { enabled: true })
        .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("CA")));

    ops.submit(OpRequest::GenerateCa { replace: false })
        .unwrap();
    let generated = wait_for(&ops, |o| matches!(o, OpOutcome::CaGenerated { .. }));
    let fingerprint = match &generated {
        OpOutcome::CaGenerated { info } => info.fingerprint.clone(),
        other => panic!("unexpected outcome: {other:?}"),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key = env.paths.data_dir().join("ca/rustsec-ca.key");
        let mode = std::fs::metadata(&key).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Duplicate generation without replace fails.
    ops.submit(OpRequest::GenerateCa { replace: false })
        .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { .. }
    ));

    // Replace rotates the fingerprint.
    ops.submit(OpRequest::GenerateCa { replace: true }).unwrap();
    let replaced = wait_for(&ops, |o| matches!(o, OpOutcome::CaGenerated { .. }));
    match &replaced {
        OpOutcome::CaGenerated { info } => assert_ne!(info.fingerprint, fingerprint),
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Enable now succeeds and persists.
    ops.submit(OpRequest::SetTlsInterception { enabled: true })
        .unwrap();
    let changed = wait_for(&ops, |o| {
        matches!(o, OpOutcome::TlsInterceptionChanged { .. })
    });
    assert!(matches!(
        changed,
        OpOutcome::TlsInterceptionChanged { enabled: true }
    ));

    ops.submit(OpRequest::CaStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::CaStatus { .. }));
    assert!(matches!(
        status,
        OpOutcome::CaStatus {
            info: Some(_),
            interception_enabled: true,
            certificate_pem: Some(_)
        }
    ));
}

#[test]
fn start_proxy_refuses_enabled_interception_without_ca() {
    use common::create_and_open;

    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);

    ops.submit(OpRequest::GenerateCa { replace: false })
        .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::CaGenerated { .. }));
    ops.submit(OpRequest::SetTlsInterception { enabled: true })
        .unwrap();
    wait_for(&ops, |o| {
        matches!(o, OpOutcome::TlsInterceptionChanged { enabled: true })
    });

    // CA files vanish after enabling: starting must fail loudly, never
    // silently fall back to opaque tunneling.
    std::fs::remove_dir_all(env.paths.data_dir().join("ca")).unwrap();

    ops.submit(OpRequest::StartProxy {
        project_id: project.id,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("CA")));
}
