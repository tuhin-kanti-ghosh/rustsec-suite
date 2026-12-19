mod common;

use common::{TestEnv, create_and_open, create_project, wait_for};
use rustsec_common::{
    AuthProfileId, DirectRequest, HeaderField, IntruderMode, MAX_INTRUDER_ATTACKS,
    MAX_SAVED_BODY_BYTES, MAX_SAVED_REQUESTS, ProjectSummary,
};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn start_ops() -> (TestEnv, CoreOps, ProjectSummary) {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    (env, ops, project)
}

fn request(path: &str) -> DirectRequest {
    DirectRequest {
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        method: "POST".into(),
        origin_form: path.into(),
        headers: vec![HeaderField {
            name: "Authorization".into(),
            value: b"Bearer token".to_vec(),
        }],
        body: b"hello".to_vec(),
    }
}

fn add_saved(
    ops: &CoreOps,
    project_id: rustsec_common::ProjectId,
    name: &str,
    auth_profile_id: Option<AuthProfileId>,
) -> OpOutcome {
    ops.submit(OpRequest::AddSavedRequest {
        project_id,
        name: name.into(),
        request: request("/saved"),
        auth_profile_id,
    })
    .unwrap();
    wait_for(ops, |outcome| {
        matches!(
            outcome,
            OpOutcome::SavedRequestAdded { .. } | OpOutcome::Failed { .. }
        )
    })
}

fn add_attack(
    ops: &CoreOps,
    project_id: rustsec_common::ProjectId,
    name: &str,
    auth_profile_id: Option<AuthProfileId>,
) -> OpOutcome {
    ops.submit(OpRequest::AddIntruderAttack {
        project_id,
        name: name.into(),
        template: request("/item/{{payload}}/{{payload}}"),
        mode: IntruderMode::Pitchfork,
        payload_sets: vec![vec!["a".into(), "b".into()], vec!["1".into()]],
        auth_profile_id,
    })
    .unwrap();
    wait_for(ops, |outcome| {
        matches!(
            outcome,
            OpOutcome::IntruderAttackAdded { .. } | OpOutcome::Failed { .. }
        )
    })
}

#[test]
fn saved_requests_crud_and_validation() {
    let (_env, ops, project) = start_ops();

    ops.submit(OpRequest::ListSavedRequests {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::SavedRequests { .. })),
        OpOutcome::SavedRequests { rows, .. } if rows.is_empty()
    ));

    ops.submit(OpRequest::AddSavedRequest {
        project_id: project.id,
        name: "  login flow  ".into(),
        request: request("/saved"),
        auth_profile_id: Some(AuthProfileId::generate()),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("auth profile not found")
    ));

    let added = add_saved(&ops, project.id, "  login flow  ", None);
    let saved = match added {
        OpOutcome::SavedRequestAdded { saved_request, .. } => saved_request,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(saved.name, "login flow");
    assert_eq!(saved.request, request("/saved"));
    assert_eq!(saved.auth_profile_id, None);

    assert!(matches!(
        add_saved(&ops, project.id, "login flow", None),
        OpOutcome::Failed { message } if message.contains("already exists")
    ));

    ops.submit(OpRequest::AddSavedRequest {
        project_id: project.id,
        name: "too-large".into(),
        request: DirectRequest {
            body: vec![0; MAX_SAVED_BODY_BYTES + 1],
            ..request("/saved")
        },
        auth_profile_id: None,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("body")
    ));

    ops.submit(OpRequest::ListSavedRequests {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::SavedRequests { .. })),
        OpOutcome::SavedRequests { rows, .. } if rows == vec![saved.clone()]
    ));

    ops.submit(OpRequest::DeleteSavedRequest {
        project_id: project.id,
        saved_request_id: saved.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::SavedRequestDeleted { .. })),
        OpOutcome::SavedRequestDeleted { saved_request_id, .. }
            if saved_request_id == saved.id
    ));
    ops.submit(OpRequest::DeleteSavedRequest {
        project_id: project.id,
        saved_request_id: saved.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("not found")
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn intruder_attacks_crud_and_validation() {
    let (_env, ops, project) = start_ops();

    ops.submit(OpRequest::ListIntruderAttacks {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::IntruderAttacks { .. })),
        OpOutcome::IntruderAttacks { rows, .. } if rows.is_empty()
    ));

    let added = add_attack(&ops, project.id, "  login fuzz  ", None);
    let attack = match added {
        OpOutcome::IntruderAttackAdded { attack, .. } => attack,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(attack.name, "login fuzz");
    assert_eq!(attack.mode, IntruderMode::Pitchfork);
    assert_eq!(
        attack.payload_sets,
        vec![vec!["a".to_owned(), "b".to_owned()], vec!["1".to_owned()]]
    );

    assert!(matches!(
        add_attack(&ops, project.id, "login fuzz", None),
        OpOutcome::Failed { message } if message.contains("already exists")
    ));

    // Sniper shape: two markers is invalid.
    ops.submit(OpRequest::AddIntruderAttack {
        project_id: project.id,
        name: "bad-shape".into(),
        template: request("/item/{{payload}}/{{payload}}"),
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("sniper mode requires exactly one")
    ));

    // Cluster bomb cap is enforced before saving.
    let many: Vec<String> = (0..71).map(|index| format!("p{index}")).collect();
    ops.submit(OpRequest::AddIntruderAttack {
        project_id: project.id,
        name: "too-many-combos".into(),
        template: request("/item/{{payload}}/{{payload}}"),
        mode: IntruderMode::ClusterBomb,
        payload_sets: vec![many.clone(), many],
        auth_profile_id: None,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("cluster bomb")
    ));

    ops.submit(OpRequest::AddIntruderAttack {
        project_id: project.id,
        name: "binary-template".into(),
        template: DirectRequest {
            body: vec![0xff, 0xfe, b'x'],
            ..request("/item/{{payload}}")
        },
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("UTF-8")
    ));

    ops.submit(OpRequest::ListIntruderAttacks {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::IntruderAttacks { .. })),
        OpOutcome::IntruderAttacks { rows, .. } if rows == vec![attack.clone()]
    ));

    ops.submit(OpRequest::DeleteIntruderAttack {
        project_id: project.id,
        attack_id: attack.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::IntruderAttackDeleted { .. })),
        OpOutcome::IntruderAttackDeleted { attack_id, .. } if attack_id == attack.id
    ));
    ops.submit(OpRequest::DeleteIntruderAttack {
        project_id: project.id,
        attack_id: attack.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("not found")
    ));
}

#[test]
fn deleting_auth_profile_clears_saved_references() {
    let (_env, ops, project) = start_ops();
    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "staging".into(),
        headers: vec![HeaderField {
            name: "Authorization".into(),
            value: b"Bearer staging".to_vec(),
        }],
    })
    .unwrap();
    let profile = match wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileAdded { .. })) {
        OpOutcome::AuthProfileAdded { profile, .. } => profile,
        other => panic!("unexpected outcome: {other:?}"),
    };

    assert!(matches!(
        add_saved(&ops, project.id, "with-auth", Some(profile.id)),
        OpOutcome::SavedRequestAdded { .. }
    ));
    assert!(matches!(
        add_attack(&ops, project.id, "with-auth", Some(profile.id)),
        OpOutcome::IntruderAttackAdded { .. }
    ));

    ops.submit(OpRequest::DeleteAuthProfile {
        project_id: project.id,
        profile_id: profile.id,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileDeleted { .. }));

    ops.submit(OpRequest::ListSavedRequests {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::SavedRequests { .. })),
        OpOutcome::SavedRequests { rows, .. }
            if rows.len() == 1 && rows[0].auth_profile_id.is_none()
    ));
    ops.submit(OpRequest::ListIntruderAttacks {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::IntruderAttacks { .. })),
        OpOutcome::IntruderAttacks { rows, .. }
            if rows.len() == 1 && rows[0].auth_profile_id.is_none()
    ));
}

#[test]
fn saved_item_limits_are_enforced() {
    let (_env, ops, project) = start_ops();
    for index in 0..MAX_SAVED_REQUESTS {
        assert!(matches!(
            add_saved(&ops, project.id, &format!("saved-{index}"), None),
            OpOutcome::SavedRequestAdded { .. }
        ));
    }
    assert!(matches!(
        add_saved(&ops, project.id, "one-too-many", None),
        OpOutcome::Failed { message } if message.contains("saved request limit reached")
    ));

    for index in 0..MAX_INTRUDER_ATTACKS {
        assert!(matches!(
            add_attack(&ops, project.id, &format!("attack-{index}"), None),
            OpOutcome::IntruderAttackAdded { .. }
        ));
    }
    assert!(matches!(
        add_attack(&ops, project.id, "one-too-many", None),
        OpOutcome::Failed { message } if message.contains("intruder attack limit reached")
    ));
}

#[test]
fn saved_items_require_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_project(&ops);

    assert!(matches!(
        add_saved(&ops, project.id, "saved", None),
        OpOutcome::Failed { message } if message.contains("not open")
    ));
    assert!(matches!(
        add_attack(&ops, project.id, "attack", None),
        OpOutcome::Failed { message } if message.contains("not open")
    ));
}
