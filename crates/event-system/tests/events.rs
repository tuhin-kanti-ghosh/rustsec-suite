use rustsec_common::ProjectId;
use rustsec_event_system::{AppEvent, EventBus};
use tokio::sync::broadcast::error::{RecvError, TryRecvError};

#[tokio::test]
async fn subscribers_receive_events_in_order() {
    let bus = EventBus::new(16);
    let mut first = bus.subscribe();
    let mut second = bus.subscribe();
    let id = ProjectId::generate();

    bus.emit(AppEvent::ProjectCreated {
        project_id: id,
        name: "demo".into(),
    });
    bus.emit(AppEvent::ProjectOpened {
        project_id: id,
        name: "demo".into(),
    });

    let expected = vec![
        AppEvent::ProjectCreated {
            project_id: id,
            name: "demo".into(),
        },
        AppEvent::ProjectOpened {
            project_id: id,
            name: "demo".into(),
        },
    ];

    for receiver in [&mut first, &mut second] {
        let mut seen = Vec::new();
        for _ in 0..2 {
            seen.push(receiver.recv().await.unwrap());
        }
        assert_eq!(seen, expected);
    }
}

#[tokio::test]
async fn slow_subscriber_lags_instead_of_blocking() {
    let bus = EventBus::new(2);
    let mut receiver = bus.subscribe();
    let id = ProjectId::generate();

    for index in 0..5 {
        bus.emit(AppEvent::ProjectRenamed {
            project_id: id,
            name: format!("name-{index}"),
        });
    }

    // The receiver never read, so the first read reports the three dropped events.
    assert!(matches!(receiver.recv().await, Err(RecvError::Lagged(3))));
    assert!(matches!(
        receiver.try_recv(),
        Ok(AppEvent::ProjectRenamed { name, .. }) if name == "name-3"
    ));
    assert!(matches!(
        receiver.try_recv(),
        Ok(AppEvent::ProjectRenamed { name, .. }) if name == "name-4"
    ));
    assert!(matches!(receiver.try_recv(), Err(TryRecvError::Empty)));
}

#[test]
fn subscriber_count_tracks_receivers() {
    let bus = EventBus::new(4);
    assert_eq!(bus.subscriber_count(), 0);
    let first = bus.subscribe();
    let second = bus.subscribe();
    assert_eq!(bus.subscriber_count(), 2);
    drop(first);
    assert_eq!(bus.subscriber_count(), 1);
    drop(second);
    assert_eq!(bus.subscriber_count(), 0);
}

#[test]
fn proxy_events_clone_and_deliver() {
    use chrono::Utc;
    use rustsec_common::{ExchangeSummary, ProjectId, ProxyState, RequestId, ScopeStatus};
    use std::time::Duration;

    let bus = EventBus::new(16);
    let mut sub = bus.subscription();
    let project_id = ProjectId::generate();
    let addr: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    bus.emit(AppEvent::ProxyStateChanged {
        project_id,
        state: ProxyState::Running { addr },
    });
    bus.emit(AppEvent::ExchangeCaptured {
        project_id,
        summary: ExchangeSummary {
            id: RequestId::generate(),
            started_at: Utc::now(),
            method: "GET".into(),
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            target: "/".into(),
            status: Some(200),
            duration: Duration::from_millis(1),
            bytes_sent: 0,
            bytes_received: 0,
            scope: ScopeStatus::InScope,
            truncated: false,
            error: None,
        },
    });
    bus.emit(AppEvent::ProxyWarning {
        project_id,
        message: "storage failed".into(),
    });
    assert!(matches!(
        sub.try_recv(),
        Ok(AppEvent::ProxyStateChanged { .. })
    ));
    assert!(matches!(
        sub.try_recv(),
        Ok(AppEvent::ExchangeCaptured { .. })
    ));
    assert!(matches!(sub.try_recv(), Ok(AppEvent::ProxyWarning { .. })));
}
