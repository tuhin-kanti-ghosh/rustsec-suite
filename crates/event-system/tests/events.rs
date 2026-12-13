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
