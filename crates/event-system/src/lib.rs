//! Typed application events over a bounded broadcast channel.
//!
//! Events carry identifiers and small metadata only. Request bodies and other
//! large payloads are persisted and referenced by id instead. Slow subscribers
//! observe `Lagged` rather than applying backpressure to publishers.

use rustsec_common::{
    ExchangeSummary, InterceptStage, IntruderRunId, ProjectId, ProxyState, RequestId, ScanRunId,
};
use tokio::sync::broadcast;

pub const DEFAULT_CAPACITY: usize = 256;

/// UI-facing subscription that hides the tokio receiver type.
#[derive(Debug)]
pub struct EventSubscription {
    receiver: broadcast::Receiver<AppEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubscriptionError {
    #[error("no event available")]
    Empty,
    #[error("missed {0} events")]
    Lagged(u64),
    #[error("event bus closed")]
    Closed,
}

impl EventSubscription {
    pub fn try_recv(&mut self) -> Result<AppEvent, SubscriptionError> {
        match self.receiver.try_recv() {
            Ok(event) => Ok(event),
            Err(broadcast::error::TryRecvError::Empty) => Err(SubscriptionError::Empty),
            Err(broadcast::error::TryRecvError::Lagged(count)) => {
                Err(SubscriptionError::Lagged(count))
            }
            Err(broadcast::error::TryRecvError::Closed) => Err(SubscriptionError::Closed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppEvent {
    ProjectCreated {
        project_id: ProjectId,
        name: String,
    },
    ProjectOpened {
        project_id: ProjectId,
        name: String,
    },
    ProjectRenamed {
        project_id: ProjectId,
        name: String,
    },
    ProjectClosed {
        project_id: ProjectId,
    },
    ConfigurationSaved,
    ProxyStateChanged {
        project_id: ProjectId,
        state: ProxyState,
    },
    ExchangeCaptured {
        project_id: ProjectId,
        summary: ExchangeSummary,
    },
    ProxyWarning {
        project_id: ProjectId,
        message: String,
    },
    IntruderProgress {
        project_id: ProjectId,
        run_id: IntruderRunId,
        completed: u32,
        total: u32,
    },
    IntruderFinished {
        project_id: ProjectId,
        run_id: IntruderRunId,
        error: Option<String>,
    },
    ScanProgress {
        project_id: ProjectId,
        run_id: ScanRunId,
        checked: u32,
        total: u32,
    },
    ScanFinished {
        project_id: ProjectId,
        run_id: ScanRunId,
        error: Option<String>,
    },
    InterceptPending {
        project_id: ProjectId,
        request_id: RequestId,
        stage: InterceptStage,
    },
    InterceptResolved {
        project_id: ProjectId,
        request_id: RequestId,
    },
    InterceptExpired {
        project_id: ProjectId,
        request_id: RequestId,
        stage: InterceptStage,
    },
}

#[derive(Debug, Clone)]
pub struct EventBus {
    sender: broadcast::Sender<AppEvent>,
}

impl EventBus {
    /// Creates a bus. The capacity is clamped to at least one.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self { sender }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.sender.subscribe()
    }

    #[must_use]
    pub fn subscription(&self) -> EventSubscription {
        EventSubscription {
            receiver: self.sender.subscribe(),
        }
    }

    /// Publishes an event and returns the number of receivers that got a copy.
    /// Zero receivers is not an error.
    pub fn emit(&self, event: AppEvent) -> usize {
        self.sender.send(event).unwrap_or(0)
    }

    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emit_without_subscribers_is_not_an_error() {
        let bus = EventBus::new(4);
        assert_eq!(bus.emit(AppEvent::ConfigurationSaved), 0);
        assert_eq!(bus.subscriber_count(), 0);
    }

    #[test]
    fn subscription_hides_receiver_types() {
        let bus = EventBus::new(4);
        let mut subscription = bus.subscription();
        assert_eq!(subscription.try_recv(), Err(SubscriptionError::Empty));
        bus.emit(AppEvent::ConfigurationSaved);
        assert_eq!(subscription.try_recv(), Ok(AppEvent::ConfigurationSaved));
    }
}
