//! The standard health checking service, `grpc.health.v1.Health`.

use std::collections::BTreeMap;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Poll, Waker};

use kinetio_http_protobuf::{field, DecodeError, Message, Plain, Reader, WireType};

use crate::{Call, GrpcService, Status};

const UNKNOWN: i32 = 0;
const SERVING: i32 = 1;
const NOT_SERVING: i32 = 2;
const SERVICE_UNKNOWN: i32 = 3;

#[derive(Default)]
struct HealthCheckRequest {
    service: String,
}

impl Message for HealthCheckRequest {
    fn encode(&self, out: &mut Vec<u8>) {
        field::encode_single::<Plain, _>(1, &self.service, out);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => field::merge_single::<Plain, _>(&mut self.service, wire, reader),
            _ => reader.skip(wire),
        }
    }
}

#[derive(Default)]
struct HealthCheckResponse {
    status: i32,
}

impl Message for HealthCheckResponse {
    fn encode(&self, out: &mut Vec<u8>) {
        field::encode_single::<Plain, _>(1, &self.status, out);
    }

    fn merge_field(
        &mut self,
        tag: u32,
        wire: WireType,
        reader: &mut Reader<'_>,
    ) -> Result<(), DecodeError> {
        match tag {
            1 => field::merge_single::<Plain, _>(&mut self.status, wire, reader),
            _ => reader.skip(wire),
        }
    }
}

#[derive(Default)]
struct State {
    services: Vec<(String, bool)>,
    /// Bumped on every change, so watchers can tell they missed one.
    version: u64,
    /// Those waiting for a change, by the number of each.
    watchers: BTreeMap<u64, Waker>,
    /// The number of the next watcher.
    next: u64,
}

/// One that waits for a change. It is forgotten when it is dropped, as
/// happens when its caller has gone: a waker left behind would keep the
/// memory of the whole call.
struct Watcher<'a> {
    health: &'a Health,
    number: u64,
}

impl Drop for Watcher<'_> {
    fn drop(&mut self) {
        // The lock is given back at the end of this line, before the waker
        // is dropped.
        let waker = self.health.lock().watchers.remove(&self.number);
        drop(waker);
    }
}

/// The health service. Clones share one state, across cores: keep one to
/// report changes and give another to
/// [`Routes::add_service`](crate::Routes::add_service).
#[derive(Clone, Default)]
pub struct Health {
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for Health {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Health").finish_non_exhaustive()
    }
}

impl Health {
    /// A health service that reports the server as a whole (the empty
    /// service name) as serving.
    #[must_use]
    pub fn new() -> Health {
        let health = Health::default();
        health.set_serving("", true);
        health
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state is plain data and every update is a single step, so a
        // panic elsewhere cannot have left it half-written.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Report `service` as serving or not. Watchers are told.
    pub fn set_serving(&self, service: &str, serving: bool) {
        let watchers = {
            let mut state = self.lock();
            match state.services.iter_mut().find(|(name, _)| name == service) {
                Some(entry) => entry.1 = serving,
                None => state.services.push((service.to_owned(), serving)),
            }
            state.version += 1;
            std::mem::take(&mut state.watchers)
        };
        watchers.into_values().for_each(Waker::wake);
    }

    fn status(&self, service: &str) -> (Option<i32>, u64) {
        let state = self.lock();
        let status = state
            .services
            .iter()
            .find(|(name, _)| name == service)
            .map(|&(_, serving)| if serving { SERVING } else { NOT_SERVING });
        (status, state.version)
    }

    fn watcher(&self) -> Watcher<'_> {
        let mut state = self.lock();
        let number = state.next;
        state.next += 1;
        Watcher {
            health: self,
            number,
        }
    }

    /// Wait until the state has changed since `version`.
    async fn changed(&self, version: u64) {
        let watcher = self.watcher();
        poll_fn(|cx| {
            let mut state = self.lock();
            if state.version != version {
                return Poll::Ready(());
            }
            let before = state.watchers.insert(watcher.number, cx.waker().clone());
            drop(state);
            drop(before);
            Poll::Pending
        })
        .await;
    }
}

impl GrpcService for Health {
    const NAME: &'static str = "grpc.health.v1.Health";

    async fn call(&self, method: &str, call: Call<'_>) -> Result<(), Status> {
        match method {
            "Check" => {
                call.unary(async |request: HealthCheckRequest| {
                    let status = self
                        .status(&request.service)
                        .0
                        .ok_or_else(|| Status::not_found("unknown service"))?;
                    Ok(HealthCheckResponse { status })
                })
                .await
            }
            "Watch" => {
                call.server_streaming(async |request: HealthCheckRequest, sink| {
                    let mut last = UNKNOWN;
                    loop {
                        let (status, version) = self.status(&request.service);
                        let status = status.unwrap_or(SERVICE_UNKNOWN);
                        if status != last {
                            last = status;
                            sink.send(&HealthCheckResponse { status }).await?;
                        }
                        self.changed(version).await;
                    }
                })
                .await
            }
            _ => Err(Status::unimplemented("unknown method")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake};

    use super::*;

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn watchers_that_leave_are_forgotten() {
        let health = Health::new();
        let (_, version) = health.status("");
        let woken = Arc::new(Woken::default());
        let waker = Waker::from(woken.clone());
        let mut cx = Context::from_waker(&waker);

        let mut stays = pin!(health.changed(version));
        for _ in 0..10 {
            let mut leaves = pin!(health.changed(version));
            // Whoever is asked again does not wait twice.
            for _ in 0..3 {
                assert!(stays.as_mut().poll(&mut cx).is_pending());
                assert!(leaves.as_mut().poll(&mut cx).is_pending());
            }
            assert_eq!(health.lock().watchers.len(), 2);
        }
        assert_eq!(health.lock().watchers.len(), 1);
        // This, the context's and the one watcher's.
        assert_eq!(Arc::strong_count(&woken), 3);

        health.set_serving("", false);
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        assert!(stays.as_mut().poll(&mut cx).is_ready());
        assert!(health.lock().watchers.is_empty());
    }
}
