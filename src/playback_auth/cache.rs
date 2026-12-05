use super::Denial;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, timeout_at};

pub const TIMEOUT: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(24 * 60 * 60);
const CAPACITY: usize = 10_000;
type Key = [u8; 32];
type Decision = Result<(), Denial>;

// Process-wide limits survive App replacement. Cache generations do not.
pub struct Limits {
    checks: Arc<Semaphore>,
    waiters: Arc<Semaphore>,
}

impl Limits {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            checks: Arc::new(Semaphore::new(32)),
            waiters: Arc::new(Semaphore::new(512)),
        })
    }
}

#[derive(Default)]
struct State {
    successes: HashMap<Key, Instant>,
    flights: HashMap<Key, watch::Receiver<Option<Decision>>>,
}

pub struct SuccessCache {
    state: Mutex<State>,
    limits: Arc<Limits>,
    capacity: usize,
}

impl SuccessCache {
    pub fn new(limits: Arc<Limits>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            limits,
            capacity: CAPACITY,
        })
    }

    pub async fn verify<F, Fut>(
        self: &Arc<Self>,
        token: &str,
        fetch: F,
    ) -> Result<&'static str, Denial>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Decision> + Send + 'static,
    {
        let deadline = Instant::now() + TIMEOUT;
        let key: Key = Sha256::digest(token.as_bytes()).into();
        let mut receiver;
        let _waiter;
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if state
                .successes
                .get(&key)
                .is_some_and(|expiry| *expiry > now)
            {
                return Ok("hit");
            }
            state.successes.remove(&key);
            _waiter = self
                .limits
                .waiters
                .clone()
                .try_acquire_owned()
                .map_err(|_| Denial::unavailable())?;
            if let Some(existing) = state.flights.get(&key) {
                receiver = existing.clone();
            } else {
                // A flight reserves its eventual success slot. Never evict a
                // still-valid result before the promised fixed 24-hour TTL.
                if state.successes.len() + state.flights.len() >= self.capacity {
                    state.successes.retain(|_, expiry| *expiry > now);
                }
                if state.successes.len() + state.flights.len() >= self.capacity {
                    return Err(Denial::unavailable());
                }
                let permit = self
                    .limits
                    .checks
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Denial::unavailable())?;
                let (sender, subscribed) = watch::channel(None);
                receiver = subscribed.clone();
                state.flights.insert(key, subscribed);
                let mut completion = Completion {
                    cache: self.clone(),
                    key,
                    sender,
                    finished: false,
                    _permit: permit,
                };
                // Independent of every HTTP waiter. Cancellation of the leader
                // cannot strand the flight; timeout and unwinding clean it up.
                tokio::spawn(async move {
                    let result = timeout_at(deadline, fetch())
                        .await
                        .unwrap_or_else(|_| Err(Denial::unavailable()));
                    completion.finish(result);
                });
            }
        }
        timeout_at(deadline, async {
            loop {
                let decision = *receiver.borrow_and_update();
                if let Some(result) = decision {
                    return result.map(|()| "allow");
                }
                if receiver.changed().await.is_err() {
                    return Err(Denial::unavailable());
                }
            }
        })
        .await
        .unwrap_or_else(|_| Err(Denial::unavailable()))
    }
}

struct Completion {
    cache: Arc<SuccessCache>,
    key: Key,
    sender: watch::Sender<Option<Decision>>,
    finished: bool,
    _permit: OwnedSemaphorePermit,
}

impl Completion {
    fn finish(&mut self, result: Decision) {
        let mut state = self.cache.state.lock().unwrap_or_else(|e| e.into_inner());
        if result.is_ok() {
            state.successes.insert(self.key, Instant::now() + TTL);
        }
        state.flights.remove(&self.key);
        self.sender.send_replace(Some(result));
        self.finished = true;
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(Err(Denial::unavailable()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::oneshot;

    #[tokio::test(start_paused = true)]
    async fn success_lasts_exactly_24_hours_without_sliding_or_failure_caching() {
        let cache = SuccessCache::new(Limits::new());
        assert_eq!(cache.verify("one", || async { Ok(()) }).await, Ok("allow"));
        tokio::time::advance(TTL - Duration::from_secs(1)).await;
        assert_eq!(
            cache
                .verify("one", || async { panic!("hit made network call") })
                .await,
            Ok("hit")
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            cache
                .verify("one", || async { Err(Denial::missing()) })
                .await,
            Err(Denial::missing())
        );
        assert_eq!(cache.verify("one", || async { Ok(()) }).await, Ok("allow"));
        assert_eq!(
            cache
                .verify("different", || async { Err(Denial::missing()) })
                .await,
            Err(Denial::missing())
        );
        assert_eq!(
            cache.verify("different", || async { Ok(()) }).await,
            Ok("allow")
        );
    }

    #[tokio::test]
    async fn canceled_leader_does_not_cancel_shared_work() {
        let cache = SuccessCache::new(Limits::new());
        let (started, ready) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let first_cache = cache.clone();
        let first = tokio::spawn(async move {
            first_cache
                .verify("one", move || async move {
                    started.send(()).unwrap();
                    wait.await.unwrap();
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        let next_cache = cache.clone();
        let second = tokio::spawn(async move {
            next_cache
                .verify("one", || async { panic!("duplicate check") })
                .await
        });
        while cache.limits.waiters.available_permits() != 510 {
            tokio::task::yield_now().await;
        }
        first.abort();
        release.send(()).unwrap();
        assert_eq!(second.await.unwrap(), Ok("allow"));
        assert_eq!(
            cache
                .verify("one", || async { panic!("success was not cached") })
                .await,
            Ok("hit")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_preserves_successes_and_timeout_releases_resources() {
        let limits = Limits::new();
        let cache = Arc::new(SuccessCache {
            state: Mutex::new(State::default()),
            limits: limits.clone(),
            capacity: 1,
        });
        assert_eq!(cache.verify("one", || async { Ok(()) }).await, Ok("allow"));
        assert_eq!(
            cache.verify("two", || async { panic!("cache full") }).await,
            Err(Denial::unavailable())
        );
        assert_eq!(
            cache
                .verify("one", || async { panic!("evicted too early") })
                .await,
            Ok("hit")
        );
        tokio::time::advance(TTL).await;
        assert_eq!(
            cache
                .verify("two", || async { std::future::pending().await })
                .await,
            Err(Denial::unavailable())
        );
        tokio::task::yield_now().await;
        assert!(cache.state.lock().unwrap().flights.is_empty());
        assert_eq!(limits.checks.available_permits(), 32);
        assert_eq!(cache.verify("two", || async { Ok(()) }).await, Ok("allow"));
    }

    #[tokio::test]
    async fn limits_span_generations_and_old_success_cannot_fill_new_cache() {
        let limits = Arc::new(Limits {
            checks: Arc::new(Semaphore::new(1)),
            waiters: Arc::new(Semaphore::new(8)),
        });
        let old = SuccessCache::new(limits.clone());
        let new = SuccessCache::new(limits.clone());
        let (started, ready) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let calls = Arc::new(AtomicUsize::new(0));
        let worker_calls = calls.clone();
        let first = tokio::spawn(async move {
            old.verify("one", move || async move {
                worker_calls.fetch_add(1, Ordering::SeqCst);
                started.send(()).unwrap();
                wait.await.unwrap();
                Ok(())
            })
            .await
        });
        ready.await.unwrap();
        assert_eq!(
            new.verify("one", || async { panic!("global capacity bypass") })
                .await,
            Err(Denial::unavailable())
        );
        release.send(()).unwrap();
        assert_eq!(first.await.unwrap(), Ok("allow"));
        let worker_calls = calls.clone();
        assert_eq!(
            new.verify("one", move || async move {
                worker_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await,
            Ok("allow")
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn task_panic_notifies_waiters_and_releases_the_flight() {
        let cache = SuccessCache::new(Limits::new());
        assert_eq!(
            cache
                .verify("one", || async { panic!("synthetic failure") })
                .await,
            Err(Denial::unavailable())
        );
        assert_eq!(cache.verify("one", || async { Ok(()) }).await, Ok("allow"));
        let _all_waiters = cache
            .limits
            .waiters
            .clone()
            .acquire_many_owned(512)
            .await
            .unwrap();
        assert_eq!(
            cache
                .verify("other", || async { panic!("waiter cap") })
                .await,
            Err(Denial::unavailable())
        );
        assert_eq!(
            cache
                .verify("one", || async { panic!("hit consumes waiter") })
                .await,
            Ok("hit")
        );
    }
}
