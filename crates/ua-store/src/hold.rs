//! A value kept alive for as long as the current call does any work.
//!
//! A caller that must know when a piece of work has really ended (the
//! per-organization slots of `docs/organization-limits.md`) scopes a hold
//! over it with [`scope`]. Dropping an async future does not stop a blocking
//! worker it started, so every blocking helper that a call uses starts its
//! worker with [`spawn_blocking`]: a worker whose caller went away keeps the
//! hold until it has ended.
//!
//! The store knows nothing about what is held. With no hold in scope
//! [`spawn_blocking`] is `tokio::task::spawn_blocking`. A task started with
//! `tokio::spawn` does not inherit the hold; one that must keep it takes
//! [`current`] and scopes it again.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::task::{AbortHandle, JoinError, JoinHandle};
use ua_core::{UaError, UaResult};

/// What a scope keeps alive. The scoping crate downcasts it.
pub type Hold = Arc<dyn Any + Send + Sync>;

tokio::task_local! {
    static HOLD: Hold;
}

/// Run `fut` with `hold` as the hold of everything it awaits. A nested scope
/// replaces it for the inner future only.
pub fn scope<F: Future>(hold: Hold, fut: F) -> impl Future<Output = F::Output> {
    HOLD.scope(hold, fut)
}

/// The hold scoped over the current task, if any.
pub fn current() -> Option<Hold> {
    HOLD.try_with(Clone::clone).ok()
}

/// `tokio::task::spawn_blocking`, with the current hold kept until `f` has
/// returned or panicked, whether or not anyone still awaits it. The hold is
/// released before the result is delivered, so a caller that awaited the
/// result never sees it still held.
///
/// This is compiled once for every closure the workspace runs on a blocking
/// worker, so the closure itself carries nothing: the hold waits beside the
/// worker's handle ([`Blocking`]), and what keeps it for an abandoned worker
/// is code that exists once.
pub fn spawn_blocking<T, F>(f: F) -> Blocking<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    // Taken first: the worker may start before this function returns.
    let hold = taken();
    Blocking { worker: tokio::task::spawn_blocking(f), hold }
}

/// Run `f` on a blocking worker under the current hold and wait for it. A
/// worker that panicked is an internal error.
///
/// What a caller's job returns is boxed and its type forgotten until it is
/// back, so the task that runs it (`run_erased`) is compiled once for the
/// workspace and not once for every job.
pub async fn run<T: Send + 'static>(f: impl FnOnce() -> UaResult<T> + Send + 'static) -> UaResult<T> {
    let done = run_erased(Box::new(move || Box::new(f()) as Erased)).await?;
    match done.downcast::<UaResult<T>>() {
        Ok(out) => *out,
        // The box holds what `f` returned, and `f` returns a `UaResult<T>`.
        Err(_) => Err(UaError::internal("blocking task returned another type")),
    }
}

/// What a job returned, before [`run`] gives it its type back.
type Erased = Box<dyn Any + Send>;

async fn run_erased(job: Box<dyn FnOnce() -> Erased + Send>) -> UaResult<Erased> {
    spawn_blocking(job).await.map_err(|e| UaError::internal(format!("blocking task failed: {e}")))
}

/// A blocking worker's result, as a `tokio::task::JoinHandle` gives it.
/// Dropped before the worker has ended, it leaves the hold with the worker.
pub struct Blocking<T> {
    worker: JoinHandle<T>,
    hold: Option<Hold>,
}

impl<T> Future for Blocking<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let out = std::task::ready!(Pin::new(&mut self.worker).poll(cx));
        if let Some(hold) = self.hold.take() {
            release(hold);
        }
        Poll::Ready(out)
    }
}

impl<T> Drop for Blocking<T> {
    fn drop(&mut self) {
        if let Some(hold) = self.hold.take() {
            keep_until_ended(hold, self.worker.abort_handle());
        }
    }
}

#[inline(never)]
fn taken() -> Option<Hold> {
    current()
}

#[inline(never)]
fn release(hold: Hold) {
    drop(hold);
}

/// Keep `hold` until `worker` has ended. A worker's handle cannot be awaited
/// without knowing its result type, so this looks again after a short sleep,
/// at most [`LONGEST_LOOK`] apart: only a worker whose caller was dropped
/// pays for it, and its hold outlives it by no more than that. Outside a
/// runtime nothing can wait for the worker and the hold is released.
#[inline(never)]
fn keep_until_ended(hold: Hold, worker: AbortHandle) {
    if worker.is_finished() {
        return;
    }
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    runtime.spawn(async move {
        let mut look = Duration::from_millis(1);
        while !worker.is_finished() {
            tokio::time::sleep(look).await;
            look = (look * 2).min(LONGEST_LOOK);
        }
        drop(hold);
    });
}

/// The longest an abandoned worker's hold is kept after the worker ended.
const LONGEST_LOOK: Duration = Duration::from_millis(50);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn no_hold_is_in_scope_by_default_and_scopes_nest() {
        assert!(current().is_none());
        let (outer, inner): (Hold, Hold) = (Arc::new(1_u8), Arc::new(2_u8));
        let value = || current().and_then(|h| h.downcast::<u8>().ok()).map(|v| *v);
        scope(outer, async {
            assert_eq!(value(), Some(1));
            scope(inner, async { assert_eq!(value(), Some(2)) }).await;
            assert_eq!(value(), Some(1));
            // A plain task does not inherit it.
            assert!(tokio::spawn(async { current().is_none() }).await.unwrap());
        })
        .await;
        assert!(current().is_none());
    }

    #[tokio::test]
    async fn a_blocking_worker_keeps_the_hold_after_its_caller_is_dropped() {
        let token = Arc::new(());
        let hold: Hold = token.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let (ended_tx, ended_rx) = tokio::sync::oneshot::channel::<()>();
        let client = tokio::spawn(scope(hold, async move {
            spawn_blocking(move || {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                drop(ended_tx);
            })
            .await
        }));
        started_rx.await.unwrap();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        assert_eq!(Arc::strong_count(&token), 2, "only the worker holds it now");
        release_tx.send(()).unwrap();
        ended_rx.await.unwrap_err();
        while Arc::strong_count(&token) > 1 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_awaited_or_panicked_worker_has_released_the_hold() {
        let token = Arc::new(());
        let hold: Hold = token.clone();
        scope(hold.clone(), async {
            spawn_blocking(|| ()).await.unwrap();
            assert!(spawn_blocking(|| panic!("worker failed")).await.unwrap_err().is_panic());
        })
        .await;
        drop(hold);
        assert_eq!(Arc::strong_count(&token), 1);
    }

    #[tokio::test]
    async fn a_worker_that_ended_unawaited_keeps_nothing() {
        let token = Arc::new(());
        let hold: Hold = token.clone();
        let mut started = None;
        scope(hold, async { started = Some(spawn_blocking(|| ())) }).await;
        let unawaited = started.unwrap();
        while !unawaited.worker.is_finished() {
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&token), 2);
        drop(unawaited);
        assert_eq!(Arc::strong_count(&token), 1, "nothing was left to wait for");
    }

    /// A database call whose caller went away keeps the hold while its body
    /// still runs, and gives it back once the call has ended.
    #[tokio::test]
    async fn a_database_call_keeps_the_hold_after_its_caller_is_dropped() {
        let db = crate::Db::open_in_memory(&[crate::ledger::SCHEMA]).unwrap();
        let token = Arc::new(());
        let hold: Hold = token.clone();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let client = tokio::spawn(scope(hold, async move {
            db.write_async(move |_| {
                started_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .await
        }));
        started_rx.await.unwrap();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        assert_eq!(Arc::strong_count(&token), 2, "only the call still holds it");
        release_tx.send(()).unwrap();
        while Arc::strong_count(&token) > 1 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn the_database_helpers_carry_the_hold() {
        let db = crate::Db::open_in_memory(&[crate::ledger::SCHEMA]).unwrap();
        let hold: Hold = Arc::new(());
        let seen = Arc::downgrade(&hold);
        let holders = || {
            let seen = seen.clone();
            move || seen.strong_count()
        };
        scope(hold, async {
            // The scope and the worker.
            let (r, m, w) = (holders(), holders(), holders());
            assert_eq!(db.read_async(move |_| Ok(r())).await.unwrap(), 2);
            assert_eq!(db.read_mut_async(move |_| Ok(m())).await.unwrap(), 2);
            assert_eq!(db.write_async(move |_| Ok(w())).await.unwrap(), 2);
        })
        .await;
        assert_eq!(seen.strong_count(), 0);
    }
}
