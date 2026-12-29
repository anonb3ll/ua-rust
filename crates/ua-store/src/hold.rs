//! A value kept alive for as long as the current call does any work.
//!
//! A caller that must know when a piece of work has really ended (the
//! per-organization slots of `docs/organization-limits.md`) scopes a hold
//! over it with [`scope`]. Dropping an async future does not stop a blocking
//! worker it started, so every blocking helper that a call uses carries the
//! hold into its worker with [`spawn_blocking`]: the last holder, not the
//! client, decides when it drops.
//!
//! The store knows nothing about what is held. With no hold in scope
//! [`spawn_blocking`] is `tokio::task::spawn_blocking`. A task started with
//! `tokio::spawn` does not inherit the hold; one that must keep it takes
//! [`current`] and scopes it again.

use std::any::Any;
use std::future::Future;
use std::sync::Arc;

/// What a scope keeps alive. The scoping crate downcasts it.
pub type Hold = Arc<dyn Any + Send + Sync>;

tokio::task_local! {
    static HOLD: Hold;
}

/// Run `fut` with `hold` as the hold of everything it awaits. A nested scope
/// replaces it for the inner future only.
pub async fn scope<F: Future>(hold: Hold, fut: F) -> F::Output {
    HOLD.scope(hold, fut).await
}

/// The hold scoped over the current task, if any.
pub fn current() -> Option<Hold> {
    HOLD.try_with(Clone::clone).ok()
}

/// `tokio::task::spawn_blocking`, with the current hold kept until `f` has
/// returned or panicked, whether or not anyone still awaits it. The hold is
/// released before the result is delivered, so a caller that awaited the
/// result never sees it still held.
pub fn spawn_blocking<T, F>(f: F) -> tokio::task::JoinHandle<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let hold = current();
    tokio::task::spawn_blocking(move || {
        let _hold = hold;
        f()
    })
}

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
