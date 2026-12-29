//! What one more task costs a `GET /api/board` reply (task #3449), counted in
//! bytes allocated, not time. The board's SQL is about a twentieth of the
//! request; the rest builds JSON, and naming a list inside `json!` copies
//! every row of it. Allocation counts are nearly the same on every run, so
//! this is a gate where wall-clock time could not be.
//!
//! The counter is process-wide, so this file holds one test.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;

struct Counting;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call goes to `System` unchanged; the counter allocates nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATED.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const TOKEN: &str = "builder-1-token-not-real-0123456789";

/// Most bytes a task may cost. It was 11,360 when this was written and 29,909
/// before, when the rows were copied about five times; one more copy of a row
/// is about 3,700. A new task column may raise it by a little.
const LIMIT: usize = 13_500;

/// Add `n` open tasks, each with a notes body of 600 bytes.
fn add_tasks(hub: &TestHub, n: usize) {
    hub.state
        .hub
        .db()
        .write(move |tx| {
            tx.execute(
                "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1) \
                 INSERT INTO tasks (title, notes, status, priority, created_at, updated_at) \
                 SELECT 'A task', printf('%.*c', 600, 'n'), 'open', 'med', \
                        '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00' FROM n",
                [n as i64],
            )?;
            Ok(())
        })
        .unwrap();
}

/// The bytes one board view allocates, and how many cards it shows.
async fn board(hub: &TestHub) -> (usize, usize) {
    let before = ALLOCATED.load(Ordering::Relaxed);
    let resp = hub.send(get("/api/board", None, Some(TOKEN))).await;
    let status = resp.status();
    let bytes = ALLOCATED.load(Ordering::Relaxed) - before;
    let v = json_body(resp).await;
    assert_eq!(status, 200, "{v}");
    let cards = v["columns"].as_array().unwrap().iter().map(|c| c["cards"].as_array().unwrap().len()).sum();
    (bytes, cards)
}

#[tokio::test]
async fn a_board_does_not_copy_its_tasks() {
    let mut cfg = config();
    cfg.agent_tokens = Some(secrecy::SecretString::from(format!("builder-1:{TOKEN}")));
    let hub = TestHub::new(cfg);
    add_tasks(&hub, 100);
    board(&hub).await;
    let (small, cards) = board(&hub).await;
    assert_eq!(cards, 100);
    add_tasks(&hub, 300);
    let (large, cards) = board(&hub).await;
    assert_eq!(cards, 400);

    let per_task = (large - small) / 300;
    println!("bytes allocated per task: {per_task}");
    assert!(per_task > 600, "the counter missed the notes body: {per_task}");
    assert!(per_task < LIMIT, "each task on the board allocates {per_task} bytes; a row is being copied");
}
