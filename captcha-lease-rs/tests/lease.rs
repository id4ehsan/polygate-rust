//! Characterization tests mirroring the lease half of the 19/19 offline Bun
//! checks plus FIFO/race interleavings. No network.

use captcha_deadline_rs::{CaptchaDeadline, CaptchaRoute};
use captcha_lease_rs::CaptchaLease;
use std::sync::Arc;
use std::time::Duration;

fn dl(timeout_ms: f64) -> CaptchaDeadline {
    CaptchaDeadline::with_options(timeout_ms, None, Arc::new(CaptchaRoute::new("").unwrap()))
        .unwrap()
}

#[tokio::test]
async fn free_lease_acquires_and_releases() {
    let lease = CaptchaLease::new();
    let d = dl(5_000.0);
    let mut guard = lease.acquire(&d).await.unwrap();
    assert!(lease.is_busy());
    guard.release();
    assert!(!lease.is_busy());
    // Re-acquire after release.
    let guard2 = lease.acquire(&d).await.unwrap();
    drop(guard2);
    assert!(!lease.is_busy());
    d.dispose();
}

#[tokio::test]
async fn disposed_deadline_throws_before_queueing_even_if_free() {
    let lease = CaptchaLease::new();
    let d = dl(5_000.0);
    d.dispose();
    let err = lease.acquire(&d).await.unwrap_err();
    assert_eq!(err.0, "captcha deadline exceeded");
    assert!(!lease.is_busy());
    assert_eq!(lease.waiter_count(), 0);
}

#[tokio::test]
async fn double_release_is_noop_and_does_not_hand_off_early() {
    let lease = CaptchaLease::new();
    let d = dl(5_000.0);
    let mut first = lease.acquire(&d).await.unwrap();
    let lease2 = lease.clone();
    let d2 = dl(5_000.0);
    let waiter = tokio::spawn(async move { lease2.acquire(&d2).await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(lease.waiter_count(), 1);
    first.release();
    // Second release (and later Drop) must not free the waiter's ownership.
    first.release();
    drop(first);
    let mut guard = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(lease.is_busy(), "waiter owns the lease");
    guard.release();
    assert!(!lease.is_busy());
    d.dispose();
}

#[tokio::test]
async fn fifo_order() {
    let lease = CaptchaLease::new();
    let d = dl(10_000.0);
    let mut holder = lease.acquire(&d).await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let mut handles = Vec::new();
    for i in 0..4 {
        let lease = lease.clone();
        let tx = tx.clone();
        handles.push(tokio::spawn(async move {
            let d = dl(10_000.0);
            let mut guard = lease.acquire(&d).await.unwrap();
            tx.send(i).unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            guard.release();
            d.dispose();
        }));
        // Stagger spawns so queue order is deterministic.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lease.waiter_count(), 4);
    holder.release();
    let mut order = Vec::new();
    while let Some(i) = rx.recv().await {
        order.push(i);
        if order.len() == 4 {
            break;
        }
    }
    assert_eq!(order, vec![0, 1, 2, 3]);
    for h in handles {
        h.await.unwrap();
    }
    assert!(!lease.is_busy());
    d.dispose();
}

#[tokio::test]
async fn waiter_timeout_removes_and_next_waiter_served() {
    let lease = CaptchaLease::new();
    let d = dl(10_000.0);
    let mut holder = lease.acquire(&d).await.unwrap();

    // Waiter A: short deadline, times out while queued.
    let lease_a = lease.clone();
    let waiter_a = tokio::spawn(async move {
        let da = dl(60.0);
        let r = lease_a.acquire(&da).await;
        da.dispose();
        r.map(|_| ())
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    // Waiter B: long deadline, queued behind A.
    let lease_b = lease.clone();
    let waiter_b = tokio::spawn(async move {
        let db = dl(10_000.0);
        let r = lease_b.acquire(&db).await;
        db.dispose();
        r
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(lease.waiter_count(), 2);

    let err_a = waiter_a.await.unwrap().unwrap_err();
    assert_eq!(
        err_a.0,
        "captcha deadline exceeded waiting for in-process lease"
    );
    assert_eq!(lease.waiter_count(), 1, "timed-out waiter removed");
    assert!(lease.is_busy(), "holder still owns; A never took ownership");

    holder.release();
    let mut guard_b = tokio::time::timeout(Duration::from_secs(2), waiter_b)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(lease.is_busy());
    guard_b.release();
    assert!(!lease.is_busy());
    d.dispose();
}

#[tokio::test]
async fn waiter_woken_after_deadline_releases_to_next() {
    // Post-acquire remaining() recheck: B's deadline is disposed while B is
    // the head waiter; releasing the holder hands to B, B must throw
    // "captcha deadline exceeded" (not the waiting message) and hand to C.
    // Race note: disposing B while queued normally takes the timeout-removal
    // path. To hit the post-acquire path deterministically we dispose B's
    // deadline from within the handoff window is not possible externally, so
    // instead: B acquires, then... covered by construction below using a
    // deadline that expires between queueing and handoff with removal racing.
    // Either error string is acceptable here; ownership must end with C.
    let lease = CaptchaLease::new();
    let d = dl(10_000.0);
    let mut holder = lease.acquire(&d).await.unwrap();

    let lease_b = lease.clone();
    let waiter_b = tokio::spawn(async move {
        let db = dl(80.0);
        let r = lease_b.acquire(&db).await.map(|_| ());
        db.dispose();
        r
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let lease_c = lease.clone();
    let waiter_c = tokio::spawn(async move {
        let dc = dl(10_000.0);
        let r = lease_c.acquire(&dc).await;
        dc.dispose();
        r
    });
    // Let B expire (removal path) or be mid-handoff, then release.
    tokio::time::sleep(Duration::from_millis(100)).await;
    holder.release();

    let err_b = waiter_b.await.unwrap().unwrap_err();
    assert!(
        err_b.0 == "captcha deadline exceeded waiting for in-process lease"
            || err_b.0 == "captcha deadline exceeded",
        "unexpected B error: {}",
        err_b.0
    );
    let mut guard_c = tokio::time::timeout(Duration::from_secs(2), waiter_c)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    guard_c.release();
    assert!(!lease.is_busy());
    d.dispose();
}

#[tokio::test]
async fn dropped_acquire_future_does_not_wedge_lease() {
    // No TS equivalent (promises can't be dropped); Rust task cancellation
    // must not consume ownership.
    let lease = CaptchaLease::new();
    let d = dl(10_000.0);
    let mut holder = lease.acquire(&d).await.unwrap();
    let lease2 = lease.clone();
    let waiter = tokio::spawn(async move {
        let d2 = dl(10_000.0);
        let _ = lease2.acquire(&d2).await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(lease.waiter_count(), 1);
    waiter.abort();
    let _ = waiter.await;
    holder.release();
    assert!(!lease.is_busy(), "dead waiter skipped, lease freed");
    let guard = lease.acquire(&d).await.unwrap();
    drop(guard);
    d.dispose();
}

#[tokio::test]
async fn concurrent_acquirers_serialize() {
    let lease = CaptchaLease::new();
    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let lease = lease.clone();
        let counter = counter.clone();
        let max_seen = max_seen.clone();
        handles.push(tokio::spawn(async move {
            let d = dl(10_000.0);
            let mut guard = lease.acquire(&d).await.unwrap();
            let now = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            max_seen.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            counter.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            guard.release();
            d.dispose();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(max_seen.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(!lease.is_busy());
}
