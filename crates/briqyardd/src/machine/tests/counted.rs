//! What `used` says it includes (ADR 0214).

use super::*;

const TOKEN: &str = "1f-2";

/// The tokens a report lists, and its memory.
fn report(h: &Harness) -> (Vec<String>, u32) {
    let (used, _, _, counted) = h.m.counted_usage();
    (counted.tokens, used.memory_mb)
}

#[tokio::test]
async fn a_create_is_listed_from_the_report_that_counts_its_machine() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let counting =
        h.m.counting(Some(TOKEN), "t1", "web", h.request("web").size);
    assert_eq!(report(&h), (vec![], 0));
    // Recorded, its start not done, the request not answered: `used` counts it already.
    let (_, _) = h.m.record(h.request("web"), None).await.unwrap();
    let (tokens, used) = report(&h);
    assert_eq!(tokens, [TOKEN]);
    assert!(used >= 256);
    counting.answered();
    assert_eq!(report(&h).0, [TOKEN]);
}

#[tokio::test]
async fn a_request_that_takes_no_memory_is_listed_once_answered() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let counting =
        h.m.counting(Some(TOKEN), "t1", "later", h.request("later").size);
    let mut req = h.request("later");
    req.start = Some(false);
    h.m.create_made(req).await.unwrap();
    assert_eq!(report(&h), (vec![], 0));
    counting.answered();
    assert_eq!(report(&h), (vec![TOKEN.to_string()], 0));
}

#[tokio::test]
async fn a_gateway_that_starts_is_listed_before_its_put_is_answered() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut spec = gateway_spec(3128);
    spec.start = true;
    let _counting = h.m.counting_gateway(Some(TOKEN), "t1", spec.size());
    h.m.set_gateway("t1", spec).await.unwrap();
    assert_eq!(report(&h).0, [TOKEN]);
}

#[tokio::test]
async fn a_larger_gateway_is_not_listed_while_the_smaller_one_is_counted() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let mut spec = gateway_spec(3128);
    spec.start = true;
    h.m.set_gateway("t1", spec.clone()).await.unwrap();
    let mut larger = spec.size();
    larger.memory_mb *= 2;
    let counting = h.m.counting_gateway(Some(TOKEN), "t1", larger);
    assert!(report(&h).0.is_empty());
    counting.answered();
    assert_eq!(report(&h).0, [TOKEN]);
}

/// An older fleet sends no token and reads `used` alone.
#[tokio::test]
async fn a_create_without_a_token_is_counted_in_used_as_before() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let (_, _) = h.m.record(h.request("web"), None).await.unwrap();
    let (used, _, _) = h.m.usage();
    assert!(used.memory_mb >= 256);
    let (reported, _, _, counted) = h.m.counted_usage();
    assert_eq!(
        (reported.memory_mb, reported.cpu_millis),
        (used.memory_mb, used.cpu_millis)
    );
    assert!(counted.tokens.is_empty());
}

#[tokio::test]
async fn a_failed_request_and_an_invalid_token_are_never_listed() {
    let h = harness("10.64.0.0/22", 4096).await;
    h.ready().await;
    let size = h.request("x").size;
    drop(h.m.counting(Some(TOKEN), "t1", "refused", size));
    h.m.counting(Some("Not a token"), "t1", "odd", size)
        .answered();
    h.m.counting(None, "t1", "none", size).answered();
    let (_, _, _, first) = h.m.counted_usage();
    assert!(first.tokens.is_empty());
    let (_, _, _, second) = h.m.counted_usage();
    assert_eq!((&second.epoch, second.since), (&first.epoch, first.since));
    assert!(first.since.timestamp() > 0, "a start orders it");
    assert!(second.seq > first.seq);
}
