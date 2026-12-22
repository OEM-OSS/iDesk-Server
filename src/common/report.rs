//! Delivery rules shared by the LAN and relay endpoints in ServerLinkController.

use hbb_common::log;
use reqwest::StatusCode;
use std::{future::Future, ops::Range};

const BATCH: usize = 500;
// Ten full batches drain a normal backlog. Bound the extra work when the
// console rejects many rows, leaving unsent rows for the next round.
const MAX_REQUESTS: usize = 20;

pub(crate) fn valid_field(value: &str, max: usize) -> bool {
    !value.is_empty() && value.trim() == value && value.chars().count() <= max
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Sent,
    Rejected,
    Retry,
}

pub(crate) async fn send<T: serde::Serialize + Sync>(
    client: &reqwest::Client,
    endpoint: &str,
    secret: &str,
    field: &str,
    rows: &[T],
) -> Vec<Outcome> {
    let outcomes = deliver(rows.len(), |range| {
        let request = client
            .post(endpoint)
            .bearer_auth(secret)
            .json(&serde_json::json!({ (field): &rows[range] }));
        async move { request.send().await.ok().map(|r| r.status()) }
    })
    .await;
    let rejected = outcomes.iter().filter(|&&o| o == Outcome::Rejected).count();
    if rejected != 0 {
        log::warn!("Console link: skipped {rejected} individually rejected {field} records");
    }
    outcomes
}

// Process in order. Only a validation failure on a single record permits
// dropping it. Stop on network, authentication, rate limit or server errors.
async fn deliver<F>(count: usize, mut post: impl FnMut(Range<usize>) -> F) -> Vec<Outcome>
where
    F: Future<Output = Option<StatusCode>>,
{
    let mut outcomes = vec![Outcome::Retry; count];
    let mut budget = MAX_REQUESTS;
    for start in (0..count).step_by(BATCH) {
        let mut work = vec![start..count.min(start + BATCH)];
        while let Some(range) = work.pop() {
            if budget == 0 {
                return outcomes;
            }
            budget -= 1;
            match post(range.clone()).await {
                Some(status) if status.is_success() => outcomes[range].fill(Outcome::Sent),
                Some(StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY) => {
                    if range.len() == 1 {
                        outcomes[range.start] = Outcome::Rejected;
                    } else {
                        let mid = range.start + range.len() / 2;
                        work.push(mid..range.end);
                        work.push(range.start..mid);
                    }
                }
                _ => return outcomes,
            }
        }
    }
    outcomes
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::future::ready;

    #[tokio::test]
    async fn full_backlog_obeys_web_limit() {
        let mut posted = Vec::new();
        let results = deliver(5000, |range| {
            posted.push(range.len());
            ready(Some(StatusCode::OK))
        })
        .await;
        assert_eq!(posted, vec![500; 10]);
        assert_eq!(results, vec![Outcome::Sent; 5000]);
    }

    #[tokio::test]
    async fn validation_failure_isolates_only_the_bad_row() {
        for error in [StatusCode::BAD_REQUEST, StatusCode::UNPROCESSABLE_ENTITY] {
            let results = deliver(501, |range| {
                ready(Some(if range.contains(&249) { error } else { StatusCode::OK }))
            })
            .await;
            let mut expected = vec![Outcome::Sent; 501];
            expected[249] = Outcome::Rejected;
            assert_eq!(results, expected);
        }
    }

    #[tokio::test]
    async fn retry_preserves_failed_and_unattempted_rows_only() {
        for error in [None, Some(StatusCode::UNAUTHORIZED), Some(StatusCode::TOO_MANY_REQUESTS),
            Some(StatusCode::SERVICE_UNAVAILABLE)] {
            let results = deliver(1001, |range| {
                ready(if range.start == 0 { Some(StatusCode::OK) } else { error })
            })
            .await;
            assert_eq!(&results[..500], &[Outcome::Sent; 500]);
            assert_eq!(&results[500..], &[Outcome::Retry; 501]);
        }
    }

    #[tokio::test]
    async fn persistent_rejection_has_a_request_budget() {
        let mut calls = 0;
        let results = deliver(500, |_| {
            calls += 1;
            ready(Some(StatusCode::UNPROCESSABLE_ENTITY))
        })
        .await;
        assert_eq!(calls, MAX_REQUESTS);
        assert_eq!(results[0], Outcome::Rejected);
        assert_eq!(results[499], Outcome::Retry);
    }
}
