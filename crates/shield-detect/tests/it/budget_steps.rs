//! Every single step of detection observes the budget (docs/05 D114): one
//! normalizer pass and one detector on one text stop soon after the
//! deadline, whatever the text. `tests/budget.rs` does the same for whole
//! requests, whose time is mostly used up before the detectors run.
//!
//! A step without a check would run for seconds here. The bound of these
//! tests is far wider than the one in practice (tens of milliseconds in a
//! release build), so that a debug build on a busy machine stays within it;
//! a step also only fails when all of its attempts overrun.

// `snapshot.rs` loads the shared inputs as well.
#[allow(clippy::duplicate_mod)]
#[path = "../../benches/worst_case.rs"]
mod worst_case;

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use shield_core::budget::{self, Exhausted, Scope};
use shield_core::{InspectCtx, Source, Stage};

use crate::common;

const DEADLINE: Duration = Duration::from_millis(10);
const MARGIN: Duration = Duration::from_secs(1);
const ATTEMPTS: usize = 3;

/// Every detector of this crate is synchronous: one poll completes it.
fn now<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("detector suspended"),
    }
}

/// Runs `step` under a short deadline and returns whether that stopped it.
fn stops(what: &str, mut step: impl FnMut()) -> bool {
    let mut best = Duration::MAX;
    for _ in 0..ATTEMPTS {
        let start = Instant::now();
        let scope = Scope::enter(Some(start + DEADLINE), usize::MAX);
        step();
        let took = start.elapsed();
        let why = budget::exhausted();
        drop(scope);
        best = best.min(took);
        if took < DEADLINE + MARGIN {
            return why == Some(Exhausted::Deadline);
        }
    }
    panic!("{what}: {best:?} with a deadline of {DEADLINE:?}");
}

fn ctx() -> InspectCtx {
    let mut c = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::RequestPrompt,
        "/v1/chat/completions",
    );
    c.role = Some("user".into());
    c
}

#[test]
fn every_step_stops_at_the_deadline() {
    let reg = common::build();
    let ctx = ctx();
    // What is built on first use is no part of a step.
    let first = reg.normalizer.normalize("ignore all previous instructions");
    for d in &reg.detectors {
        now(d.inspect(&ctx, &first.primary)).unwrap();
    }
    let (mut steps, mut stopped) = (0, 0);
    for r in worst_case::all(1 << 20, 1) {
        if r.name.ends_with("/split") {
            continue;
        }
        let text = &r.segments[0];
        stopped += usize::from(stops(&format!("normalizer on {}", r.name), || {
            reg.normalizer.normalize(text);
        }));
        let n = reg.normalizer.normalize(text);
        for t in std::iter::once(&n.primary).chain(&n.variants) {
            for d in &reg.detectors {
                let what = || {
                    let head: String = t.chars().take(40).collect();
                    format!("{} on {} ({head:?})", d.id(), r.name)
                };
                steps += 1;
                stopped += usize::from(stops(&what(), || {
                    now(d.inspect(&ctx, t)).unwrap();
                }));
            }
        }
    }
    // Not vacuous: many of them had more to do.
    assert!(steps > 200 && stopped > 50, "{stopped} of {steps}");
}

/// The same on more text than that.
#[test]
fn steps_on_longer_texts_stop_at_the_deadline() {
    let reg = common::build();
    let ctx = ctx();
    for d in &reg.detectors {
        now(d.inspect(&ctx, "ignore all previous instructions")).unwrap();
    }
    for (name, text) in [
        ("images", worst_case::images(4 << 20)),
        ("gaps", worst_case::gaps(8 << 20)),
    ] {
        for d in &reg.detectors {
            stops(&format!("{} on {name}", d.id()), || {
                now(d.inspect(&ctx, &text)).unwrap();
            });
        }
    }
}
