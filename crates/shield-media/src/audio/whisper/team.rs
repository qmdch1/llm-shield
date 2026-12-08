//! A small team of threads for the token-by-token decoder.
//!
//! One decoder step is ~70 matrix-vector products and attention reads,
//! each a fraction of a millisecond: too short to spawn threads for, but
//! memory-bound, so splitting each over a few cores still pays. The team's
//! helper threads live for a whole decoding (inside a `std::thread::scope`)
//! and wait for work by spinning on a generation counter; every job is
//! split into one contiguous part per participant (the calling thread
//! takes part 0). Each output value is computed by exactly the same code
//! as the single-threaded kernels ([`ops::dot`], [`ops::attention_rows`]),
//! so results do not depend on the number of threads.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use super::ops;

/// A unit of work, split by output rows (`Gemv`) or heads (`Attn`).
#[derive(Clone, Copy)]
pub(crate) enum Job<'m> {
    /// `y[i] = w x[i]` for every input row `x[i]` (`inp` wide); `w` is
    /// row-major `out` x `inp`.
    Gemv {
        w: &'m [f32],
        inp: usize,
        out: usize,
    },
    /// Attention of every query row over all `s` rows of `k` / `v`
    /// (`d` wide, `heads` heads; cross-attention).
    Attn {
        k: &'m [f32],
        v: &'m [f32],
        s: usize,
        d: usize,
        heads: usize,
    },
}

impl Job<'_> {
    /// Units the job is split over (output rows or heads).
    fn units(&self) -> usize {
        match *self {
            Job::Gemv { out, .. } => out,
            Job::Attn { heads, .. } => heads,
        }
    }
}

/// Shared state of a team (create it before the thread scope).
pub(crate) struct Team<'m> {
    helpers: usize,
    generation: AtomicUsize,
    done: AtomicUsize,
    stop: AtomicBool,
    /// A helper panicked (its part is missing; the caller panics too).
    failed: AtomicBool,
    job: Mutex<Option<(Job<'m>, usize)>>,
    input: RwLock<Vec<f32>>,
    /// Per participant: its part of the last job's output.
    parts: Vec<Mutex<Vec<f32>>>,
}

/// Stops a [`Team`] when dropped ([`Team::stop_on_drop`]).
pub(crate) struct StopOnDrop<'a, 'm>(&'a Team<'m>);

impl Drop for StopOnDrop<'_, '_> {
    fn drop(&mut self) {
        self.0.finish();
    }
}

/// Contiguous part `p` of `n` units split `parts` ways.
fn part(n: usize, parts: usize, p: usize) -> (usize, usize) {
    (n * p / parts, n * (p + 1) / parts)
}

/// Spins, then yields, until `cond` holds.
fn wait_until(cond: impl Fn() -> bool) {
    let mut spins = 0u32;
    while !cond() {
        if spins < 1 << 12 {
            std::hint::spin_loop();
            spins += 1;
        } else {
            std::thread::yield_now();
        }
    }
}

impl<'m> Team<'m> {
    /// A team of the calling thread and `threads - 1` helpers (call
    /// [`Team::helper`] on that many scoped threads).
    pub fn new(threads: usize) -> Self {
        let helpers = threads.max(1) - 1;
        Self {
            helpers,
            generation: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            job: Mutex::new(None),
            input: RwLock::new(Vec::new()),
            parts: (0..=helpers).map(|_| Mutex::new(Vec::new())).collect(),
        }
    }

    pub fn helpers(&self) -> usize {
        self.helpers
    }

    /// Loop of helper `index` (1-based) until [`Team::finish`].
    pub fn helper(&self, index: usize) {
        let mut seen = 0usize;
        loop {
            wait_until(|| {
                self.generation.load(Ordering::Acquire) != seen || self.stop.load(Ordering::Acquire)
            });
            if self.stop.load(Ordering::Acquire) {
                return;
            }
            seen = self.generation.load(Ordering::Acquire);
            let job = *self.job.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((job, rows)) = job {
                // A panic must not leave the caller waiting for this part.
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.compute(index, job, rows)
                }));
                if ok.is_err() {
                    self.failed.store(true, Ordering::Release);
                }
            }
            self.done.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Stops the helpers (call before the scope ends; see [`Team::stop_on_drop`]).
    pub fn finish(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// A guard that calls [`Team::finish`] when dropped, also when the
    /// calling thread unwinds (the scope would otherwise wait for the
    /// spinning helpers forever).
    pub fn stop_on_drop(&self) -> StopOnDrop<'_, 'm> {
        StopOnDrop(self)
    }

    /// Part `p` of `job` over the current input.
    fn compute(&self, p: usize, job: Job<'m>, rows: usize) {
        let (u0, u1) = part(job.units(), self.helpers + 1, p);
        let x = self.input.read().unwrap_or_else(|e| e.into_inner());
        let mut out = self.parts[p].lock().unwrap_or_else(|e| e.into_inner());
        out.clear();
        match job {
            Job::Gemv { w, inp, .. } => {
                let n = u1 - u0;
                out.resize(rows * n, 0.0);
                // Blocks of weight rows small enough to stay in cache
                // while every input row uses them.
                let block = (64 * 1024 / (4 * inp)).max(1);
                let mut b0 = u0;
                while b0 < u1 {
                    let b1 = (b0 + block).min(u1);
                    let wb = &w[b0 * inp..b1 * inp];
                    let (c0, c1) = (b0 - u0, b1 - u0);
                    for i in 0..rows {
                        ops::gemv_rows(
                            wb,
                            inp,
                            &x[i * inp..(i + 1) * inp],
                            &mut out[i * n + c0..i * n + c1],
                        );
                    }
                    b0 = b1;
                }
            }
            Job::Attn { k, v, s, d, heads } => {
                let hd = d / heads;
                let width = (u1 - u0) * hd;
                out.resize(rows * width, 0.0);
                if width > 0 {
                    ops::attention_heads(&x, k, v, s, d, heads, u0..u1, &mut out);
                }
            }
        }
    }

    /// Runs `job` on the `rows` rows of `x`, writing `y` (`rows` x out
    /// units, row-major: `out` values for `Gemv`, `d` for `Attn`).
    pub fn run(&self, job: Job<'m>, x: &[f32], rows: usize, y: &mut [f32]) {
        {
            let mut inp = self.input.write().unwrap_or_else(|e| e.into_inner());
            inp.clear();
            inp.extend_from_slice(x);
        }
        if self.helpers > 0 {
            *self.job.lock().unwrap_or_else(|p| p.into_inner()) = Some((job, rows));
            self.done.store(0, Ordering::Release);
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        self.compute(0, job, rows);
        if self.helpers > 0 {
            wait_until(|| self.done.load(Ordering::Acquire) >= self.helpers);
            assert!(
                !self.failed.load(Ordering::Acquire),
                "speech decoder helper thread panicked"
            );
        }
        let parts = self.helpers + 1;
        let units = job.units();
        let (per_unit, width) = match job {
            Job::Gemv { out, .. } => (1, out),
            Job::Attn { d, heads, .. } => (d / heads, d),
        };
        for (p, slot) in self.parts.iter().enumerate() {
            let (u0, u1) = part(units, parts, p);
            let n = (u1 - u0) * per_unit;
            if n == 0 {
                continue;
            }
            let out = slot.lock().unwrap_or_else(|e| e.into_inner());
            for (i, chunk) in out.chunks_exact(n).enumerate().take(rows) {
                let at = i * width + u0 * per_unit;
                y[at..at + n].copy_from_slice(chunk);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn team_matches_single_thread_kernels() {
        let (inp, out, rows) = (37, 29, 3);
        let w: Vec<f32> = (0..inp * out)
            .map(|i| ((i * 7919) % 101) as f32 / 50.0 - 1.0)
            .collect();
        let x: Vec<f32> = (0..rows * inp)
            .map(|i| ((i * 31) % 17) as f32 / 8.0 - 1.0)
            .collect();
        let (s, d, heads) = (11, 16, 4);
        let k: Vec<f32> = (0..s * d)
            .map(|i| ((i * 5) % 11) as f32 / 11.0 - 0.5)
            .collect();
        let v: Vec<f32> = (0..s * d).map(|i| ((i * 3) % 13) as f32 / 13.0).collect();
        let q: Vec<f32> = (0..rows * d)
            .map(|i| ((i * 13) % 7) as f32 / 7.0 - 0.5)
            .collect();
        let mut gemv_ref = vec![0f32; rows * out];
        for (xr, yr) in x.chunks_exact(inp).zip(gemv_ref.chunks_exact_mut(out)) {
            ops::gemv(&w, inp, xr, yr, 1);
        }
        let mut attn_ref = vec![0f32; rows * d];
        ops::attention_rows(&q, &k, &v, s, d, heads, None, &mut attn_ref);
        for threads in [1, 2, 3, 6] {
            let team = Team::new(threads);
            std::thread::scope(|sc| {
                for i in 1..=team.helpers() {
                    let team = &team;
                    sc.spawn(move || team.helper(i));
                }
                for _ in 0..3 {
                    let mut y = vec![0f32; rows * out];
                    team.run(Job::Gemv { w: &w, inp, out }, &x, rows, &mut y);
                    assert_eq!(y, gemv_ref, "{threads}");
                    let mut a = vec![0f32; rows * d];
                    team.run(
                        Job::Attn {
                            k: &k,
                            v: &v,
                            s,
                            d,
                            heads,
                        },
                        &q,
                        rows,
                        &mut a,
                    );
                    assert_eq!(a, attn_ref, "{threads}");
                }
                team.finish();
            });
        }
    }

    /// A panic on the calling thread or in a helper ends the scope (no
    /// helper is left spinning) and reaches the caller.
    #[test]
    fn panics_do_not_hang() {
        let w = vec![1f32; 8 * 4];
        let team = Team::new(3);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::thread::scope(|sc| {
                for i in 1..=team.helpers() {
                    let team = &team;
                    sc.spawn(move || team.helper(i));
                }
                let _stop = team.stop_on_drop();
                panic!("caller");
            })
        }));
        assert!(r.is_err());
        // A helper panics: its part (rows 2..4 of 8 with 3 participants
        // covers inputs too short for the declared width).
        let team = Team::new(3);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::thread::scope(|sc| {
                for i in 1..=team.helpers() {
                    let team = &team;
                    sc.spawn(move || team.helper(i));
                }
                let _stop = team.stop_on_drop();
                let mut y = vec![0f32; 8];
                // `inp` larger than the weight rows: out-of-range slices.
                team.run(
                    Job::Gemv {
                        w: &w,
                        inp: 4,
                        out: 9,
                    },
                    &[1.0; 4],
                    1,
                    &mut y,
                );
            })
        }));
        assert!(r.is_err());
    }
}
