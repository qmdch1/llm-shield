//! Dense f32 kernels for the Whisper forward pass.
//!
//! Matrix products of more than a few rows go through `ndarray`'s
//! `general_mat_mul`, which dispatches to `matrixmultiply`'s SIMD sgemm
//! kernels (NEON / AVX2+FMA / AVX-512, chosen at run time). Single rows
//! (the decoder, one token at a time) use a plain dot product: packing a
//! weight matrix for sgemm would cost more than the product itself.
//!
//! `threads` > 1 splits rows (or output columns of a matrix-vector
//! product) over scoped threads; the result is identical for any thread
//! count.

use ndarray::linalg::general_mat_mul;
use ndarray::{ArrayView2, ArrayViewMut2};

/// Rows up to which a product is computed row by row.
pub(crate) const GEMV_ROWS: usize = 4;

/// Dot product with 16 independent accumulators (vectorised by LLVM).
///
/// Never inlined: inlined into the loops of its callers (rows of a
/// matrix-vector product, keys of an attention) LLVM vectorises it about
/// three times slower than this standalone body (measured on aarch64).
#[inline(never)]
pub(crate) fn dot(a: &[f32], b: &[f32]) -> f32 {
    let n = a.len().min(b.len());
    let (a, b) = (&a[..n], &b[..n]);
    let mut acc = [0f32; 16];
    let (ac, ar) = a.as_chunks::<16>();
    let (bc, br) = b.as_chunks::<16>();
    for (x, y) in ac.iter().zip(bc) {
        for i in 0..16 {
            acc[i] += x[i] * y[i];
        }
    }
    let mut tail = 0.0;
    for (x, y) in ar.iter().zip(br) {
        tail += x * y;
    }
    let mut s = 0.0;
    for v in acc {
        s += v;
    }
    s + tail
}

/// `y += a * x`.
#[inline]
pub(crate) fn axpy(y: &mut [f32], a: f32, x: &[f32]) {
    for (yi, xi) in y.iter_mut().zip(x) {
        *yi += a * xi;
    }
}

/// `y[o] = dot(w[o], x)` for a row-major `w` of `y.len()` rows.
pub(crate) fn gemv_rows(w: &[f32], inp: usize, x: &[f32], y: &mut [f32]) {
    for (yo, row) in y.iter_mut().zip(w.chunks_exact(inp)) {
        *yo = dot(row, x);
    }
}

/// `y = W x` (`w`: `y.len()` x `inp`, row-major), output rows split over
/// `threads`.
pub(crate) fn gemv(w: &[f32], inp: usize, x: &[f32], y: &mut [f32], threads: usize) {
    let out = y.len();
    let threads = threads.clamp(1, (out / 2048).max(1));
    if threads == 1 {
        gemv_rows(w, inp, x, y);
        return;
    }
    let rows = out.div_ceil(threads);
    std::thread::scope(|s| {
        for (yc, wc) in y.chunks_mut(rows).zip(w.chunks(rows * inp)) {
            s.spawn(move || gemv_rows(wc, inp, x, yc));
        }
    });
}

/// `y = x w^T` for row-major `x` (`m` x `inp`), `w` (`out` x `inp`) and `y`
/// (`m` x `out`), single-threaded.
fn matmul_t(x: &[f32], inp: usize, w: &[f32], out: usize, y: &mut [f32]) {
    let m = x.len() / inp;
    if m == 0 {
        return;
    }
    let (Ok(a), Ok(wv), Ok(mut c)) = (
        ArrayView2::from_shape((m, inp), x),
        ArrayView2::from_shape((out, inp), w),
        ArrayViewMut2::from_shape((m, out), y),
    ) else {
        unreachable!("matmul_t shapes are fixed by the model dimensions");
    };
    general_mat_mul(1.0, &a, &wv.t(), 0.0, &mut c);
}

/// A linear layer: `y = x W^T + b`, PyTorch weight layout (`out` x `inp`).
#[derive(Debug)]
pub(crate) struct Linear {
    pub w: Vec<f32>,
    pub b: Option<Vec<f32>>,
    pub inp: usize,
    pub out: usize,
}

impl Linear {
    /// `x`: `m` x `inp` row-major; returns `m` x `out`.
    pub fn forward(&self, x: &[f32], threads: usize) -> Vec<f32> {
        let m = x.len() / self.inp;
        let mut y = vec![0f32; m * self.out];
        self.forward_into(x, &mut y, threads);
        y
    }

    pub fn forward_into(&self, x: &[f32], y: &mut [f32], threads: usize) {
        let (inp, out) = (self.inp, self.out);
        let m = x.len() / inp;
        debug_assert_eq!(y.len(), m * out);
        if m <= GEMV_ROWS {
            for (xr, yr) in x.chunks_exact(inp).zip(y.chunks_exact_mut(out)) {
                gemv(&self.w, inp, xr, yr, threads);
            }
        } else {
            let threads = threads.clamp(1, m.div_ceil(64));
            if threads == 1 {
                matmul_t(x, inp, &self.w, out, y);
            } else {
                let rows = m.div_ceil(threads);
                let w = &self.w;
                std::thread::scope(|s| {
                    for (xc, yc) in x.chunks(rows * inp).zip(y.chunks_mut(rows * out)) {
                        s.spawn(move || matmul_t(xc, inp, w, out, yc));
                    }
                });
            }
        }
        if let Some(b) = &self.b {
            for yr in y.chunks_exact_mut(out) {
                for (v, bi) in yr.iter_mut().zip(b) {
                    *v += bi;
                }
            }
        }
    }
}

/// Layer normalisation (eps 1e-5) of each `d`-wide row of `x` into `out`.
pub(crate) fn layer_norm(x: &[f32], w: &[f32], b: &[f32], out: &mut [f32]) {
    let d = w.len();
    for (xr, yr) in x.chunks_exact(d).zip(out.chunks_exact_mut(d)) {
        let mean = xr.iter().sum::<f32>() / d as f32;
        let var = xr.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / d as f32;
        let inv = 1.0 / (var + 1e-5).sqrt();
        for i in 0..d {
            yr[i] = (xr[i] - mean) * inv * w[i] + b[i];
        }
    }
}

/// Error function, Abramowitz & Stegun 7.1.26 (|error| < 1.5e-7).
#[inline]
fn erf(x: f32) -> f32 {
    let s = x.signum();
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let y = 1.0
        - (((((1.061_405_4 * t - 1.453_152) * t) + 1.421_413_8) * t - 0.284_496_74) * t
            + 0.254_829_6)
            * t
            * (-x * x).exp();
    s * y
}

/// Exact (erf) GELU, in place.
pub(crate) fn gelu(x: &mut [f32]) {
    const FRAC_1_SQRT_2: f32 = std::f32::consts::FRAC_1_SQRT_2;
    for v in x.iter_mut() {
        *v = 0.5 * *v * (1.0 + erf(*v * FRAC_1_SQRT_2));
    }
}

/// Applies `f` to `rows`-aligned chunks of `x` on up to `threads` scoped
/// threads (for element- or row-wise steps of the encoder, which would
/// otherwise run on one core between the parallel matrix products).
/// `width` is the row length; chunks never split a row.
pub(crate) fn par_rows(x: &mut [f32], width: usize, threads: usize, f: impl Fn(&mut [f32]) + Sync) {
    let rows = x.len() / width.max(1);
    let threads = threads.clamp(1, rows.div_ceil(64).max(1));
    if threads == 1 {
        f(x);
        return;
    }
    let per = rows.div_ceil(threads) * width;
    std::thread::scope(|s| {
        for c in x.chunks_mut(per) {
            let f = &f;
            s.spawn(move || f(c));
        }
    });
}

/// Softmax of `x` in place.
pub(crate) fn softmax(x: &mut [f32]) {
    let max = x.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    if !max.is_finite() {
        // All masked: uniform over nothing; leave zeros.
        x.iter_mut().for_each(|v| *v = 0.0);
        return;
    }
    let mut sum = 0.0;
    for v in x.iter_mut() {
        *v = (*v - max).exp();
        sum += *v;
    }
    let inv = 1.0 / sum;
    x.iter_mut().for_each(|v| *v *= inv);
}

/// `x += y`.
pub(crate) fn add_assign(x: &mut [f32], y: &[f32]) {
    for (a, b) in x.iter_mut().zip(y) {
        *a += b;
    }
}

/// Full (non-causal) multi-head attention of `t` query rows over `s` key
/// rows: `out` (`t` x `d`) = softmax(q k^T * scale) v per head. Heads are
/// split over `threads`. Used by the encoder (t = s = 1500).
#[allow(clippy::too_many_arguments)]
pub(crate) fn attention_full(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    t: usize,
    s: usize,
    d: usize,
    heads: usize,
    out: &mut [f32],
    threads: usize,
) {
    let hd = d / heads;
    let scale = (hd as f32).powf(-0.5);
    let (Ok(qv), Ok(kv), Ok(vv)) = (
        ArrayView2::from_shape((t, d), q),
        ArrayView2::from_shape((s, d), k),
        ArrayView2::from_shape((s, d), v),
    ) else {
        unreachable!("attention shapes are fixed by the model dimensions");
    };
    let Ok(mut ov) = ArrayViewMut2::from_shape((t, d), out) else {
        unreachable!("attention shapes are fixed by the model dimensions");
    };
    let mut head_views: Vec<(usize, ArrayViewMut2<'_, f32>)> = ov
        .axis_chunks_iter_mut(ndarray::Axis(1), hd)
        .enumerate()
        .collect();
    let one_head = |h: usize, o: &mut ArrayViewMut2<'_, f32>, scores: &mut Vec<f32>| {
        // (`ndarray::s!` expands to `allow(unsafe_code)`, which the crate
        // forbids; `slice_axis` is the same view.)
        let cols = ndarray::Slice::from(h * hd..(h + 1) * hd);
        let qh = qv.slice_axis(ndarray::Axis(1), cols);
        let kh = kv.slice_axis(ndarray::Axis(1), cols);
        let vh = vv.slice_axis(ndarray::Axis(1), cols);
        scores.resize(t * s, 0.0);
        let Ok(mut sc) = ArrayViewMut2::from_shape((t, s), &mut scores[..]) else {
            unreachable!("scores buffer is t x s");
        };
        general_mat_mul(scale, &qh, &kh.t(), 0.0, &mut sc);
        for row in scores.chunks_exact_mut(s) {
            softmax(row);
        }
        let Ok(sc) = ArrayView2::from_shape((t, s), &scores[..]) else {
            unreachable!("scores buffer is t x s");
        };
        general_mat_mul(1.0, &sc, &vh, 0.0, o);
    };
    let threads = threads.clamp(1, heads);
    if threads == 1 {
        let mut scores = Vec::new();
        for (h, o) in head_views.iter_mut() {
            one_head(*h, o, &mut scores);
        }
        return;
    }
    let per = heads.div_ceil(threads);
    std::thread::scope(|sc| {
        for group in head_views.chunks_mut(per) {
            let one_head = &one_head;
            sc.spawn(move || {
                let mut scores = Vec::new();
                for (h, o) in group.iter_mut() {
                    one_head(*h, o, &mut scores);
                }
            });
        }
    });
}

/// Attention of a few query rows (`q`: `t` x `d`) over `s` cached key /
/// value rows (`k`, `v`: at least `s` x `d`). With `causal_base = Some(p)`,
/// query row `i` sees keys `0..=p + i` only (decoder self-attention);
/// `None` sees all `s` keys (cross-attention).
#[allow(clippy::too_many_arguments)]
pub(crate) fn attention_rows(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    s: usize,
    d: usize,
    heads: usize,
    causal_base: Option<usize>,
    out: &mut [f32],
) {
    let hd = d / heads;
    let scale = (hd as f32).powf(-0.5);
    let mut scores = vec![0f32; s];
    for (i, (qr, orow)) in q.chunks_exact(d).zip(out.chunks_exact_mut(d)).enumerate() {
        let n = match causal_base {
            Some(p) => (p + i + 1).min(s),
            None => s,
        };
        for h in 0..heads {
            let qh = &qr[h * hd..(h + 1) * hd];
            for (j, sc) in scores[..n].iter_mut().enumerate() {
                *sc = dot(qh, &k[j * d + h * hd..j * d + (h + 1) * hd]) * scale;
            }
            softmax(&mut scores[..n]);
            let oh = &mut orow[h * hd..(h + 1) * hd];
            oh.iter_mut().for_each(|x| *x = 0.0);
            for (j, &p) in scores[..n].iter().enumerate() {
                axpy(oh, p, &v[j * d + h * hd..j * d + (h + 1) * hd]);
            }
        }
    }
}

/// Full attention of every query row of `q` (`d` wide) over all `s` rows
/// of `k` / `v`, for the heads in `hs` only: `out` holds, per query row,
/// the outputs of those heads side by side (`hs.len() * d / heads`
/// values). Each output is computed exactly as [`attention_rows`] (with
/// `causal_base = None`) computes it; the key and value rows are read
/// once for all query rows instead of once per row.
#[allow(clippy::too_many_arguments)]
pub(crate) fn attention_heads(
    q: &[f32],
    k: &[f32],
    v: &[f32],
    s: usize,
    d: usize,
    heads: usize,
    hs: std::ops::Range<usize>,
    out: &mut [f32],
) {
    let hd = d / heads;
    let scale = (hd as f32).powf(-0.5);
    let rows = q.len() / d;
    let width = hs.len() * hd;
    // Key / value rows in blocks that stay in cache while every query row
    // uses them.
    const BLOCK: usize = 64;
    let mut scores = vec![0f32; rows * s];
    for (hi, h) in hs.enumerate() {
        let cols = h * hd..(h + 1) * hd;
        let mut j0 = 0;
        while j0 < s {
            let j1 = (j0 + BLOCK).min(s);
            for i in 0..rows {
                let qh = &q[i * d + cols.start..i * d + cols.end];
                for (j, sc) in scores[i * s + j0..i * s + j1].iter_mut().enumerate() {
                    let jj = j0 + j;
                    *sc = dot(qh, &k[jj * d + cols.start..jj * d + cols.end]) * scale;
                }
            }
            j0 = j1;
        }
        for row in scores.chunks_exact_mut(s) {
            softmax(row);
        }
        for i in 0..rows {
            out[i * width + hi * hd..i * width + (hi + 1) * hd]
                .iter_mut()
                .for_each(|x| *x = 0.0);
        }
        let mut j0 = 0;
        while j0 < s {
            let j1 = (j0 + BLOCK).min(s);
            for i in 0..rows {
                let oh = &mut out[i * width + hi * hd..i * width + (hi + 1) * hd];
                for (j, &p) in scores[i * s + j0..i * s + j1].iter().enumerate() {
                    let jj = j0 + j;
                    axpy(oh, p, &v[jj * d + cols.start..jj * d + cols.end]);
                }
            }
            j0 = j1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn erf_and_gelu() {
        for (x, e) in [
            (0.0f32, 0.0f32),
            (0.5, 0.520_499_9),
            (1.0, 0.842_700_8),
            (-2.0, -0.995_322_3),
        ] {
            assert!((erf(x) - e).abs() < 2e-7, "{x}: {} vs {e}", erf(x));
        }
        let mut g = [1.0f32, -1.0, 3.0];
        gelu(&mut g);
        assert!((g[0] - 0.841_344_7).abs() < 1e-6);
        assert!((g[1] + 0.158_655_3).abs() < 1e-6);
        assert!((g[2] - 2.995_95).abs() < 1e-4);
    }

    #[test]
    fn linear_paths_agree() {
        let inp = 37;
        let out = 23;
        let w: Vec<f32> = (0..inp * out)
            .map(|i| ((i * 7919) % 101) as f32 / 50.0 - 1.0)
            .collect();
        let b: Vec<f32> = (0..out).map(|i| i as f32 * 0.1).collect();
        let lin = Linear {
            w,
            b: Some(b),
            inp,
            out,
        };
        let m = 70;
        let x: Vec<f32> = (0..m * inp)
            .map(|i| ((i * 31) % 17) as f32 / 8.0 - 1.0)
            .collect();
        let reference: Vec<f32> = x
            .chunks_exact(inp)
            .flat_map(|xr| {
                (0..out)
                    .map(|o| {
                        lin.b.as_ref().unwrap()[o]
                            + (0..inp).map(|i| xr[i] * lin.w[o * inp + i]).sum::<f32>()
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        for threads in [1, 3] {
            let y = lin.forward(&x, threads);
            for (a, b) in y.iter().zip(&reference) {
                assert!((a - b).abs() < 1e-4, "{a} {b}");
            }
            let y1 = lin.forward(&x[..2 * inp], threads);
            for (a, b) in y1.iter().zip(&reference) {
                assert!((a - b).abs() < 1e-4, "{a} {b}");
            }
        }
    }

    #[test]
    fn attention_paths_agree() {
        let (t, d, heads) = (9, 16, 4);
        let q: Vec<f32> = (0..t * d)
            .map(|i| ((i * 13) % 7) as f32 / 7.0 - 0.5)
            .collect();
        let k: Vec<f32> = (0..t * d)
            .map(|i| ((i * 5) % 11) as f32 / 11.0 - 0.5)
            .collect();
        let v: Vec<f32> = (0..t * d).map(|i| ((i * 3) % 13) as f32 / 13.0).collect();
        let mut full = vec![0f32; t * d];
        attention_full(&q, &k, &v, t, t, d, heads, &mut full, 1);
        let mut full2 = vec![0f32; t * d];
        attention_full(&q, &k, &v, t, t, d, heads, &mut full2, 3);
        let mut rows = vec![0f32; t * d];
        attention_rows(&q, &k, &v, t, d, heads, None, &mut rows);
        for ((a, b), c) in full.iter().zip(&full2).zip(&rows) {
            assert!((a - b).abs() < 1e-5 && (a - c).abs() < 1e-5, "{a} {b} {c}");
        }
    }
}
