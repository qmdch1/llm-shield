//! DB (Differentiable Binarization) text-detection post-processing:
//! probability map -> binary map -> 8-connected components -> convex hull
//! -> minimum-area (rotated) rectangle -> score filter -> unclip
//! (expansion by `area * ratio / perimeter`, as PaddleOCR does with a
//! polygon offset) -> quadrilateral.

/// A detected text region: corners clockwise from top-left, in pixels of
/// the image the detector ran on.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TextBox {
    pub quad: [[f32; 2]; 4],
    pub score: f32,
}

impl TextBox {
    /// Axis-aligned bounds: x, y, w, h (clamped to `w`, `h`).
    pub fn aabb(&self, w: u32, h: u32) -> [u32; 4] {
        let xs = self.quad.map(|p| p[0]);
        let ys = self.quad.map(|p| p[1]);
        let x0 = xs.iter().copied().fold(f32::MAX, f32::min).max(0.0);
        let y0 = ys.iter().copied().fold(f32::MAX, f32::min).max(0.0);
        let x1 = xs.iter().copied().fold(f32::MIN, f32::max).min(w as f32);
        let y1 = ys.iter().copied().fold(f32::MIN, f32::max).min(h as f32);
        let x0 = x0.floor() as u32;
        let y0 = y0.floor() as u32;
        [
            x0.min(w),
            y0.min(h),
            (x1.ceil() as u32).saturating_sub(x0).max(1),
            (y1.ceil() as u32).saturating_sub(y0).max(1),
        ]
    }

    pub fn scaled(&self, s: f32) -> TextBox {
        TextBox {
            quad: self.quad.map(|p| [p[0] * s, p[1] * s]),
            score: self.score,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DetParams {
    pub thresh: f32,
    pub box_thresh: f32,
    pub unclip_ratio: f32,
    /// Minimum short side of a box (before unclip), in pixels.
    pub min_size: f32,
    /// Most components examined (largest first).
    pub max_candidates: usize,
}

/// Boxes from a probability map. `prob` has row stride `stride`; only the
/// `w` x `h` top-left region is used (the rest is padding).
pub(crate) fn boxes_from_prob(
    prob: &[f32],
    stride: usize,
    w: usize,
    h: usize,
    p: &DetParams,
) -> Vec<TextBox> {
    // Labelling keeps only the size and score sum of each component (a
    // noisy map has millions of them); pixel lists are gathered for the
    // `max_candidates` largest only.
    let mut label = vec![0u32; w * h];
    let mut sizes: Vec<u32> = Vec::new();
    let mut sums: Vec<f32> = Vec::new();
    let mut stack: Vec<(u32, u32)> = Vec::new();
    for y in 0..h {
        for x in 0..w {
            if label[y * w + x] != 0 || prob[y * stride + x] <= p.thresh {
                continue;
            }
            let id = sizes.len() as u32 + 1;
            let (mut n, mut sum) = (0u32, 0f32);
            label[y * w + x] = id;
            stack.push((x as u32, y as u32));
            while let Some((cx, cy)) = stack.pop() {
                n += 1;
                // Summed in visiting order, as the score always was.
                sum += prob[cy as usize * stride + cx as usize];
                let (cx, cy) = (cx as i64, cy as i64);
                for dy in -1..=1i64 {
                    for dx in -1..=1i64 {
                        let (nx, ny) = (cx + dx, cy + dy);
                        if nx < 0 || ny < 0 || nx >= w as i64 || ny >= h as i64 {
                            continue;
                        }
                        let (nx, ny) = (nx as usize, ny as usize);
                        if label[ny * w + nx] == 0 && prob[ny * stride + nx] > p.thresh {
                            label[ny * w + nx] = id;
                            stack.push((nx as u32, ny as u32));
                        }
                    }
                }
            }
            sizes.push(n);
            sums.push(sum);
        }
    }
    // Component ids (0-based) in scan order, or the largest first.
    let mut order: Vec<u32> = (0..sizes.len() as u32).collect();
    if order.len() > p.max_candidates {
        order.sort_by_key(|&i| std::cmp::Reverse(sizes[i as usize]));
        order.truncate(p.max_candidates);
    }
    // Pixels of the chosen components with at least 3 pixels.
    let mut slot = vec![u32::MAX; sizes.len()];
    let mut pixels: Vec<Vec<(u32, u32)>> = Vec::new();
    for &i in &order {
        if sizes[i as usize] >= 3 {
            slot[i as usize] = pixels.len() as u32;
            pixels.push(Vec::with_capacity(sizes[i as usize] as usize));
        }
    }
    if !pixels.is_empty() {
        for y in 0..h {
            for x in 0..w {
                let id = label[y * w + x];
                if id == 0 {
                    continue;
                }
                let k = slot[id as usize - 1];
                if k != u32::MAX {
                    pixels[k as usize].push((x as u32, y as u32));
                }
            }
        }
    }
    drop(label);
    let mut out = Vec::new();
    for i in order {
        let (n, sum) = (sizes[i as usize], sums[i as usize]);
        if n < 3 {
            continue;
        }
        let score = sum / n as f32;
        if score < p.box_thresh {
            continue;
        }
        let c = std::mem::take(&mut pixels[slot[i as usize] as usize]);
        let hull = convex_hull(&corner_points(&c));
        let Some(r) = min_area_rect(&hull) else {
            continue;
        };
        if r.w.min(r.h) < p.min_size {
            continue;
        }
        let area = r.w * r.h;
        let perim = 2.0 * (r.w + r.h);
        let d = area * p.unclip_ratio / perim;
        let r = Rect {
            w: r.w + 2.0 * d,
            h: r.h + 2.0 * d,
            ..r
        };
        if r.w.min(r.h) < p.min_size + 2.0 {
            continue;
        }
        let mut quad = order_quad(r.corners());
        for q in &mut quad {
            q[0] = q[0].clamp(0.0, w as f32);
            q[1] = q[1].clamp(0.0, h as f32);
        }
        out.push(TextBox { quad, score });
    }
    out
}

/// Pixel-corner points of the leftmost and rightmost pixel of every row of
/// a component (their hull is the hull of the whole component).
fn corner_points(c: &[(u32, u32)]) -> Vec<(i64, i64)> {
    let ymin = c.iter().map(|p| p.1).min().unwrap_or(0);
    let ymax = c.iter().map(|p| p.1).max().unwrap_or(0);
    let rows = (ymax - ymin + 1) as usize;
    let mut ext = vec![(u32::MAX, 0u32); rows];
    for &(x, y) in c {
        let e = &mut ext[(y - ymin) as usize];
        e.0 = e.0.min(x);
        e.1 = e.1.max(x);
    }
    let mut pts = Vec::with_capacity(rows * 4);
    for (i, &(x0, x1)) in ext.iter().enumerate() {
        if x0 == u32::MAX {
            continue;
        }
        let y = i64::from(ymin) + i as i64;
        let (x0, x1) = (i64::from(x0), i64::from(x1) + 1);
        pts.extend_from_slice(&[(x0, y), (x1, y), (x0, y + 1), (x1, y + 1)]);
    }
    pts
}

/// Andrew's monotone chain; counter-clockwise, no collinear points.
fn convex_hull(pts: &[(i64, i64)]) -> Vec<(i64, i64)> {
    let mut p = pts.to_vec();
    p.sort_unstable();
    p.dedup();
    if p.len() < 3 {
        return p;
    }
    let cross = |o: (i64, i64), a: (i64, i64), b: (i64, i64)| {
        (a.0 - o.0) * (b.1 - o.1) - (a.1 - o.1) * (b.0 - o.0)
    };
    let mut lower: Vec<(i64, i64)> = Vec::new();
    for &q in &p {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], q) <= 0 {
            lower.pop();
        }
        lower.push(q);
    }
    let mut upper: Vec<(i64, i64)> = Vec::new();
    for &q in p.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], q) <= 0 {
            upper.pop();
        }
        upper.push(q);
    }
    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

#[derive(Debug, Clone, Copy)]
struct Rect {
    cx: f32,
    cy: f32,
    w: f32,
    h: f32,
    /// Unit vector along `w`.
    ux: f32,
    uy: f32,
}

impl Rect {
    fn corners(&self) -> [[f32; 2]; 4] {
        let (hw, hh) = (self.w / 2.0, self.h / 2.0);
        // v is perpendicular to u.
        let (vx, vy) = (-self.uy, self.ux);
        [
            [
                self.cx - self.ux * hw - vx * hh,
                self.cy - self.uy * hw - vy * hh,
            ],
            [
                self.cx + self.ux * hw - vx * hh,
                self.cy + self.uy * hw - vy * hh,
            ],
            [
                self.cx + self.ux * hw + vx * hh,
                self.cy + self.uy * hw + vy * hh,
            ],
            [
                self.cx - self.ux * hw + vx * hh,
                self.cy - self.uy * hw + vy * hh,
            ],
        ]
    }
}

/// Rotating calipers over the hull edges.
fn min_area_rect(hull: &[(i64, i64)]) -> Option<Rect> {
    if hull.len() < 3 {
        return None;
    }
    let pts: Vec<(f32, f32)> = hull.iter().map(|&(x, y)| (x as f32, y as f32)).collect();
    let mut best: Option<(f32, Rect)> = None;
    for i in 0..pts.len() {
        let a = pts[i];
        let b = pts[(i + 1) % pts.len()];
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = (dx * dx + dy * dy).sqrt();
        if len == 0.0 {
            continue;
        }
        let (ux, uy) = (dx / len, dy / len);
        let (vx, vy) = (-uy, ux);
        let (mut umin, mut umax, mut vmin, mut vmax) = (f32::MAX, f32::MIN, f32::MAX, f32::MIN);
        for &(x, y) in &pts {
            let u = x * ux + y * uy;
            let v = x * vx + y * vy;
            umin = umin.min(u);
            umax = umax.max(u);
            vmin = vmin.min(v);
            vmax = vmax.max(v);
        }
        let area = (umax - umin) * (vmax - vmin);
        if best.as_ref().is_none_or(|(a, _)| area < *a) {
            let (cu, cv) = ((umin + umax) / 2.0, (vmin + vmax) / 2.0);
            best = Some((
                area,
                Rect {
                    cx: cu * ux + cv * vx,
                    cy: cu * uy + cv * vy,
                    w: umax - umin,
                    h: vmax - vmin,
                    ux,
                    uy,
                },
            ));
        }
    }
    // Prefer the orientation whose long side is closest to horizontal
    // (text lines), so that `w` is the reading direction.
    best.map(|(_, r)| normalize_rect(r))
}

/// Makes `u` point rightwards and `w` the side closer to horizontal.
fn normalize_rect(mut r: Rect) -> Rect {
    if r.ux.abs() < r.uy.abs() {
        // u is closer to vertical: swap the axes.
        let (ux, uy) = (-r.uy, r.ux);
        r = Rect {
            w: r.h,
            h: r.w,
            ux,
            uy,
            ..r
        };
    }
    if r.ux < 0.0 {
        r.ux = -r.ux;
        r.uy = -r.uy;
    }
    r
}

/// Orders corners: top-left, top-right, bottom-right, bottom-left.
fn order_quad(c: [[f32; 2]; 4]) -> [[f32; 2]; 4] {
    let mut p = c;
    p.sort_by(|a, b| a[0].total_cmp(&b[0]));
    let (l0, l1) = if p[0][1] <= p[1][1] {
        (p[0], p[1])
    } else {
        (p[1], p[0])
    };
    let (r0, r1) = if p[2][1] <= p[3][1] {
        (p[2], p[3])
    } else {
        (p[3], p[2])
    };
    [l0, r0, r1, l1]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The labelling as it was (a pixel list per component), kept to check
    /// that keeping only sizes and scores changes no box.
    fn reference_boxes(
        prob: &[f32],
        stride: usize,
        w: usize,
        h: usize,
        p: &DetParams,
    ) -> Vec<TextBox> {
        let mut label = vec![0u32; w * h];
        let mut comps: Vec<Vec<(u32, u32)>> = Vec::new();
        let mut stack: Vec<(u32, u32)> = Vec::new();
        for y in 0..h {
            for x in 0..w {
                if label[y * w + x] != 0 || prob[y * stride + x] <= p.thresh {
                    continue;
                }
                let id = comps.len() as u32 + 1;
                let mut pixels = Vec::new();
                label[y * w + x] = id;
                stack.push((x as u32, y as u32));
                while let Some((cx, cy)) = stack.pop() {
                    pixels.push((cx, cy));
                    let (cx, cy) = (cx as i64, cy as i64);
                    for dy in -1..=1i64 {
                        for dx in -1..=1i64 {
                            let (nx, ny) = (cx + dx, cy + dy);
                            if nx < 0 || ny < 0 || nx >= w as i64 || ny >= h as i64 {
                                continue;
                            }
                            let (nx, ny) = (nx as usize, ny as usize);
                            if label[ny * w + nx] == 0 && prob[ny * stride + nx] > p.thresh {
                                label[ny * w + nx] = id;
                                stack.push((nx as u32, ny as u32));
                            }
                        }
                    }
                }
                comps.push(pixels);
            }
        }
        if comps.len() > p.max_candidates {
            comps.sort_by_key(|c| std::cmp::Reverse(c.len()));
            comps.truncate(p.max_candidates);
        }
        let mut out = Vec::new();
        for c in comps {
            if c.len() < 3 {
                continue;
            }
            let score = c
                .iter()
                .map(|&(x, y)| prob[y as usize * stride + x as usize])
                .sum::<f32>()
                / c.len() as f32;
            if score < p.box_thresh {
                continue;
            }
            let hull = convex_hull(&corner_points(&c));
            let Some(r) = min_area_rect(&hull) else {
                continue;
            };
            if r.w.min(r.h) < p.min_size {
                continue;
            }
            let area = r.w * r.h;
            let perim = 2.0 * (r.w + r.h);
            let d = area * p.unclip_ratio / perim;
            let r = Rect {
                w: r.w + 2.0 * d,
                h: r.h + 2.0 * d,
                ..r
            };
            if r.w.min(r.h) < p.min_size + 2.0 {
                continue;
            }
            let mut quad = order_quad(r.corners());
            for q in &mut quad {
                q[0] = q[0].clamp(0.0, w as f32);
                q[1] = q[1].clamp(0.0, h as f32);
            }
            out.push(TextBox { quad, score });
        }
        out
    }

    /// Same boxes as the reference on noisy maps, with and without the
    /// candidate cut.
    #[test]
    fn boxes_match_the_reference_labelling() {
        let (w, h) = (97usize, 61usize);
        let mut x = 0x2545_f491_u32;
        for round in 0..40 {
            let mut prob = vec![0f32; w * h];
            for v in prob.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *v = (x % 1000) as f32 / 1000.0;
            }
            // Some solid blocks among the noise.
            for k in 0..(round % 5) {
                for y in 5 + 10 * k..9 + 10 * k {
                    for xx in 10..(30 + 7 * k).min(w) {
                        prob[y * w + xx] = 0.95;
                    }
                }
            }
            for max_candidates in [3usize, 50, 3000] {
                let p = DetParams {
                    max_candidates,
                    thresh: 0.3 + (round % 4) as f32 * 0.15,
                    ..params()
                };
                assert_eq!(
                    boxes_from_prob(&prob, w, w, h, &p),
                    reference_boxes(&prob, w, w, h, &p),
                    "round {round} max {max_candidates}"
                );
            }
        }
    }

    fn params() -> DetParams {
        DetParams {
            thresh: 0.3,
            box_thresh: 0.5,
            unclip_ratio: 1.5,
            min_size: 3.0,
            max_candidates: 1000,
        }
    }

    #[test]
    fn axis_aligned_block() {
        let (w, h) = (100usize, 50usize);
        let mut prob = vec![0f32; w * h];
        for y in 20..30 {
            for x in 10..70 {
                prob[y * w + x] = 0.9;
            }
        }
        let b = boxes_from_prob(&prob, w, w, h, &params());
        assert_eq!(b.len(), 1);
        let [x, y, bw, bh] = b[0].aabb(w as u32, h as u32);
        // 60x10 expanded by d = 600*1.5/140 = 6.4 on every side.
        assert!((3..=4).contains(&x) && (13..=14).contains(&y), "{x} {y}");
        assert!(
            (72..=74).contains(&bw) && (22..=24).contains(&bh),
            "{bw} {bh}"
        );
    }

    #[test]
    fn rotated_block_and_noise() {
        let (w, h) = (120usize, 120usize);
        let mut prob = vec![0f32; w * h];
        // A line at ~30 degrees.
        for t in 0..80 {
            for s in -3..=3 {
                let x = 20.0 + t as f32 * 0.866 - s as f32 * 0.5;
                let y = 30.0 + t as f32 * 0.5 + s as f32 * 0.866;
                prob[y as usize * w + x as usize] = 0.95;
            }
        }
        // Isolated speckles.
        prob[5 * w + 100] = 0.9;
        prob[100 * w + 5] = 0.9;
        let b = boxes_from_prob(&prob, w, w, h, &params());
        assert_eq!(b.len(), 1);
        let q = b[0].quad;
        let angle = (q[1][1] - q[0][1]).atan2(q[1][0] - q[0][0]).to_degrees();
        assert!((angle - 30.0).abs() < 4.0, "{angle}");
    }

    #[test]
    fn low_score_dropped() {
        let (w, h) = (40usize, 40usize);
        let mut prob = vec![0f32; w * h];
        for y in 10..20 {
            for x in 5..35 {
                prob[y * w + x] = 0.35;
            }
        }
        assert!(boxes_from_prob(&prob, w, w, h, &params()).is_empty());
    }
}
