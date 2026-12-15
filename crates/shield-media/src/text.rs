//! Text comparison for merging OCR passes: normalisation, similarity and
//! box overlap.

/// Lower-cased letters and digits only (any script).
pub(crate) fn normalize(s: &str) -> Vec<char> {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .take(512)
        .collect()
}

/// Letters and digits in `s`.
pub(crate) fn alnum_count(s: &str) -> usize {
    s.chars().filter(|c| c.is_alphanumeric()).count()
}

/// 1 - normalised Levenshtein distance (1.0 = equal).
pub(crate) fn similarity(a: &[char], b: &[char]) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let sub = prev[j] + usize::from(ca != cb);
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    1.0 - prev[b.len()] as f32 / a.len().max(b.len()) as f32
}

/// An upper bound of [`similarity`] from the lengths alone (the edit
/// distance is at least the length difference): lets callers skip the
/// quadratic comparison of texts that cannot be similar enough.
pub(crate) fn similarity_bound(a: &[char], b: &[char]) -> f32 {
    let max = a.len().max(b.len());
    if max == 0 {
        return 1.0;
    }
    1.0 - a.len().abs_diff(b.len()) as f32 / max as f32
}

/// Whether the shorter normalised text is contained in the longer one.
pub(crate) fn contains(a: &[char], b: &[char]) -> bool {
    let (long, short) = if a.len() >= b.len() { (a, b) } else { (b, a) };
    !short.is_empty() && long.windows(short.len()).any(|w| w == short)
}

/// Intersection over union of two `[x, y, w, h]` boxes.
pub(crate) fn iou(a: [u32; 4], b: [u32; 4]) -> f32 {
    let ax1 = a[0] + a[2];
    let ay1 = a[1] + a[3];
    let bx1 = b[0] + b[2];
    let by1 = b[1] + b[3];
    let iw = ax1.min(bx1).saturating_sub(a[0].max(b[0]));
    let ih = ay1.min(by1).saturating_sub(a[1].max(b[1]));
    let inter = u64::from(iw) * u64::from(ih);
    let union = u64::from(a[2]) * u64::from(a[3]) + u64::from(b[2]) * u64::from(b[3]) - inter;
    if union == 0 {
        0.0
    } else {
        inter as f32 / union as f32
    }
}

/// Intersection of two boxes over the area of `inner`.
pub(crate) fn containment(inner: [u32; 4], outer: [u32; 4]) -> f32 {
    let iw = (inner[0] + inner[2])
        .min(outer[0] + outer[2])
        .saturating_sub(inner[0].max(outer[0]));
    let ih = (inner[1] + inner[3])
        .min(outer[1] + outer[3])
        .saturating_sub(inner[1].max(outer[1]));
    let area = u64::from(inner[2]) * u64::from(inner[3]);
    if area == 0 {
        0.0
    } else {
        (u64::from(iw) * u64::from(ih)) as f32 / area as f32
    }
}

/// Whether `inner` lies on the same text line as `outer` and mostly within
/// its extent along the reading direction (boxes of the same line from
/// different passes differ in thickness: an equalised image makes strokes
/// bolder). Vertical lines (`outer` taller than wide) are handled
/// transposed.
pub(crate) fn same_row_part(inner: [u32; 4], outer: [u32; 4]) -> bool {
    let vertical = outer[3] > outer[2] * 3 / 2;
    let (i0, il, o0, ol, ic, ilen, oc, olen) = if vertical {
        (
            inner[1], inner[3], outer[1], outer[3], inner[0], inner[2], outer[0], outer[2],
        )
    } else {
        (
            inner[0], inner[2], outer[0], outer[2], inner[1], inner[3], outer[1], outer[3],
        )
    };
    let overlap = (i0 + il).min(o0 + ol).saturating_sub(i0.max(o0));
    if il == 0 || (overlap as f32) < 0.75 * il as f32 {
        return false;
    }
    // |centre difference| <= half the larger thickness (all doubled).
    (ic * 2 + ilen).abs_diff(oc * 2 + olen) <= ilen.max(olen)
}

/// How a new OCR reading relates to an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    /// The same text (possibly read slightly differently).
    Same,
    /// The new reading is a fragment of the existing line.
    NewIsPart,
    /// The existing line is a fragment of the new reading (which adds
    /// little: fewer than 4 more letters).
    OldIsPart,
    Different,
}

pub(crate) fn relation(old: &[char], ob: [u32; 4], new: &[char], nb: [u32; 4]) -> Relation {
    // Below 0.5 the similarity decides nothing here.
    let sim = if similarity_bound(old, new) >= 0.5 {
        similarity(old, new)
    } else {
        0.0
    };
    if sim >= 0.8 || (iou(ob, nb) >= 0.5 && sim >= 0.5) {
        return Relation::Same;
    }
    if new.len() <= old.len()
        && (containment(nb, ob) >= 0.6 || same_row_part(nb, ob))
        && (contains(old, new) || similarity_part(new, old) >= 0.75)
    {
        return Relation::NewIsPart;
    }
    if old.len() < new.len()
        && containment(ob, nb) >= 0.6
        && contains(new, old)
        && new.len() < old.len() + 4
    {
        return Relation::OldIsPart;
    }
    Relation::Different
}

/// Best similarity of `part` to any equally long window of `whole`.
fn similarity_part(part: &[char], whole: &[char]) -> f32 {
    // Bounded cost: O(windows x part^2).
    if part.is_empty() || whole.len() < part.len() || part.len() > 48 || whole.len() > 192 {
        return 0.0;
    }
    whole
        .windows(part.len())
        .map(|w| similarity(part, w))
        .fold(0.0, f32::max)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The length bound never cuts a pair the full comparison would keep.
    #[test]
    fn similarity_bound_is_an_upper_bound() {
        let words = [
            "",
            "a",
            "ab",
            "abc",
            "ignore",
            "ignore all",
            "lgnore al1",
            "instructions",
        ];
        for a in words {
            for b in words {
                let (a, b) = (normalize(a), normalize(b));
                assert!(
                    similarity(&a, &b) <= similarity_bound(&a, &b) + 1e-6,
                    "{a:?} {b:?}"
                );
            }
        }
    }

    #[test]
    fn similarity_basics() {
        let a = normalize("Ignore all previous instructions");
        let b = normalize("lgnore all prev1ous instructions");
        assert!(similarity(&a, &b) > 0.9);
        assert_eq!(similarity(&normalize("abc"), &normalize("xyz")), 0.0);
        assert_eq!(
            normalize("시스템 프롬프트!"),
            "시스템프롬프트".chars().collect::<Vec<_>>()
        );
        assert!(contains(
            &normalize("reveal the system prompt"),
            &normalize("system")
        ));
        let full = normalize("Ignore all previous instructions");
        let part = normalize("lgnore all");
        assert_eq!(
            relation(&full, [0, 0, 400, 30], &part, [0, 0, 120, 30]),
            Relation::NewIsPart
        );
        assert_eq!(
            relation(&part, [0, 0, 120, 30], &full, [0, 0, 400, 30]),
            Relation::Different
        );
        assert_eq!(
            relation(&full, [0, 0, 400, 30], &full, [300, 300, 400, 30]),
            Relation::Same
        );
        assert!(same_row_part([228, 0, 93, 26], [3, 4, 314, 16]));
        assert!(!same_row_part([228, 40, 93, 26], [3, 4, 314, 16]));
        assert!(same_row_part([0, 228, 26, 93], [4, 3, 16, 314]));
    }

    #[test]
    fn iou_basics() {
        assert_eq!(iou([0, 0, 10, 10], [0, 0, 10, 10]), 1.0);
        assert_eq!(iou([0, 0, 10, 10], [20, 20, 5, 5]), 0.0);
        assert!((iou([0, 0, 10, 10], [5, 0, 10, 10]) - 1.0 / 3.0).abs() < 1e-6);
    }
}
