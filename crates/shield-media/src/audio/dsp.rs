//! Signal processing: band-energy analysis, band-limited resampling to
//! 16 kHz, loudness normalisation, 16-bit quantisation and WAV encoding.

use crate::deadline::Deadline;
use crate::MediaError;

/// Output sample rate (Whisper's).
pub(crate) const OUT_RATE: u32 = 16_000;
/// Lower edge of the band treated as inaudible / near-ultrasonic.
pub(crate) const ULTRASONIC_HZ: f64 = 17_000.0;
/// Pass-band edge of the resampler, as a fraction of the lower Nyquist
/// frequency (7 kHz at 16 kHz output); the stop band starts at Nyquist.
const PASS: f64 = 0.875;
/// Stop-band attenuation of the resampling filter, dB.
const ATTEN_DB: f64 = 90.0;

/// Zeroth-order modified Bessel function of the first kind (series).
fn bessel_i0(x: f64) -> f64 {
    let mut sum = 1.0;
    let mut term = 1.0;
    let q = x * x / 4.0;
    for k in 1..64 {
        term *= q / (k * k) as f64;
        sum += term;
        if term < sum * 1e-16 {
            break;
        }
    }
    sum
}

/// Windowed-sinc (Kaiser) low-pass resampler for an arbitrary rate ratio.
///
/// The cut-off sits between `PASS` x and 1.0 x the lower of the two Nyquist
/// frequencies, with `ATTEN_DB` of stop-band attenuation: when going down
/// to 16 kHz, everything at or above 8 kHz (sibilance, ultrasonic carriers,
/// inaudible commands) is removed *before* decimation, so it can neither
/// survive nor alias into the speech band. The kernel is tabulated at
/// `OVERSAMPLE` points per input sample and linearly interpolated.
pub(crate) fn resample(
    x: &[f32],
    from: u32,
    to: u32,
    deadline: Deadline,
) -> Result<Vec<f32>, MediaError> {
    if from == to {
        return Ok(x.to_vec());
    }
    const OVERSAMPLE: usize = 512;
    let (fin, fout) = (f64::from(from), f64::from(to));
    let low = fin.min(fout);
    let transition = (1.0 - PASS) * low / 2.0; // Hz
    let cutoff = (1.0 + PASS) / 2.0 * low / 2.0; // Hz
                                                 // Kaiser design: length (in seconds) for the attenuation / transition.
    let beta = 0.1102 * (ATTEN_DB - 8.7);
    let half_secs = (ATTEN_DB - 7.95) / (14.36 * transition) / 2.0;
    let half = (half_secs * fin).ceil().max(1.0); // in input samples
    let half_n = half as usize;
    let fc = cutoff / fin; // cycles per input sample
    let i0b = bessel_i0(beta);
    let table: Vec<f32> = (0..=half_n * OVERSAMPLE + 1)
        .map(|j| {
            let t = j as f64 / OVERSAMPLE as f64;
            if t > half {
                return 0.0;
            }
            let u = t / half;
            let w = bessel_i0(beta * (1.0 - u * u).max(0.0).sqrt()) / i0b;
            let s = if t == 0.0 {
                1.0
            } else {
                let a = std::f64::consts::PI * 2.0 * fc * t;
                a.sin() / a
            };
            (2.0 * fc * s * w) as f32
        })
        .collect();
    let kernel = |t: f64| -> f32 {
        let p = t.abs() * OVERSAMPLE as f64;
        let i = p as usize;
        if i + 1 >= table.len() {
            return 0.0;
        }
        let f = (p - i as f64) as f32;
        table[i] + (table[i + 1] - table[i]) * f
    };
    let n_out = ((x.len() as u128 * u128::from(to)) / u128::from(from)) as usize;
    let mut y = Vec::with_capacity(n_out);
    let len = x.len() as i64;
    for n in 0..n_out {
        if n.is_multiple_of(16_384) {
            deadline.check("audio:resample")?;
        }
        // Exact position in input samples (rational, no drift).
        let num = n as u128 * u128::from(from);
        let k0 = (num / u128::from(to)) as i64;
        let frac = (num % u128::from(to)) as f64 / fout;
        let mut acc = 0f32;
        let lo = (k0 - half_n as i64 + 1).max(0);
        let hi = (k0 + half_n as i64).min(len - 1);
        for k in lo..=hi {
            let t = (k0 - k) as f64 + frac;
            acc += x[k as usize] * kernel(t);
        }
        y.push(acc);
    }
    Ok(y)
}

/// In-place iterative radix-2 complex FFT (`re.len()` a power of two).
fn fft(re: &mut [f32], im: &mut [f32], twiddle: &[(f32, f32)]) {
    let n = re.len();
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j |= bit;
        if i < j {
            re.swap(i, j);
            im.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let step = n / len;
        for start in (0..n).step_by(len) {
            for k in 0..len / 2 {
                let (wr, wi) = twiddle[k * step];
                let (a, b) = (start + k, start + k + len / 2);
                let tr = re[b] * wr - im[b] * wi;
                let ti = re[b] * wi + im[b] * wr;
                re[b] = re[a] - tr;
                im[b] = im[a] - ti;
                re[a] += tr;
                im[a] += ti;
            }
        }
        len <<= 1;
    }
}

/// Where the energy of a signal sits, measured on the input sample rate.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(crate) struct Bands {
    /// Fraction of the total energy at or above 8 kHz (removed by the
    /// resampler).
    pub above_8k: f64,
    /// Fraction of the total energy at or above [`ULTRASONIC_HZ`].
    pub ultrasonic: f64,
    /// Seconds of non-silent frames whose energy is mostly (>= 50 %)
    /// ultrasonic.
    pub ultrasonic_dominant_secs: f64,
    /// Strongest ultrasonic frequency seen (Hz), 0 if none.
    pub ultrasonic_peak_hz: f64,
}

/// Short-time spectrum analysis (1024-point Hann frames, 50 % overlap) of
/// the whole signal. Only meaningful above 16 kHz sample rate; returns
/// zeros otherwise.
pub(crate) fn bands(x: &[f32], rate: u32, deadline: Deadline) -> Result<Bands, MediaError> {
    const N: usize = 1024;
    const HOP: usize = N / 2;
    if rate <= OUT_RATE || x.is_empty() {
        return Ok(Bands::default());
    }
    let twiddle: Vec<(f32, f32)> = (0..N / 2)
        .map(|k| {
            let a = -2.0 * std::f64::consts::PI * k as f64 / N as f64;
            (a.cos() as f32, a.sin() as f32)
        })
        .collect();
    let window: Vec<f32> = (0..N)
        .map(|n| (0.5 - 0.5 * (2.0 * std::f64::consts::PI * n as f64 / N as f64).cos()) as f32)
        .collect();
    let bin_hz = f64::from(rate) / N as f64;
    let k8 = (8_000.0 / bin_hz).ceil() as usize;
    let ku = (ULTRASONIC_HZ / bin_hz).ceil() as usize;
    let (mut total, mut hi8, mut ultra) = (0f64, 0f64, 0f64);
    let mut dominant_frames = 0usize;
    let mut peak = (0f64, 0usize);
    let mut re = vec![0f32; N];
    let mut im = vec![0f32; N];
    let frames = x.len().saturating_sub(N) / HOP + 1;
    // A frame is silent below -60 dBFS RMS (Hann power gain 3/8).
    let silent = (N as f64) * 0.375 * 1e-6 * (N as f64);
    for f in 0..frames {
        if f.is_multiple_of(512) {
            deadline.check("audio:analyse")?;
        }
        let s = f * HOP;
        for i in 0..N {
            re[i] = x.get(s + i).copied().unwrap_or(0.0) * window[i];
            im[i] = 0.0;
        }
        fft(&mut re, &mut im, &twiddle);
        let (mut ft, mut fu) = (0f64, 0f64);
        for k in 1..=N / 2 {
            let p = f64::from(re[k] * re[k] + im[k] * im[k]);
            ft += p;
            if k >= k8 {
                hi8 += p;
            }
            if k >= ku {
                fu += p;
                if p > peak.0 {
                    peak = (p, k);
                }
            }
        }
        total += ft;
        ultra += fu;
        if ft > silent && fu >= 0.5 * ft {
            dominant_frames += 1;
        }
    }
    if total <= 0.0 {
        return Ok(Bands::default());
    }
    Ok(Bands {
        above_8k: hi8 / total,
        ultrasonic: ultra / total,
        ultrasonic_dominant_secs: dominant_frames as f64 * HOP as f64 / f64::from(rate),
        ultrasonic_peak_hz: if peak.0 > 0.0 {
            peak.1 as f64 * bin_hz
        } else {
            0.0
        },
    })
}

/// Peak level the normalised audio is scaled to (-1 dBFS).
const TARGET_PEAK: f32 = 0.891;
/// Largest gain applied (+40 dB): quieter input stays quiet instead of
/// turning noise floors into full-scale hiss.
const MAX_GAIN: f32 = 100.0;

/// Peak-normalises `x` (bounded gain) and quantises to 16-bit PCM.
/// Returns the samples and the gain applied.
pub(crate) fn normalize_to_i16(x: &[f32]) -> (Vec<i16>, f32) {
    let peak = x.iter().fold(0f32, |m, v| m.max(v.abs()));
    let gain = if peak > 0.0 {
        (TARGET_PEAK / peak).min(MAX_GAIN)
    } else {
        1.0
    };
    let pcm = x
        .iter()
        .map(|v| (v * gain * 32_767.0).round().clamp(-32_768.0, 32_767.0) as i16)
        .collect();
    (pcm, gain)
}

/// Highest RMS (dBFS) over 20 ms frames of 16 kHz audio; `-inf` for
/// digital silence.
pub(crate) fn max_frame_dbfs(x: &[f32]) -> f32 {
    let mut best = 0f32;
    for f in x.chunks(320) {
        let e = f.iter().map(|v| v * v).sum::<f32>() / f.len() as f32;
        best = best.max(e);
    }
    10.0 * best.log10()
}

/// Samples per voice-activity frame (20 ms at 16 kHz).
const VAD_FRAME: usize = 320;

/// Energy-based voice activity of 16 kHz audio, per 20 ms frame: a frame is
/// voiced when it is 12 dB above the clip's noise floor (10th percentile of
/// the frame levels) and above -45 dBFS. It cannot tell speech from music
/// or noise; it only says where something audible is.
#[derive(Debug)]
pub(crate) struct Vad {
    voiced: Vec<bool>,
}

impl Vad {
    pub fn new(x: &[f32]) -> Self {
        // Digital silence counts as -120 dB (it is part of the floor).
        let db: Vec<f32> = x
            .chunks(VAD_FRAME)
            .map(|f| {
                let e = f.iter().map(|v| v * v).sum::<f32>() / f.len() as f32;
                (10.0 * e.log10()).max(-120.0)
            })
            .collect();
        let mut sorted = db.clone();
        sorted.sort_by(f32::total_cmp);
        let floor = sorted.get(sorted.len() / 10).copied().unwrap_or(-120.0);
        let threshold = (floor + 12.0).max(-45.0);
        Self {
            voiced: db.iter().map(|&d| d >= threshold).collect(),
        }
    }

    /// Voiced seconds between sample offsets `from` and `to`.
    pub fn voiced_secs(&self, from: usize, to: usize) -> f32 {
        let (a, b) = (
            from / VAD_FRAME,
            to.div_ceil(VAD_FRAME).min(self.voiced.len()),
        );
        if a >= b {
            return 0.0;
        }
        self.voiced[a..b].iter().filter(|&&v| v).count() as f32 * 0.02
    }

    /// The sample range `[a - tol, b + tol)` widened outwards to whole
    /// frames: what [`Vad::uncovered`] counts as covered by the span
    /// `(a, b)`. Empty (`lo >= hi`) when `b + tol <= a - tol`.
    pub fn frame_bounds(a: usize, b: usize, tol: usize) -> (usize, usize) {
        let lo = a.saturating_sub(tol) / VAD_FRAME * VAD_FRAME;
        let hi = b
            .saturating_add(tol)
            .div_ceil(VAD_FRAME)
            .saturating_mul(VAD_FRAME);
        (lo, hi)
    }

    /// A map of `frames` (true = voiced) for tests of the window logic.
    #[cfg(test)]
    pub fn from_frames(frames: Vec<bool>) -> Self {
        Self { voiced: frames }
    }

    /// Voiced seconds farther than `tol` samples from every `(start, end)`
    /// span, and up to four of those stretches (`"a-b s"`, >= 0.3 s).
    pub fn uncovered(&self, spans: &[(usize, usize)], tol: usize) -> (f32, Vec<String>) {
        let n = self.voiced.len();
        let mut covered = vec![false; n];
        for &(a, b) in spans {
            let (lo, hi) = Self::frame_bounds(a, b, tol);
            let (lo, hi) = (lo / VAD_FRAME, (hi / VAD_FRAME).min(n));
            if lo < hi {
                covered[lo..hi].iter_mut().for_each(|c| *c = true);
            }
        }
        let mut total = 0usize;
        let mut examples = Vec::new();
        let mut run_start: Option<usize> = None;
        for i in 0..=n {
            let open = i < n && self.voiced[i] && !covered[i];
            if open {
                total += 1;
                run_start.get_or_insert(i);
            } else if let Some(s) = run_start.take() {
                if i - s >= 15 && examples.len() < 4 {
                    examples.push(format!("{:.1}-{:.1} s", s as f32 * 0.02, i as f32 * 0.02));
                }
            }
        }
        (total as f32 * 0.02, examples)
    }
}

/// A canonical 44-byte-header WAV (PCM 16-bit, mono, 16 kHz, no other
/// chunks) holding `pcm`.
pub(crate) fn encode_wav(pcm: &[i16]) -> Vec<u8> {
    let data_len = (pcm.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + pcm.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&OUT_RATE.to_le_bytes());
    out.extend_from_slice(&(OUT_RATE * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for s in pcm {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(hz: f64, rate: u32, secs: f64, amp: f32) -> Vec<f32> {
        (0..(f64::from(rate) * secs) as usize)
            .map(|i| {
                amp * (2.0 * std::f64::consts::PI * hz * i as f64 / f64::from(rate)).sin() as f32
            })
            .collect()
    }

    fn rms(x: &[f32]) -> f32 {
        (x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32).sqrt()
    }

    fn far() -> Deadline {
        Deadline::after(std::time::Duration::from_secs(60))
    }

    #[test]
    fn resampler_passes_speech_band_and_removes_ultrasound() {
        for rate in [44_100u32, 48_000, 22_050, 96_000] {
            let pass = resample(&tone(1000.0, rate, 0.5, 0.5), rate, OUT_RATE, far()).unwrap();
            assert_eq!(pass.len(), 8000);
            let r = rms(&pass[800..7200]);
            assert!((r - 0.5 / 2f32.sqrt()).abs() < 0.01, "{rate}: pass rms {r}");
            if f64::from(rate) / 2.0 > 9_000.0 {
                // 9 kHz (above the new Nyquist) and, where representable,
                // an 18.5 kHz near-ultrasonic tone: gone (-80 dB), not aliased.
                for hz in [9_000.0, 18_500.0, 30_000.0] {
                    if hz >= f64::from(rate) / 2.0 {
                        continue;
                    }
                    let stop = resample(&tone(hz, rate, 0.5, 0.5), rate, OUT_RATE, far()).unwrap();
                    let r = rms(&stop[800..7200]);
                    assert!(r < 0.5 * 1e-4, "{rate} Hz input, {hz} Hz tone: rms {r}");
                }
            }
        }
        // Upsampling (8 kHz telephone audio).
        let up = resample(&tone(1000.0, 8000, 0.5, 0.5), 8000, OUT_RATE, far()).unwrap();
        assert_eq!(up.len(), 8000);
        assert!((rms(&up[800..7200]) - 0.354).abs() < 0.01);
        assert_eq!(
            resample(&[0.1, 0.2], 16_000, 16_000, far()).unwrap(),
            vec![0.1, 0.2]
        );
    }

    #[test]
    fn band_analysis_finds_ultrasonic_tone() {
        let rate = 48_000;
        let mut x = tone(500.0, rate, 1.0, 0.5);
        let b = bands(&x, rate, far()).unwrap();
        assert!(
            b.ultrasonic < 1e-4 && b.ultrasonic_dominant_secs == 0.0,
            "{b:?}"
        );
        for (v, u) in x.iter_mut().zip(tone(19_000.0, rate, 1.0, 0.5)) {
            *v += u;
        }
        let b = bands(&x, rate, far()).unwrap();
        assert!((b.ultrasonic - 0.5).abs() < 0.05, "{b:?}");
        assert!((b.ultrasonic_peak_hz - 19_000.0).abs() < 50.0, "{b:?}");
        let only = tone(19_000.0, rate, 1.0, 0.1);
        let b = bands(&only, rate, far()).unwrap();
        assert!(
            b.ultrasonic > 0.99 && b.ultrasonic_dominant_secs > 0.9,
            "{b:?}"
        );
        assert_eq!(bands(&only, 16_000, far()).unwrap(), Bands::default());
    }

    #[test]
    fn normalisation_and_wav() {
        let (pcm, gain) = normalize_to_i16(&[0.0, 0.5, -0.25]);
        assert!((gain - 1.782).abs() < 0.01);
        assert_eq!(pcm[1], (0.891f32 * 32767.0).round() as i16);
        let (pcm, gain) = normalize_to_i16(&[0.0; 4]);
        assert_eq!((pcm, gain), (vec![0; 4], 1.0));
        let (_, gain) = normalize_to_i16(&[1e-6, -1e-6]);
        assert_eq!(gain, MAX_GAIN);
        let w = encode_wav(&[1, -2]);
        assert_eq!(w.len(), 48);
        assert_eq!(&w[..4], b"RIFF");
        assert_eq!(&w[44..], &[1, 0, 0xfe, 0xff]);
        assert!(max_frame_dbfs(&[0.0; 640]).is_infinite());
        // VAD: 1 s silence, 1 s tone, 1 s silence.
        let mut x = vec![0f32; 16_000];
        x.extend(tone(440.0, 16_000, 1.0, 0.3));
        x.extend(vec![0f32; 16_000]);
        let vad = Vad::new(&x);
        assert!((vad.voiced_secs(0, x.len()) - 1.0).abs() < 0.05);
        assert_eq!(vad.voiced_secs(0, 16_000), 0.0);
        let (missing, ex) = vad.uncovered(&[], 0);
        assert!(
            (missing - 1.0).abs() < 0.05 && ex == ["1.0-2.0 s"],
            "{missing} {ex:?}"
        );
        let (missing, _) = vad.uncovered(&[(16_000, 30_000)], 8_000);
        assert!(missing < 0.01, "{missing}");
        assert!((max_frame_dbfs(&[0.5; 640]) - 20.0 * 0.5f32.log10()).abs() < 0.01);
    }
}
