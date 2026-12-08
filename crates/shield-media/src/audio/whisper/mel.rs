//! Whisper's log-mel front end, matching `whisper.audio.log_mel_spectrogram`:
//! 16 kHz input, 25 ms Hann window (400 samples, periodic), 10 ms hop,
//! centred STFT with reflect padding, power spectrum, Slaney mel
//! filterbank (librosa defaults), `log10`, dynamic range clamped to 80 dB
//! below the maximum, then `(x + 4) / 4`.
//!
//! The 400-point DFT is computed as one matrix product (frames x
//! [cos | sin] basis) so that it runs on the same sgemm kernel as the model.

use super::ops::Linear;

pub(crate) const SAMPLE_RATE: usize = 16_000;
pub(crate) const N_FFT: usize = 400;
pub(crate) const HOP: usize = 160;
/// Samples in one 30 s window.
pub(crate) const CHUNK_SAMPLES: usize = 30 * SAMPLE_RATE;
/// Mel frames in one window.
pub(crate) const N_FRAMES: usize = CHUNK_SAMPLES / HOP;
const N_BINS: usize = N_FFT / 2 + 1;

#[derive(Debug)]
pub(crate) struct MelFrontEnd {
    n_mels: usize,
    /// DFT as a linear layer: 2 * N_BINS outputs (cos rows, then sin rows)
    /// over N_FFT windowed inputs.
    dft: Linear,
    /// Mel filterbank as a linear layer: n_mels outputs over N_BINS powers.
    filters: Linear,
}

fn hz_to_mel(f: f64) -> f64 {
    // Slaney: linear below 1 kHz, logarithmic above.
    let f_sp = 200.0 / 3.0;
    let min_log_hz = 1000.0;
    let min_log_mel = min_log_hz / f_sp;
    let logstep = 6.4f64.ln() / 27.0;
    if f >= min_log_hz {
        min_log_mel + (f / min_log_hz).ln() / logstep
    } else {
        f / f_sp
    }
}

fn mel_to_hz(m: f64) -> f64 {
    let f_sp = 200.0 / 3.0;
    let min_log_hz = 1000.0;
    let min_log_mel = min_log_hz / f_sp;
    let logstep = 6.4f64.ln() / 27.0;
    if m >= min_log_mel {
        min_log_hz * (logstep * (m - min_log_mel)).exp()
    } else {
        f_sp * m
    }
}

/// `librosa.filters.mel(sr=16000, n_fft=400, n_mels)` (Slaney scale and
/// normalisation), row-major `n_mels` x `N_BINS`.
pub(crate) fn mel_filters(n_mels: usize) -> Vec<f32> {
    let sr = SAMPLE_RATE as f64;
    let fft_freqs: Vec<f64> = (0..N_BINS).map(|i| i as f64 * sr / N_FFT as f64).collect();
    let (lo, hi) = (hz_to_mel(0.0), hz_to_mel(sr / 2.0));
    let mel_f: Vec<f64> = (0..n_mels + 2)
        .map(|i| mel_to_hz(lo + (hi - lo) * i as f64 / (n_mels + 1) as f64))
        .collect();
    let mut w = vec![0f32; n_mels * N_BINS];
    for m in 0..n_mels {
        let (f0, f1, f2) = (mel_f[m], mel_f[m + 1], mel_f[m + 2]);
        let enorm = 2.0 / (f2 - f0);
        for (k, &f) in fft_freqs.iter().enumerate() {
            let lower = (f - f0) / (f1 - f0);
            let upper = (f2 - f) / (f2 - f1);
            let v = lower.min(upper).max(0.0);
            w[m * N_BINS + k] = (v * enorm) as f32;
        }
    }
    w
}

impl MelFrontEnd {
    pub fn new(n_mels: usize) -> Self {
        let mut basis = vec![0f32; 2 * N_BINS * N_FFT];
        for n in 0..N_FFT {
            // Periodic Hann window (torch.hann_window default), folded into
            // the basis.
            let win = 0.5 - 0.5 * (2.0 * std::f64::consts::PI * n as f64 / N_FFT as f64).cos();
            for k in 0..N_BINS {
                let a = 2.0 * std::f64::consts::PI * ((k * n) % N_FFT) as f64 / N_FFT as f64;
                basis[k * N_FFT + n] = (win * a.cos()) as f32;
                basis[(N_BINS + k) * N_FFT + n] = (-win * a.sin()) as f32;
            }
        }
        Self {
            n_mels,
            dft: Linear {
                w: basis,
                b: None,
                inp: N_FFT,
                out: 2 * N_BINS,
            },
            filters: Linear {
                w: mel_filters(n_mels),
                b: None,
                inp: N_BINS,
                out: n_mels,
            },
        }
    }

    /// Log-mel features of up to 30 s of 16 kHz audio (zero-padded to 30 s),
    /// row-major `n_mels` x `N_FRAMES`.
    pub fn compute(&self, samples: &[f32], threads: usize) -> Vec<f32> {
        let len = samples.len().min(CHUNK_SAMPLES);
        // Zero-pad to 30 s, then reflect-pad N_FFT/2 on both sides (centred
        // STFT).
        let pad = N_FFT / 2;
        let mut x = vec![0f32; CHUNK_SAMPLES + 2 * pad];
        x[pad..pad + len].copy_from_slice(&samples[..len]);
        for i in 0..pad {
            x[pad - 1 - i] = x[pad + 1 + i];
            x[pad + CHUNK_SAMPLES + i] = x[pad + CHUNK_SAMPLES - 2 - i];
        }
        // Frames (the last of the N_FRAMES + 1 STFT frames is dropped, as in
        // Whisper).
        let mut frames = vec![0f32; N_FRAMES * N_FFT];
        for (f, row) in frames.as_chunks_mut::<N_FFT>().0.iter_mut().enumerate() {
            row.copy_from_slice(&x[f * HOP..f * HOP + N_FFT]);
        }
        drop(x);
        let spec = self.dft.forward(&frames, threads);
        drop(frames);
        let mut power = vec![0f32; N_FRAMES * N_BINS];
        for (p, s) in power
            .as_chunks_mut::<N_BINS>()
            .0
            .iter_mut()
            .zip(spec.as_chunks::<{ 2 * N_BINS }>().0)
        {
            let (re, im) = s.split_at(N_BINS);
            for k in 0..N_BINS {
                p[k] = re[k] * re[k] + im[k] * im[k];
            }
        }
        drop(spec);
        let mel_t = self.filters.forward(&power, threads); // N_FRAMES x n_mels
        let mut out = vec![0f32; self.n_mels * N_FRAMES];
        let mut max = f32::NEG_INFINITY;
        for (f, row) in mel_t.chunks_exact(self.n_mels).enumerate() {
            for (m, &v) in row.iter().enumerate() {
                let l = v.max(1e-10).log10();
                max = max.max(l);
                out[m * N_FRAMES + f] = l;
            }
        }
        let floor = max - 8.0;
        for v in out.iter_mut() {
            *v = (v.max(floor) + 4.0) / 4.0;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filterbank_matches_librosa() {
        // Spot values of librosa.filters.mel(sr=16000, n_fft=400, n_mels=80).
        let w = mel_filters(80);
        let at = |m: usize, k: usize| w[m * N_BINS + k];
        assert!((at(0, 1) - 0.024_862_594).abs() < 1e-7, "{}", at(0, 1));
        assert!((at(1, 2) - 0.022_871_772).abs() < 1e-7, "{}", at(1, 2));
        assert_eq!(at(0, 0), 0.0);
        // Each filter is a triangle: non-negative, some positive weight.
        for m in 0..80 {
            let row = &w[m * N_BINS..(m + 1) * N_BINS];
            assert!(row.iter().all(|&v| v >= 0.0));
            assert!(row.iter().any(|&v| v > 0.0), "filter {m} empty");
        }
    }

    #[test]
    fn tone_lands_in_the_right_band() {
        let fe = MelFrontEnd::new(80);
        let tone: Vec<f32> = (0..SAMPLE_RATE)
            .map(|i| {
                (2.0 * std::f32::consts::PI * 1000.0 * i as f32 / SAMPLE_RATE as f32).sin() * 0.5
            })
            .collect();
        let mel = fe.compute(&tone, 1);
        assert_eq!(mel.len(), 80 * N_FRAMES);
        // Frame 50 (0.5 s): the strongest band is the one around 1 kHz.
        let col: Vec<f32> = (0..80).map(|m| mel[m * N_FRAMES + 50]).collect();
        let best = col
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|(m, _)| m)
            .unwrap();
        let centre = |m: usize| {
            let (lo, hi) = (hz_to_mel(0.0), hz_to_mel(8000.0));
            mel_to_hz(lo + (hi - lo) * (m + 1) as f64 / 81.0)
        };
        assert!(
            (centre(best) - 1000.0).abs() < 120.0,
            "band {best} ({} Hz)",
            centre(best)
        );
        // Past the end of the audio: the floor (max - 8, scaled).
        let max = mel.iter().copied().fold(f32::MIN, f32::max);
        assert!((mel[10 * N_FRAMES + 2000] - (max * 4.0 - 4.0 - 8.0 + 4.0) / 4.0).abs() < 1e-4);
    }
}
