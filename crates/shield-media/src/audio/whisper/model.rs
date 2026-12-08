//! The Whisper encoder-decoder transformer (OpenAI architecture, Hugging
//! Face `WhisperForConditionalGeneration` weight names), f32 on the CPU.
//!
//! * Encoder: two 1-D convolutions (k = 3, the second with stride 2) +
//!   GELU, sinusoidal positions (stored in the checkpoint), pre-LN blocks
//!   of self-attention and a GELU MLP, final layer norm.
//! * Decoder: token + learned position embeddings, pre-LN blocks of causal
//!   self-attention (with a key/value cache), cross-attention over the
//!   encoder output (keys/values computed once per window) and a GELU MLP,
//!   final layer norm, logits against the (tied) token embedding.

use super::ops::{self, Linear};
use super::safetensors::Tensors;
use super::team::{Job, Team};
use crate::deadline::Deadline;
use crate::MediaError;

/// Model hyper-parameters (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dims {
    pub n_mels: usize,
    pub n_audio_ctx: usize,
    pub n_text_ctx: usize,
    pub d: usize,
    pub enc_layers: usize,
    pub dec_layers: usize,
    pub enc_heads: usize,
    pub dec_heads: usize,
    pub enc_ffn: usize,
    pub dec_ffn: usize,
    pub vocab: usize,
    pub suppress_tokens: Vec<u32>,
    pub begin_suppress_tokens: Vec<u32>,
}

impl Dims {
    pub fn from_config(json: &[u8]) -> Result<Self, String> {
        let v: serde_json::Value =
            serde_json::from_slice(json).map_err(|e| format!("config.json: {e}"))?;
        let n = |k: &str| -> Result<usize, String> {
            v[k].as_u64()
                .and_then(|x| usize::try_from(x).ok())
                .filter(|&x| x > 0 && x <= 1 << 20)
                .ok_or_else(|| format!("config.json: {k} missing or out of range"))
        };
        let ids = |k: &str| -> Vec<u32> {
            v[k].as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_u64().and_then(|x| u32::try_from(x).ok()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let d = Self {
            n_mels: n("num_mel_bins")?,
            n_audio_ctx: n("max_source_positions")?,
            n_text_ctx: n("max_target_positions")?,
            d: n("d_model")?,
            enc_layers: n("encoder_layers")?,
            dec_layers: n("decoder_layers")?,
            enc_heads: n("encoder_attention_heads")?,
            dec_heads: n("decoder_attention_heads")?,
            enc_ffn: n("encoder_ffn_dim")?,
            dec_ffn: n("decoder_ffn_dim")?,
            vocab: n("vocab_size")?,
            suppress_tokens: ids("suppress_tokens"),
            begin_suppress_tokens: ids("begin_suppress_tokens"),
        };
        if !d.d.is_multiple_of(d.enc_heads)
            || !d.d.is_multiple_of(d.dec_heads)
            || d.n_audio_ctx * 2 != super::mel::N_FRAMES
        {
            return Err("config.json: unsupported model dimensions".into());
        }
        Ok(d)
    }
}

#[derive(Debug)]
struct Norm {
    w: Vec<f32>,
    b: Vec<f32>,
}

impl Norm {
    fn load(t: &Tensors, p: &str, d: usize) -> Result<Self, String> {
        Ok(Self {
            w: t.f32(&format!("{p}.weight"), &[d])?,
            b: t.f32(&format!("{p}.bias"), &[d])?,
        })
    }

    fn apply(&self, x: &[f32]) -> Vec<f32> {
        let mut y = vec![0f32; x.len()];
        ops::layer_norm(x, &self.w, &self.b, &mut y);
        y
    }

    /// [`Norm::apply`] with the rows split over `threads` (same values).
    fn apply_par(&self, x: &[f32], threads: usize) -> Vec<f32> {
        let d = self.w.len();
        let mut y = x.to_vec();
        ops::par_rows(&mut y, d, threads, |c| {
            let src = c.to_vec();
            ops::layer_norm(&src, &self.w, &self.b, c);
        });
        y
    }
}

/// GELU in place, rows of `width` split over `threads` (same values).
fn gelu_par(x: &mut [f32], width: usize, threads: usize) {
    ops::par_rows(x, width, threads, ops::gelu);
}

fn linear(t: &Tensors, p: &str, inp: usize, out: usize, bias: bool) -> Result<Linear, String> {
    Ok(Linear {
        w: t.f32(&format!("{p}.weight"), &[out, inp])?,
        b: if bias {
            Some(t.f32(&format!("{p}.bias"), &[out])?)
        } else {
            None
        },
        inp,
        out,
    })
}

#[derive(Debug)]
struct Attn {
    q: Linear,
    k: Linear,
    v: Linear,
    o: Linear,
}

impl Attn {
    fn load(t: &Tensors, p: &str, d: usize) -> Result<Self, String> {
        Ok(Self {
            q: linear(t, &format!("{p}.q_proj"), d, d, true)?,
            k: linear(t, &format!("{p}.k_proj"), d, d, false)?,
            v: linear(t, &format!("{p}.v_proj"), d, d, true)?,
            o: linear(t, &format!("{p}.out_proj"), d, d, true)?,
        })
    }
}

#[derive(Debug)]
struct Mlp {
    fc1: Linear,
    fc2: Linear,
}

impl Mlp {
    fn load(t: &Tensors, p: &str, d: usize, ffn: usize) -> Result<Self, String> {
        Ok(Self {
            fc1: linear(t, &format!("{p}.fc1"), d, ffn, true)?,
            fc2: linear(t, &format!("{p}.fc2"), ffn, d, true)?,
        })
    }

    fn forward(&self, x: &[f32], threads: usize) -> Vec<f32> {
        let mut h = self.fc1.forward(x, threads);
        ops::gelu(&mut h);
        self.fc2.forward(&h, threads)
    }

    /// [`Mlp::forward`] with the GELU split over `threads` (same values).
    fn forward_par(&self, x: &[f32], threads: usize) -> Vec<f32> {
        let mut h = self.fc1.forward(x, threads);
        gelu_par(&mut h, self.fc1.out, threads);
        self.fc2.forward(&h, threads)
    }
}

#[derive(Debug)]
struct EncLayer {
    ln1: Norm,
    attn: Attn,
    ln2: Norm,
    mlp: Mlp,
}

#[derive(Debug)]
struct DecLayer {
    ln1: Norm,
    self_attn: Attn,
    ln2: Norm,
    cross: Attn,
    ln3: Norm,
    mlp: Mlp,
}

/// Weights of a Whisper checkpoint.
#[derive(Debug)]
pub(crate) struct Model {
    pub dims: Dims,
    conv1: Linear,
    conv2: Linear,
    enc_pos: Vec<f32>,
    enc: Vec<EncLayer>,
    enc_ln: Norm,
    tok_emb: Vec<f32>,
    dec_pos: Vec<f32>,
    dec: Vec<DecLayer>,
    dec_ln: Norm,
}

impl Model {
    pub fn load(dims: Dims, t: &Tensors) -> Result<Self, String> {
        let d = dims.d;
        let e = "model.encoder";
        let conv = |name: &str, inp: usize| -> Result<Linear, String> {
            Ok(Linear {
                w: t.f32(&format!("{e}.{name}.weight"), &[d, inp, 3])?,
                b: Some(t.f32(&format!("{e}.{name}.bias"), &[d])?),
                inp: inp * 3,
                out: d,
            })
        };
        let conv1 = conv("conv1", dims.n_mels)?;
        let conv2 = conv("conv2", d)?;
        let enc_pos = t.f32(
            &format!("{e}.embed_positions.weight"),
            &[dims.n_audio_ctx, d],
        )?;
        let enc = (0..dims.enc_layers)
            .map(|i| {
                let p = format!("{e}.layers.{i}");
                Ok(EncLayer {
                    ln1: Norm::load(t, &format!("{p}.self_attn_layer_norm"), d)?,
                    attn: Attn::load(t, &format!("{p}.self_attn"), d)?,
                    ln2: Norm::load(t, &format!("{p}.final_layer_norm"), d)?,
                    mlp: Mlp::load(t, &p, d, dims.enc_ffn)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let enc_ln = Norm::load(t, &format!("{e}.layer_norm"), d)?;
        let dd = "model.decoder";
        let tok_emb = t.f32(&format!("{dd}.embed_tokens.weight"), &[dims.vocab, d])?;
        if t.has("proj_out.weight") {
            // Untied output projections are not used by the OpenAI
            // checkpoints; refuse rather than silently ignore one.
            let p = t.f32("proj_out.weight", &[dims.vocab, d])?;
            if p != tok_emb {
                return Err("untied proj_out is not supported".into());
            }
        }
        let dec_pos = t.f32(
            &format!("{dd}.embed_positions.weight"),
            &[dims.n_text_ctx, d],
        )?;
        let dec = (0..dims.dec_layers)
            .map(|i| {
                let p = format!("{dd}.layers.{i}");
                Ok(DecLayer {
                    ln1: Norm::load(t, &format!("{p}.self_attn_layer_norm"), d)?,
                    self_attn: Attn::load(t, &format!("{p}.self_attn"), d)?,
                    ln2: Norm::load(t, &format!("{p}.encoder_attn_layer_norm"), d)?,
                    cross: Attn::load(t, &format!("{p}.encoder_attn"), d)?,
                    ln3: Norm::load(t, &format!("{p}.final_layer_norm"), d)?,
                    mlp: Mlp::load(t, &p, d, dims.dec_ffn)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let dec_ln = Norm::load(t, &format!("{dd}.layer_norm"), d)?;
        Ok(Self {
            dims,
            conv1,
            conv2,
            enc_pos,
            enc,
            enc_ln,
            tok_emb,
            dec_pos,
            dec,
            dec_ln,
        })
    }

    /// Encoder: log-mel (`n_mels` x 3000) -> audio features (1500 x d).
    pub fn encode(
        &self,
        mel: &[f32],
        threads: usize,
        deadline: Deadline,
    ) -> Result<Vec<f32>, MediaError> {
        let dims = &self.dims;
        let (d, n_mels) = (dims.d, dims.n_mels);
        let t1 = 2 * dims.n_audio_ctx;
        let t2 = dims.n_audio_ctx;
        // conv1 (k=3, pad=1) as im2col + matmul; column index c*3 + k
        // matches the [out, in, k] weight layout.
        let mut col = vec![0f32; t1 * n_mels * 3];
        for (ti, row) in col.chunks_exact_mut(n_mels * 3).enumerate() {
            for c in 0..n_mels {
                for k in 0..3 {
                    let src = ti + k;
                    if src >= 1 && src - 1 < t1 {
                        row[c * 3 + k] = mel[c * t1 + src - 1];
                    }
                }
            }
        }
        let mut h1 = self.conv1.forward(&col, threads);
        drop(col);
        gelu_par(&mut h1, d, threads);
        deadline.check("audio:encoder")?;
        // conv2 (k=3, pad=1, stride 2) on the time-major h1 (t1 x d).
        let mut col = vec![0f32; t2 * d * 3];
        for (to, row) in col.chunks_exact_mut(d * 3).enumerate() {
            for k in 0..3 {
                let src = 2 * to + k;
                if src >= 1 && src - 1 < t1 {
                    let s = &h1[(src - 1) * d..src * d];
                    for c in 0..d {
                        row[c * 3 + k] = s[c];
                    }
                }
            }
        }
        drop(h1);
        let mut x = self.conv2.forward(&col, threads);
        drop(col);
        gelu_par(&mut x, d, threads);
        ops::add_assign(&mut x, &self.enc_pos);
        for layer in &self.enc {
            deadline.check("audio:encoder")?;
            let h = layer.ln1.apply_par(&x, threads);
            let q = layer.attn.q.forward(&h, threads);
            let k = layer.attn.k.forward(&h, threads);
            let v = layer.attn.v.forward(&h, threads);
            drop(h);
            let mut a = vec![0f32; t2 * d];
            ops::attention_full(&q, &k, &v, t2, t2, d, dims.enc_heads, &mut a, threads);
            drop((q, k, v));
            let o = layer.attn.o.forward(&a, threads);
            ops::add_assign(&mut x, &o);
            let h = layer.ln2.apply_par(&x, threads);
            let m = layer.mlp.forward_par(&h, threads);
            ops::add_assign(&mut x, &m);
        }
        Ok(self.enc_ln.apply_par(&x, threads))
    }

    /// Cross-attention keys and values of a window's audio features (one
    /// pair per decoder layer), shared by every decoding of the window.
    pub fn cross(&self, audio: &[f32], threads: usize) -> Cross {
        Cross(
            self.dec
                .iter()
                .map(|l| {
                    (
                        l.cross.k.forward(audio, threads),
                        l.cross.v.forward(audio, threads),
                    )
                })
                .collect(),
        )
    }

    /// An empty self-attention cache.
    pub fn new_state(&self) -> DecoderState {
        let cap = self.dims.n_text_ctx * self.dims.d;
        DecoderState {
            cache: self
                .dec
                .iter()
                .map(|_| (Vec::with_capacity(cap), Vec::with_capacity(cap)))
                .collect(),
            len: 0,
        }
    }

    /// Feeds `tokens` at the next positions and returns the logits
    /// (`vocab` each) of the rows listed in `want` (indices into `tokens`).
    /// The caller keeps `state.len + tokens.len() <= n_text_ctx`.
    pub fn decode(
        &self,
        tokens: &[u32],
        cross: &Cross,
        state: &mut DecoderState,
        want: &[usize],
        threads: usize,
    ) -> Vec<Vec<f32>> {
        let dims = &self.dims;
        let d = dims.d;
        let m = tokens.len();
        let p0 = state.len;
        let mut x = vec![0f32; m * d];
        for (i, (&tok, row)) in tokens.iter().zip(x.chunks_exact_mut(d)).enumerate() {
            let t = (tok as usize).min(dims.vocab - 1);
            let pos = (p0 + i).min(dims.n_text_ctx - 1);
            for c in 0..d {
                row[c] = self.tok_emb[t * d + c] + self.dec_pos[pos * d + c];
            }
        }
        let n_audio = dims.n_audio_ctx;
        for (li, layer) in self.dec.iter().enumerate() {
            // Causal self-attention with the cache.
            let h = layer.ln1.apply(&x);
            let q = layer.self_attn.q.forward(&h, threads);
            let k = layer.self_attn.k.forward(&h, threads);
            let v = layer.self_attn.v.forward(&h, threads);
            let (kc, vc) = &mut state.cache[li];
            kc.extend_from_slice(&k);
            vc.extend_from_slice(&v);
            let mut a = vec![0f32; m * d];
            ops::attention_rows(&q, kc, vc, p0 + m, d, dims.dec_heads, Some(p0), &mut a);
            let o = layer.self_attn.o.forward(&a, threads);
            ops::add_assign(&mut x, &o);
            // Cross-attention over the window's audio features.
            let h = layer.ln2.apply(&x);
            let q = layer.cross.q.forward(&h, threads);
            let (ck, cv) = &cross.0[li];
            ops::attention_rows(&q, ck, cv, n_audio, d, dims.dec_heads, None, &mut a);
            let o = layer.cross.o.forward(&a, threads);
            ops::add_assign(&mut x, &o);
            let h = layer.ln3.apply(&x);
            let mo = layer.mlp.forward(&h, threads);
            ops::add_assign(&mut x, &mo);
        }
        state.len += m;
        let x = self.dec_ln.apply(&x);
        want.iter()
            .map(|&i| {
                let mut logits = vec![0f32; dims.vocab];
                ops::gemv(
                    &self.tok_emb,
                    d,
                    &x[i * d..(i + 1) * d],
                    &mut logits,
                    threads,
                );
                logits
            })
            .collect()
    }
}

/// One sequence of a [`Model::decode_batch`]: its new tokens and cache.
pub(crate) struct Seq<'a> {
    pub tokens: &'a [u32],
    pub state: &'a mut DecoderState,
}

impl Model {
    /// [`Model::decode`] for several sequences at once on `team`: the rows
    /// of all sequences go through every weight matrix and the
    /// cross-attention together (each weight and key / value row is read
    /// once per step instead of once per sequence), self-attention runs
    /// per sequence on its own cache. Returns the logits of the last token
    /// of each sequence. Every value is computed by the same kernels as in
    /// [`Model::decode`] (dot products per output, the same attention
    /// loops), so the results are identical to decoding each sequence
    /// alone; `decode` with more than [`ops::GEMV_ROWS`] tokens uses a
    /// blocked matrix product instead, so batch sequences of at most that
    /// many tokens to stay identical to it.
    pub fn decode_batch<'m>(
        &'m self,
        team: &Team<'m>,
        seqs: &mut [Seq<'_>],
        cross: &'m Cross,
    ) -> Vec<Vec<f32>> {
        let dims = &self.dims;
        let d = dims.d;
        let rows: usize = seqs.iter().map(|q| q.tokens.len()).sum();
        let mut x = vec![0f32; rows * d];
        let mut r = 0;
        for q in seqs.iter() {
            let p0 = q.state.len;
            for (i, &tok) in q.tokens.iter().enumerate() {
                let t = (tok as usize).min(dims.vocab - 1);
                let pos = (p0 + i).min(dims.n_text_ctx - 1);
                let row = &mut x[r * d..(r + 1) * d];
                for c in 0..d {
                    row[c] = self.tok_emb[t * d + c] + self.dec_pos[pos * d + c];
                }
                r += 1;
            }
        }
        let lin = |l: &'m Linear, inp: &[f32], out: &mut Vec<f32>| {
            out.clear();
            out.resize(rows * l.out, 0.0);
            team.run(
                Job::Gemv {
                    w: &l.w,
                    inp: l.inp,
                    out: l.out,
                },
                inp,
                rows,
                out,
            );
            if let Some(b) = &l.b {
                for yr in out.chunks_exact_mut(l.out) {
                    for (v, bi) in yr.iter_mut().zip(b) {
                        *v += bi;
                    }
                }
            }
        };
        let (mut q, mut k, mut v, mut o, mut f) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut a = vec![0f32; rows * d];
        for (li, layer) in self.dec.iter().enumerate() {
            // Causal self-attention, per sequence on its cache.
            let h = layer.ln1.apply(&x);
            lin(&layer.self_attn.q, &h, &mut q);
            lin(&layer.self_attn.k, &h, &mut k);
            lin(&layer.self_attn.v, &h, &mut v);
            let mut r0 = 0;
            for sq in seqs.iter_mut() {
                let m = sq.tokens.len();
                let p0 = sq.state.len;
                let (kc, vc) = &mut sq.state.cache[li];
                kc.extend_from_slice(&k[r0 * d..(r0 + m) * d]);
                vc.extend_from_slice(&v[r0 * d..(r0 + m) * d]);
                ops::attention_rows(
                    &q[r0 * d..(r0 + m) * d],
                    kc,
                    vc,
                    p0 + m,
                    d,
                    dims.dec_heads,
                    Some(p0),
                    &mut a[r0 * d..(r0 + m) * d],
                );
                r0 += m;
            }
            lin(&layer.self_attn.o, &a, &mut o);
            ops::add_assign(&mut x, &o);
            // Cross-attention over the window's audio features.
            let h = layer.ln2.apply(&x);
            lin(&layer.cross.q, &h, &mut q);
            let (ck, cv) = &cross.0[li];
            team.run(
                Job::Attn {
                    k: ck,
                    v: cv,
                    s: dims.n_audio_ctx,
                    d,
                    heads: dims.dec_heads,
                },
                &q,
                rows,
                &mut a,
            );
            lin(&layer.cross.o, &a, &mut o);
            ops::add_assign(&mut x, &o);
            let h = layer.ln3.apply(&x);
            lin(&layer.mlp.fc1, &h, &mut f);
            ops::gelu(&mut f);
            lin(&layer.mlp.fc2, &f, &mut o);
            ops::add_assign(&mut x, &o);
        }
        let x = self.dec_ln.apply(&x);
        let mut last = Vec::with_capacity(seqs.len() * d);
        let mut r = 0;
        for sq in seqs.iter_mut() {
            r += sq.tokens.len();
            sq.state.len += sq.tokens.len();
            last.extend_from_slice(&x[(r - 1) * d..r * d]);
        }
        let mut logits = vec![0f32; seqs.len() * dims.vocab];
        team.run(
            Job::Gemv {
                w: &self.tok_emb,
                inp: d,
                out: dims.vocab,
            },
            &last,
            seqs.len(),
            &mut logits,
        );
        logits
            .chunks_exact(dims.vocab)
            .map(<[f32]>::to_vec)
            .collect()
    }
}

/// Per-layer cross-attention keys and values (n_audio_ctx x d each).
#[derive(Debug)]
pub(crate) struct Cross(Vec<(Vec<f32>, Vec<f32>)>);

/// Self-attention cache of one decoding.
#[derive(Debug)]
pub(crate) struct DecoderState {
    /// Per layer: keys and values so far (len x d).
    cache: Vec<(Vec<f32>, Vec<f32>)>,
    pub len: usize,
}
