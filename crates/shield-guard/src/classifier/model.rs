//! The classifier graph on tract (the ONNX runtime the media models use).
//!
//! One plan is compiled per input length of the model spec at load (a plan
//! for a fixed length runs about twice as fast as one for any length); an
//! input runs at the shortest length that holds it, padded with the pad
//! token under a zero attention mask, which leaves the output unchanged.
//! Each inference is single-threaded: requests run in parallel, one
//! inspection slot each.

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;

use tract_onnx::prelude::*;

pub(crate) struct Model {
    /// `(length, plan)`, ascending.
    plans: Vec<(usize, Arc<TypedRunnableModel>)>,
    pad: i64,
    positive: usize,
    labels: usize,
}

impl Model {
    /// Parses and compiles the graph from verified bytes.
    pub fn load(
        bytes: &[u8],
        lengths: &[usize],
        pad: u32,
        positive: usize,
        labels: usize,
    ) -> Result<Self, String> {
        let build = || -> TractResult<Vec<(usize, Arc<TypedRunnableModel>)>> {
            let mut m = tract_onnx::onnx().model_for_read(&mut Cursor::new(bytes))?;
            let names: Vec<String> = m
                .input_outlets()?
                .iter()
                .map(|o| m.node(o.node).name.clone())
                .collect();
            if names != ["input_ids", "attention_mask"] {
                return Err(TractError::msg(format!(
                    "inputs are {names:?}, expected [input_ids, attention_mask]"
                )));
            }
            // Shapes come from the input facts below, not from the file.
            for node in m.nodes_mut() {
                for o in node.outputs.iter_mut() {
                    o.fact = InferenceFact::default();
                }
            }
            let n = m.symbols.sym("n");
            let fact = InferenceFact::dt_shape(i64::datum_type(), tvec!(1.to_dim(), n.to_dim()));
            let typed = m
                .with_input_fact(0, fact.clone())?
                .with_input_fact(1, fact)?
                .into_typed()?
                .into_decluttered()?;
            lengths
                .iter()
                .map(|&len| {
                    let subs: HashMap<Symbol, TDim> = [(n.clone(), TDim::from(len as i64))].into();
                    let plan = typed
                        .set_symbols(&subs)?
                        .into_optimized()?
                        .into_runnable()?;
                    Ok((len, plan))
                })
                .collect()
        };
        let plans = build().map_err(|e| format!("loading the ONNX graph: {e:#}"))?;
        if plans.is_empty() {
            return Err("no input length to compile".into());
        }
        Ok(Self {
            plans,
            pad: i64::from(pad),
            positive,
            labels,
        })
    }

    /// Longest input [`Model::probability`] takes.
    pub fn max_len(&self) -> usize {
        self.plans.last().map_or(0, |p| p.0)
    }

    /// Probability of the positive label for one window of token ids
    /// (special tokens included).
    pub fn probability(&self, ids: &[u32]) -> Result<f32, String> {
        let (len, plan) = self
            .plans
            .iter()
            .find(|(len, _)| *len >= ids.len())
            .ok_or_else(|| format!("{} tokens exceed the window", ids.len()))?;
        let mut input = vec![self.pad; *len];
        let mut mask = vec![0i64; *len];
        for (i, &id) in ids.iter().enumerate() {
            input[i] = i64::from(id);
            mask[i] = 1;
        }
        let run = || -> TractResult<Vec<f32>> {
            let a = tract_ndarray::Array2::from_shape_vec((1, *len), input)?;
            let b = tract_ndarray::Array2::from_shape_vec((1, *len), mask)?;
            let out = plan.run(tvec!(a.into_tensor().into(), b.into_tensor().into()))?;
            let logits = out
                .first()
                .ok_or_else(|| TractError::msg("no output"))?
                .to_plain_array_view::<f32>()?
                .iter()
                .copied()
                .collect();
            Ok(logits)
        };
        let logits = run().map_err(|e| format!("inference: {e:#}"))?;
        if logits.len() != self.labels {
            return Err(format!("{} logits, expected {}", logits.len(), self.labels));
        }
        Ok(softmax_at(&logits, self.positive))
    }
}

/// Softmax of `logits` at `i` (a NaN anywhere gives NaN: the caller treats
/// it as a failure, never as "no injection").
fn softmax_at(logits: &[f32], i: usize) -> f32 {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let sum: f32 = logits.iter().map(|l| (l - max).exp()).sum();
    (logits[i] - max).exp() / sum
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softmax() {
        assert!((softmax_at(&[0.0, 0.0], 1) - 0.5).abs() < 1e-6);
        assert!(softmax_at(&[-10.0, 10.0], 1) > 0.999);
        assert!(softmax_at(&[1000.0, -1000.0], 1) < 1e-6);
        assert!(softmax_at(&[f32::NAN, 1.0], 1).is_nan());
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        let e = match Model::load(b"not an onnx file", &[8], 0, 1, 2) {
            Ok(_) => panic!("loaded"),
            Err(e) => e,
        };
        assert!(e.starts_with("loading the ONNX graph"), "{e}");
    }
}
