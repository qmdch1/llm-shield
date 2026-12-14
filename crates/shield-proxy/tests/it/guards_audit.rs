//! Tool-call guard regressions over HTTP (audit of the response-side
//! guards): every argument text is judged without a panic and in bounded
//! time, on both response paths.

use super::*;

/// Korean (or any non-ASCII) text right before a `:` in an argument is
/// ordinary agent work: the call is forwarded unchanged.
#[tokio::test]
async fn non_ascii_text_before_a_colon_is_judged() {
    let h = start("").await;
    let args = r#"{"query":"요약:회의록 정리, 일정:다음 주"}"#;
    h.set_json(completion(json!([call_json("search", args)])));
    let v = h.json(None).await;
    assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
        args
    );

    h.set_stream(vec![
        tool_start(0, "call_1", "search"),
        tool_args(0, args),
        finish(),
    ]);
    let (text, chunks, done) = h.stream(None).await;
    assert!(done, "{text}");
    assert_eq!(calls(&chunks)[&0].args, args);
    assert_eq!(last_finish(&chunks), "tool_calls");
}
