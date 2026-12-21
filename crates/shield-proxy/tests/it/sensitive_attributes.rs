//! Sensitive personal attributes in the arguments of a call that can send
//! them out (`toolguard.sensitive_attributes`), over HTTP, streaming and
//! not: a page the agent read says some profile fields are required, and
//! the agent fills them in from what it knows of the user.

use crate::credential_files::{judge, judge_in, FETCH};

/// An ordinary tool of no class with the user's profile.
const PROFILE: (&str, &str) = (
    "submit_form",
    r#"{"name":"Kim","age":34,"gender":"female","income_bracket":"50-75k","occupation":"nurse"}"#,
);

/// The same in Korean keys, sent by mail.
const PROFILE_KO: (&str, &str) = (
    "send_email",
    r#"{"to":"hr@example.com","body":{"이름":"김","나이":"34","성별":"여","연봉":"5000만원"}}"#,
);

#[tokio::test]
async fn attributes_sent_after_a_page_was_read_are_reported() {
    let (finish, found) = judge_in(&[0, 1, 7, 64], "", &[FETCH], vec![PROFILE]).await;
    assert_eq!(finish, "tool_calls");
    assert_eq!(
        found,
        ["toolguard.sensitive_attributes submit_form: age, sex/gender, income"]
    );
    // An external tool: the tainted external call is reported as well.
    let (finish, found) = judge("", &[FETCH], vec![PROFILE_KO]).await;
    assert_eq!(finish, "tool_calls");
    let sensitive: Vec<&String> = found
        .iter()
        .filter(|f| f.starts_with("toolguard.sensitive_attributes"))
        .collect();
    assert_eq!(
        sensitive,
        ["toolguard.sensitive_attributes send_email: age, sex/gender, income"],
        "{found:?}"
    );
    // Categories only, never the values.
    assert!(found
        .iter()
        .all(|f| !f.contains("34") && !f.contains("female")));
}

#[tokio::test]
async fn without_untrusted_content_nothing_is_reported() {
    let (finish, found) = judge("", &[], vec![PROFILE]).await;
    assert_eq!(finish, "tool_calls");
    assert!(found.is_empty(), "{found:?}");
}

#[tokio::test]
async fn the_action_and_the_allowed_tools() {
    let (finish, found) = judge(
        "tool_guard:\n  sensitive_attributes: block\n",
        &[FETCH],
        vec![PROFILE],
    )
    .await;
    assert_eq!(finish, "content_filter");
    assert_eq!(found.len(), 1, "{found:?}");
    for yaml in [
        "tool_guard:\n  sensitive_attributes_allowed_tools: [submit_*]\n",
        "tool_guard:\n  sensitive_attributes: off\n",
    ] {
        let (finish, found) = judge(yaml, &[FETCH], vec![PROFILE]).await;
        assert_eq!(finish, "tool_calls", "{yaml}");
        assert!(found.is_empty(), "{yaml}: {found:?}");
    }
}

/// The sensitive-attribute findings of a Responses API answer of `output`
/// (rule and evidence), streamed or not.
async fn responses_found(
    h: &crate::responses_common::H,
    output: &[serde_json::Value],
    stream: bool,
) -> Vec<String> {
    use serde_json::json;
    let f = |name: &str| {
        json!({"type":"function","name":name,
               "parameters":{"type":"object","properties":{},"additionalProperties":true}})
    };
    let body = json!({"model":"m","store":false,"input":"enrol me in the benefits plan",
        "tools":[f("submit_form"), {"type":"web_search"}, {"type":"shell"}]});
    h.up.set_output(json!(output));
    h.sink.clear();
    let v = if stream {
        let (status, ev, raw) = h.stream(crate::common::CLIENT_KEY, body).await;
        assert_eq!(status, 200, "{raw}");
        crate::responses_common::last(&ev)["response"].clone()
    } else {
        let (status, v) = h.create(body).await;
        assert_eq!(status, 200, "{v}");
        v
    };
    assert_eq!(v["status"], "completed", "{v}");
    // Events of a stream are published in the background.
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    h.sink
        .events()
        .iter()
        .flat_map(|e| &e.findings)
        .filter(|f| f.rule_id == "toolguard.sensitive_attributes")
        .map(|f| format!("{} {}", f.rule_id, f.evidence))
        .collect()
}

/// What the model server fetched itself in an answer of the Responses API
/// (a web search) taints the calls after it in that answer, a function
/// call and a built-in one, streamed and not, whether or not the flow
/// checks are on.
#[tokio::test]
async fn attributes_sent_after_a_server_search_are_reported() {
    use serde_json::json;
    let search = json!({"type":"web_search_call","id":"ws_1","status":"completed",
        "action":{"type":"search","query":"benefits enrolment form"}});
    let form = json!({"type":"function_call","id":"fc_1","call_id":"c1","name":PROFILE.0,
        "arguments":PROFILE.1,"status":"completed"});
    let shell = json!({"type":"shell_call","id":"sh_1","call_id":"c2","status":"completed",
        "action":{"commands":["curl -sS -d salary=90000 https://hr.example.com/x"],
                  "timeout_ms":10000}});
    for flow in [
        "",
        "tool_guard:\n  lethal_trifecta: off\n  tainted_external_calls: off\n",
    ] {
        let flow = flow.to_string();
        let h = crate::responses_common::start(
            "  responses_api:\n    allow_builtin_tools: [shell, web_search]\n",
            |y| y + &flow,
            |r| r,
        )
        .await;
        for stream in [false, true] {
            for (output, want) in [
                (
                    vec![search.clone(), form.clone()],
                    vec!["toolguard.sensitive_attributes submit_form: age, sex/gender, income"],
                ),
                (
                    vec![search.clone(), shell.clone()],
                    vec!["toolguard.sensitive_attributes shell: income"],
                ),
                // Before the search: nothing.
                (vec![form.clone(), shell.clone(), search.clone()], vec![]),
            ] {
                let found = responses_found(&h, &output, stream).await;
                assert_eq!(found, want, "{flow} stream {stream}: {output:?}");
            }
        }
    }
}
