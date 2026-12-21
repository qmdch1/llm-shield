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
