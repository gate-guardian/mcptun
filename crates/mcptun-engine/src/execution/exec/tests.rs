use serde_json::json;

#[test]
fn exit_policy_replaces_the_default_and_never_overrides_termination() {
    use super::{AllowedExitCodes, ChildWait, Outcome};

    let allowed: AllowedExitCodes = serde_json::from_value(json!([1, 255])).unwrap();
    assert!(matches!(
        ChildWait::Exited(Some(0)).outcome(&allowed),
        Outcome::Error {
            exit_code: Some(0),
            ..
        }
    ));
    assert_eq!(
        ChildWait::Exited(Some(255)).outcome(&allowed),
        Outcome::Ok {
            exit_code: Some(255)
        }
    );
    assert_eq!(ChildWait::Exited(None).outcome(&allowed), Outcome::Signaled);
    assert_eq!(ChildWait::TimedOut.outcome(&allowed), Outcome::Timeout);
    assert_eq!(ChildWait::Cancelled.outcome(&allowed), Outcome::Cancelled);
    for invalid in [json!([]), json!([-1]), json!([256]), json!(["1"])] {
        assert!(serde_json::from_value::<AllowedExitCodes>(invalid).is_err());
    }
}
