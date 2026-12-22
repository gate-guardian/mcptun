use super::coverage::{Skip, Skipped, read_candidate};
use serde_json::json;
#[test]
fn unreadable_samples_are_bounded_complete_relative_paths() {
    let ws = tempfile::tempdir().unwrap();
    let root = &crate::WorkspaceRoot::open(ws.path()).unwrap();
    let mut skipped = Skipped::default();
    skipped.record(Skip::Unreadable, root, None);
    skipped.record(Skip::Unreadable, root, ws.path().parent());
    for name in ["x".repeat(300).as_str(), "line\nbreak", "a", "b", "c"] {
        let path = ws.path().join(name);
        let error = read_candidate(root, &path, &mut Vec::new()).unwrap_err();
        skipped.record(error, root, Some(&path));
    }
    let mut text = String::new();
    skipped.render(&mut text);
    assert_eq!(
        text,
        "\n# skipped: 7 unreadable\n# unreadable samples: [\"line\\nbreak\",\"a\",\"b\"]"
    );
    assert_eq!(
        json!(skipped)["unreadable_samples"],
        json!(["line\nbreak", "a", "b"])
    );
}
