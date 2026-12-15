pub mod boundary;
pub mod doctor;
pub mod edit;
pub mod exec;
pub mod fs_tools;
pub mod search;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use mcptun_protocol::{Capabilities, ToolStatus};
use serde_json::Value;
use tokio::sync::Semaphore;

pub use boundary::{ToolError, WorkspaceRoot};
pub use doctor::{DoctorReport, WorkspaceCheck, run_doctor};
pub use exec::SandboxBackend;

const MAX_CONCURRENT_EXEC: usize = 4;

#[derive(Debug, Clone)]
pub struct WorkspaceEngine {
    root: WorkspaceRoot,
    capabilities: Capabilities,
    sandbox: SandboxBackend,
    exec_semaphore: Arc<Semaphore>,
}

#[derive(Debug, Clone)]
pub struct ToolInvokeOutcome {
    pub status: ToolStatus,
    pub result: Option<Value>,
    pub error: Option<String>,
}

impl WorkspaceEngine {
    pub fn open(path: impl AsRef<Path>, capabilities: Capabilities) -> Result<Self, ToolError> {
        let root = WorkspaceRoot::open(path)?;
        Ok(Self {
            root,
            capabilities,
            sandbox: SandboxBackend::detect(),
            exec_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_EXEC)),
        })
    }

    #[must_use]
    pub fn sandbox_backend(&self) -> &SandboxBackend {
        &self.sandbox
    }

    #[must_use]
    pub fn root_path(&self) -> &Path {
        self.root.root()
    }

    #[must_use]
    pub fn root_label(&self) -> PathBuf {
        self.root.root().to_path_buf()
    }

    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    #[must_use]
    pub fn tool_definitions(&self) -> Vec<Value> {
        mcptun_protocol::tool_definitions(&self.capabilities)
    }

    #[must_use]
    pub fn invoke(&self, tool: &str, args: Value) -> ToolInvokeOutcome {
        let res = match tool {
            "list_dir" => {
                if !self.capabilities.read {
                    Err(ToolError::PermissionDenied("read capability disabled".into()))
                } else {
                    fs_tools::list_dir(&self.root, args)
                }
            }
            "find_files" => {
                if !self.capabilities.read {
                    Err(ToolError::PermissionDenied("read capability disabled".into()))
                } else {
                    fs_tools::find_files(&self.root, args)
                }
            }
            "read_file" => {
                if !self.capabilities.read {
                    Err(ToolError::PermissionDenied("read capability disabled".into()))
                } else {
                    fs_tools::read_file(&self.root, args)
                }
            }
            "read_many_files" => {
                if !self.capabilities.read {
                    Err(ToolError::PermissionDenied("read capability disabled".into()))
                } else {
                    fs_tools::read_many_files(&self.root, args)
                }
            }
            "search" => {
                if !self.capabilities.read {
                    Err(ToolError::PermissionDenied("read capability disabled".into()))
                } else {
                    search::search(&self.root, args)
                }
            }
            "edit_file" => edit::edit_file(&self.root, &self.capabilities, args),
            "write_file" => edit::write_file(&self.root, &self.capabilities, args),
            "move_file" => edit::move_file(&self.root, &self.capabilities, args),
            "delete_file" => edit::delete_file(&self.root, &self.capabilities, args),
            "exec_command" => Err(ToolError::InvalidInput(
                "exec_command must be invoked via invoke_async".into(),
            )),
            other => Err(ToolError::InvalidInput(format!("unknown tool '{other}'"))),
        };

        outcome_from_result(res)
    }

    pub async fn invoke_async(self: &Arc<Self>, tool: &str, args: Value) -> ToolInvokeOutcome {
        if tool == "exec_command" {
            let Ok(_permit) = self.exec_semaphore.acquire().await else {
                return ToolInvokeOutcome {
                    status: ToolStatus::InternalError,
                    result: None,
                    error: Some("exec semaphore closed".into()),
                };
            };
            let res =
                exec::exec_command(&self.root, &self.capabilities, &self.sandbox, args).await;
            return outcome_from_result(res);
        }

        let engine = Arc::clone(self);
        let tool_name = tool.to_string();
        match tokio::task::spawn_blocking(move || engine.invoke(&tool_name, args)).await {
            Ok(outcome) => outcome,
            Err(err) => ToolInvokeOutcome {
                status: ToolStatus::InternalError,
                result: None,
                error: Some(format!("tool worker failed: {err}")),
            },
        }
    }
}

fn outcome_from_result(res: Result<Value, ToolError>) -> ToolInvokeOutcome {
    match res {
        Ok(val) => ToolInvokeOutcome {
            status: ToolStatus::Ok,
            result: Some(val),
            error: None,
        },
        Err(err) => {
            let status = match &err {
                ToolError::PermissionDenied(_) => ToolStatus::PermissionDenied,
                ToolError::Conflict(_) => ToolStatus::Conflict,
                ToolError::InvalidInput(_) => ToolStatus::InvalidInput,
                ToolError::Io(_) => ToolStatus::IoError,
            };
            ToolInvokeOutcome {
                status,
                result: None,
                error: Some(err.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use mcptun_protocol::{Capabilities, ToolStatus};
    use serde_json::json;
    use uuid::Uuid;

    use super::{WorkspaceEngine, run_doctor};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mcptun-test-{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn boundary_blocks_traversal_absolute_and_external_symlinks() {
        let ws = TempDir::new("ws");
        let outside = TempDir::new("outside");
        fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
        fs::write(ws.0.join("hello.txt"), "line1\nline2\n").unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape_link.txt")).unwrap();
        symlink(ws.0.join("hello.txt"), ws.0.join("internal_link.txt")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let trav = engine.invoke("read_file", json!({ "path": "../outside/secret.txt" }));
        assert_eq!(trav.status, ToolStatus::PermissionDenied);

        let abs = engine.invoke("read_file", json!({ "path": "/etc/passwd" }));
        assert_eq!(abs.status, ToolStatus::PermissionDenied);

        let ext = engine.invoke("read_file", json!({ "path": "escape_link.txt" }));
        assert_eq!(ext.status, ToolStatus::PermissionDenied);

        let int = engine.invoke("read_file", json!({ "path": "internal_link.txt" }));
        assert_eq!(int.status, ToolStatus::Ok);
        assert!(int.result.unwrap()["content"].as_str().unwrap().contains("line1"));
    }

    #[test]
    fn list_read_and_search_respect_limits_and_gitignore() {
        let ws = TempDir::new("search");
        fs::write(ws.0.join(".gitignore"), "ignored.log\n").unwrap();
        fs::write(ws.0.join("ignored.log"), "needle_token\n").unwrap();
        fs::write(ws.0.join("binary.bin"), b"\x00\x01needle_token\x02").unwrap();
        fs::create_dir_all(ws.0.join("src")).unwrap();
        fs::write(
            ws.0.join("src/main.rs"),
            "fn main() {\n    println!(\"needle_token\");\n}\n",
        )
        .unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let list = engine.invoke("list_dir", json!({}));
        assert_eq!(list.status, ToolStatus::Ok);
        let entries = list.result.unwrap()["entries"].as_array().unwrap().clone();
        let src_entry = entries
            .iter()
            .find(|e| e["name"] == "src" && e["kind"] == "dir")
            .unwrap();
        assert!(src_entry.get("size_bytes").is_none());
        let gitignore_entry = entries
            .iter()
            .find(|e| e["name"] == ".gitignore" && e["kind"] == "file")
            .unwrap();
        assert!(gitignore_entry["size_bytes"].as_u64().is_some());

        let read = engine.invoke(
            "read_file",
            json!({ "path": "src/main.rs", "start_line": 2, "end_line": 2 }),
        );
        assert_eq!(read.status, ToolStatus::Ok);
        let read_val = read.result.unwrap();
        assert_eq!(read_val["content"], "2:     println!(\"needle_token\");\n");
        assert_eq!(read_val["sha256"].as_str().unwrap().len(), 64);

        let search = engine.invoke("search", json!({ "query": "needle_token" }));
        assert_eq!(search.status, ToolStatus::Ok);
        let matches = search.result.unwrap()["matches"].as_array().unwrap().clone();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["path"], "src/main.rs");
    }

    #[test]
    fn edit_file_enforces_capability_hash_conflict_and_atomic_diff() {
        let ws = TempDir::new("edit");
        fs::write(ws.0.join("cfg.toml"), "mode = \"dev\"\nport = 8080\n").unwrap();

        let ro = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        let denied = ro.invoke(
            "edit_file",
            json!({
                "path": "cfg.toml",
                "expected_sha256": "deadbeef",
                "old_text": "dev",
                "new_text": "prod"
            }),
        );
        assert_eq!(denied.status, ToolStatus::PermissionDenied);

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();
        let read_res = rw.invoke("read_file", json!({ "path": "cfg.toml" }));
        let sha = read_res.result.unwrap()["sha256"].as_str().unwrap().to_string();

        let conflict = rw.invoke(
            "edit_file",
            json!({
                "path": "cfg.toml",
                "expected_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                "old_text": "8080",
                "new_text": "9090"
            }),
        );
        assert_eq!(conflict.status, ToolStatus::Conflict);

        let ok = rw.invoke(
            "edit_file",
            json!({
                "path": "cfg.toml",
                "expected_sha256": sha,
                "old_text": "port = 8080",
                "new_text": "port = 9090"
            }),
        );
        assert_eq!(ok.status, ToolStatus::Ok);
        let ok_val = ok.result.unwrap();
        assert!(ok_val["diff"].as_str().unwrap().contains("-port = 8080"));
        assert!(ok_val["diff"].as_str().unwrap().contains("+port = 9090"));
        assert_eq!(
            fs::read_to_string(ws.0.join("cfg.toml")).unwrap(),
            "mode = \"dev\"\nport = 9090\n"
        );
    }

    #[test]
    fn find_files_respects_gitignore_depth_glob_limits_and_symlinks() {
        let ws = TempDir::new("find");
        let outside = TempDir::new("find-outside");
        fs::write(outside.0.join("secret.rs"), "fn secret() {}").unwrap();

        fs::write(ws.0.join(".gitignore"), "target/\n*.log\n").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
        fs::create_dir_all(ws.0.join("target/debug")).unwrap();
        fs::write(ws.0.join("target/debug/out.rs"), "ignored").unwrap();
        fs::write(ws.0.join("debug.log"), "ignored").unwrap();
        fs::create_dir_all(ws.0.join("crates/a/src")).unwrap();
        fs::write(ws.0.join("crates/a/Cargo.toml"), "[package]\nname=\"a\"\n").unwrap();
        fs::write(ws.0.join("crates/a/src/lib.rs"), "pub fn a() {}\n").unwrap();
        fs::write(ws.0.join("Cargo.toml"), "[workspace]\n").unwrap();
        symlink(outside.0.join("secret.rs"), ws.0.join("leak.rs")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        // Full walk without glob omits dirs by default, respects .gitignore, hides .git and symlinks
        let all = engine.invoke("find_files", json!({}));
        assert_eq!(all.status, ToolStatus::Ok);
        let all_entries = all.result.unwrap()["entries"].as_array().unwrap().clone();
        let all_paths: Vec<&str> = all_entries
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert!(all_paths.contains(&"Cargo.toml"));
        assert!(all_paths.contains(&"crates/a/Cargo.toml"));
        assert!(all_paths.contains(&"crates/a/src/lib.rs"));
        assert!(!all_paths.iter().any(|p| p.contains("target")));
        assert!(!all_paths.iter().any(|p| *p == ".git" || p.starts_with(".git/")));
        assert!(!all_paths.iter().any(|p| p.contains("debug.log")));
        assert!(!all_paths.iter().any(|p| p.contains("leak.rs")));

        // max_depth=1 includes directories by default (and omits size_bytes on dirs)
        let depth1 = engine.invoke("find_files", json!({ "max_depth": 1 }));
        assert_eq!(depth1.status, ToolStatus::Ok);
        let d1_entries = depth1.result.unwrap()["entries"].as_array().unwrap().clone();
        let dir_ent = d1_entries
            .iter()
            .find(|e| e["path"] == "crates" && e["kind"] == "dir")
            .unwrap();
        assert!(dir_ent.get("size_bytes").is_none());
        let file_ent = d1_entries
            .iter()
            .find(|e| e["path"] == "Cargo.toml" && e["kind"] == "file")
            .unwrap();
        assert!(file_ent["size_bytes"].as_u64().is_some());
        assert!(!d1_entries.iter().any(|e| e["path"] == "crates/a/Cargo.toml"));

        // glob filter
        let gl = engine.invoke("find_files", json!({ "glob": "*.rs" }));
        assert_eq!(gl.status, ToolStatus::Ok);
        let gl_entries = gl.result.unwrap()["entries"].as_array().unwrap().clone();
        let gl_paths: Vec<&str> = gl_entries
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();
        assert_eq!(gl_paths, vec!["crates/a/src/lib.rs"]);

        // max_results truncation
        let lim = engine.invoke("find_files", json!({ "max_results": 2 }));
        assert_eq!(lim.status, ToolStatus::Ok);
        let lim_val = lim.result.unwrap();
        assert_eq!(lim_val["count"], 2);
        assert_eq!(lim_val["truncated"], true);
    }

    #[test]
    fn read_many_files_batches_enforces_shared_budget_and_fails_closed() {
        let ws = TempDir::new("read-many");
        let outside = TempDir::new("read-many-outside");
        fs::write(outside.0.join("secret.txt"), "top-secret").unwrap();
        fs::write(ws.0.join("a.txt"), "alpha1\nalpha2\nalpha3\n").unwrap();
        fs::write(ws.0.join("b.txt"), "beta1\nbeta2\n").unwrap();
        symlink(outside.0.join("secret.txt"), ws.0.join("escape.txt")).unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let ok = engine.invoke(
            "read_many_files",
            json!({
                "files": [
                    { "path": "a.txt", "start_line": 2, "end_line": 3 },
                    { "path": "missing.txt" },
                    { "path": "b.txt" }
                ]
            }),
        );
        assert_eq!(ok.status, ToolStatus::Ok);
        let ok_val = ok.result.unwrap();
        let items = ok_val["files"].as_array().unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0]["ok"], true);
        assert_eq!(items[0]["content"], "2: alpha2\n3: alpha3\n");
        assert_eq!(items[1]["ok"], false);
        assert!(items[1]["error"].as_str().is_some());
        assert_eq!(items[2]["ok"], true);
        assert!(items[2]["content"].as_str().unwrap().contains("1: beta1"));

        // Shared tiny budget truncates later files
        let tight = engine.invoke(
            "read_many_files",
            json!({
                "files": [
                    { "path": "a.txt" },
                    { "path": "b.txt" }
                ],
                "max_bytes": 12
            }),
        );
        assert_eq!(tight.status, ToolStatus::Ok);
        let tight_val = tight.result.unwrap();
        assert_eq!(tight_val["truncated"], true);
        let tight_items = tight_val["files"].as_array().unwrap();
        assert_eq!(tight_items[0]["truncated"], true);

        // Fail-closed on traversal and external symlink even when budget would be exhausted
        let trav = engine.invoke(
            "read_many_files",
            json!({
                "files": [
                    { "path": "a.txt" },
                    { "path": "../read-many-outside/secret.txt" }
                ],
                "max_bytes": 1
            }),
        );
        assert_eq!(trav.status, ToolStatus::PermissionDenied);

        let ext = engine.invoke(
            "read_many_files",
            json!({
                "files": [
                    { "path": "a.txt" },
                    { "path": "escape.txt" }
                ],
                "max_bytes": 1
            }),
        );
        assert_eq!(ext.status, ToolStatus::PermissionDenied);
    }

    #[test]
    fn edit_file_supports_atomic_multi_hunk_rollback_and_blocks_git() {
        let ws = TempDir::new("multi-edit");
        fs::write(ws.0.join("lib.rs"), "use a;\n\nfn main() {\n    old();\n}\n").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();
        let sha = rw.invoke("read_file", json!({ "path": "lib.rs" })).result.unwrap()["sha256"]
            .as_str()
            .unwrap()
            .to_string();

        // Rollback when hunk #2 fails to match
        let fail = rw.invoke(
            "edit_file",
            json!({
                "path": "lib.rs",
                "expected_sha256": sha,
                "edits": [
                    { "old_text": "use a;", "new_text": "use b;" },
                    { "old_text": "nonexistent();", "new_text": "x();" }
                ]
            }),
        );
        assert_eq!(fail.status, ToolStatus::InvalidInput);
        assert_eq!(
            fs::read_to_string(ws.0.join("lib.rs")).unwrap(),
            "use a;\n\nfn main() {\n    old();\n}\n"
        );

        // Multi-hunk succeeds atomically
        let ok = rw.invoke(
            "edit_file",
            json!({
                "path": "lib.rs",
                "expected_sha256": sha,
                "edits": [
                    { "old_text": "use a;", "new_text": "use b;" },
                    { "old_text": "old();", "new_text": "new();" }
                ]
            }),
        );
        assert_eq!(ok.status, ToolStatus::Ok);
        let ok_val = ok.result.unwrap();
        assert_eq!(ok_val["edits_applied"], 2);
        assert_eq!(ok_val["replacements"], 2);
        assert_eq!(
            fs::read_to_string(ws.0.join("lib.rs")).unwrap(),
            "use b;\n\nfn main() {\n    new();\n}\n"
        );

        // .git metadata edit is denied
        let git_edit = rw.invoke(
            "edit_file",
            json!({
                "path": ".git/config",
                "expected_sha256": "deadbeef",
                "old_text": "core",
                "new_text": "bad"
            }),
        );
        assert_eq!(git_edit.status, ToolStatus::PermissionDenied);
    }

    #[test]
    fn write_file_enforces_create_overwrite_locks_and_containment() {
        let ws = TempDir::new("write");
        let outside = TempDir::new("write-outside");
        fs::create_dir_all(ws.0.join(".git/hooks")).unwrap();
        symlink(outside.0.join("pwn.txt"), ws.0.join("dangling.txt")).unwrap();
        symlink(&outside.0, ws.0.join("ext_dir")).unwrap();

        let ro = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();
        assert_eq!(
            ro.invoke("write_file", json!({ "path": "a.txt", "content": "hi" })).status,
            ToolStatus::PermissionDenied
        );

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();

        // Reject create with non-null expected_sha256
        let create_with_sha = rw.invoke(
            "write_file",
            json!({ "path": "nested/dir/new.txt", "content": "v1\n", "expected_sha256": "abc" }),
        );
        assert_eq!(create_with_sha.status, ToolStatus::Conflict);

        // Create with nested auto-created parent dirs (expected_sha256 omitted/null)
        let created = rw.invoke(
            "write_file",
            json!({ "path": "nested/dir/new.txt", "content": "v1\n", "expected_sha256": null }),
        );
        assert_eq!(created.status, ToolStatus::Ok);
        let c_val = created.result.unwrap();
        assert_eq!(c_val["created"], true);
        let sha1 = c_val["new_sha256"].as_str().unwrap().to_string();

        // Reject overwrite without expected_sha256
        let missing_sha = rw.invoke(
            "write_file",
            json!({ "path": "nested/dir/new.txt", "content": "v2\n" }),
        );
        assert_eq!(missing_sha.status, ToolStatus::Conflict);

        // Reject overwrite with wrong expected_sha256
        let wrong_sha = rw.invoke(
            "write_file",
            json!({ "path": "nested/dir/new.txt", "content": "v2\n", "expected_sha256": "0000" }),
        );
        assert_eq!(wrong_sha.status, ToolStatus::Conflict);

        // Overwrite with matching SHA succeeds
        let overwritten = rw.invoke(
            "write_file",
            json!({ "path": "nested/dir/new.txt", "content": "v2\n", "expected_sha256": sha1 }),
        );
        assert_eq!(overwritten.status, ToolStatus::Ok);
        assert_eq!(overwritten.result.unwrap()["created"], false);
        assert_eq!(
            fs::read_to_string(ws.0.join("nested/dir/new.txt")).unwrap(),
            "v2\n"
        );

        // Containment blocks dangling symlink, external symlink parent dir, and .git
        assert_eq!(
            rw.invoke("write_file", json!({ "path": "dangling.txt", "content": "x" })).status,
            ToolStatus::PermissionDenied
        );
        assert_eq!(
            rw.invoke("write_file", json!({ "path": "ext_dir/sub/pwn.txt", "content": "x" })).status,
            ToolStatus::PermissionDenied
        );
        assert_eq!(
            rw.invoke("write_file", json!({ "path": ".git/hooks/pre-commit", "content": "x" })).status,
            ToolStatus::PermissionDenied
        );
    }

    #[test]
    fn move_file_and_delete_file_enforce_capabilities_and_safety() {
        let ws = TempDir::new("move-del");
        let outside = TempDir::new("move-del-outside");
        fs::write(outside.0.join("ext.txt"), "ext").unwrap();
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
        fs::create_dir_all(ws.0.join("mod_a")).unwrap();
        fs::write(ws.0.join("mod_a/a.rs"), "pub fn a() {}\n").unwrap();
        fs::write(ws.0.join("keep.txt"), "keep\n").unwrap();
        symlink(outside.0.join("ext.txt"), ws.0.join("ext_link.txt")).unwrap();

        let rw = WorkspaceEngine::open(&ws.0, Capabilities::read_write()).unwrap();

        // delete_file denied without allow-delete
        assert_eq!(
            rw.invoke("delete_file", json!({ "path": "keep.txt" })).status,
            ToolStatus::PermissionDenied
        );

        let sha_a = rw.invoke("read_file", json!({ "path": "mod_a/a.rs" })).result.unwrap()["sha256"]
            .as_str()
            .unwrap()
            .to_string();

        // move_file across auto-created dirs with sha256 check
        let moved = rw.invoke(
            "move_file",
            json!({ "from": "mod_a/a.rs", "to": "pkg/sub/b.rs", "expected_sha256": sha_a }),
        );
        assert_eq!(moved.status, ToolStatus::Ok);
        assert!(!ws.0.join("mod_a/a.rs").exists());
        assert_eq!(
            fs::read_to_string(ws.0.join("pkg/sub/b.rs")).unwrap(),
            "pub fn a() {}\n"
        );

        // Collision conflict by default, succeeds with overwrite=true
        assert_eq!(
            rw.invoke("move_file", json!({ "from": "pkg/sub/b.rs", "to": "keep.txt" })).status,
            ToolStatus::Conflict
        );
        assert_eq!(
            rw.invoke(
                "move_file",
                json!({ "from": "pkg/sub/b.rs", "to": "keep.txt", "overwrite": true })
            )
            .status,
            ToolStatus::Ok
        );

        // Directory move + reject moving directory inside itself
        assert_eq!(
            rw.invoke("move_file", json!({ "from": "pkg", "to": "pkg/nested" })).status,
            ToolStatus::InvalidInput
        );
        assert_eq!(
            rw.invoke("move_file", json!({ "from": "pkg", "to": "pkg_renamed" })).status,
            ToolStatus::Ok
        );
        assert!(ws.0.join("pkg_renamed").is_dir());

        // Symlink / traversal rejected
        assert_eq!(
            rw.invoke("move_file", json!({ "from": "ext_link.txt", "to": "stolen.txt" })).status,
            ToolStatus::PermissionDenied
        );

        // Full delete capability checks
        let rwd = WorkspaceEngine::open(&ws.0, Capabilities::read_edit_delete()).unwrap();
        assert_eq!(
            rwd.invoke("delete_file", json!({ "path": "pkg_renamed" })).status,
            ToolStatus::InvalidInput
        );
        assert_eq!(
            rwd.invoke("delete_file", json!({ "path": "ext_link.txt" })).status,
            ToolStatus::PermissionDenied
        );
        assert_eq!(
            rwd.invoke("delete_file", json!({ "path": ".git/config" })).status,
            ToolStatus::PermissionDenied
        );
        assert_eq!(
            rwd.invoke("delete_file", json!({ "path": "keep.txt", "expected_sha256": "0000" }))
                .status,
            ToolStatus::Conflict
        );

        let keep_sha = rwd.invoke("read_file", json!({ "path": "keep.txt" })).result.unwrap()["sha256"]
            .as_str()
            .unwrap()
            .to_string();
        let del_ok = rwd.invoke(
            "delete_file",
            json!({ "path": "keep.txt", "expected_sha256": keep_sha }),
        );
        assert_eq!(del_ok.status, ToolStatus::Ok);
        assert!(!ws.0.join("keep.txt").exists());
    }

    #[test]
    fn doctor_smoke_test() {
        let report = run_doctor(Some(Path::new(".")));
        assert!(!report.os.is_empty());
        assert!(report.workspace_check.as_ref().unwrap().readable);
        assert!(
            !matches!(report.sandbox, super::SandboxBackend::Unavailable { .. }),
            "expected Bubblewrap or Landlock sandbox on Linux host, got {:?}",
            report.sandbox
        );
    }

    #[tokio::test]
    async fn exec_command_enforces_capability_gate_and_validation() {
        let ws = TempDir::new("exec-gate");
        fs::write(ws.0.join("hello.txt"), "hello\n").unwrap();

        let ro = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap());
        let denied = ro
            .invoke_async("exec_command", json!({ "program": "cat", "args": ["hello.txt"] }))
            .await;
        assert_eq!(denied.status, ToolStatus::PermissionDenied);

        let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
        let abs = re
            .invoke_async("exec_command", json!({ "program": "/bin/cat", "args": ["hello.txt"] }))
            .await;
        assert_eq!(abs.status, ToolStatus::PermissionDenied);

        let trav = re
            .invoke_async("exec_command", json!({ "program": "../outside.sh" }))
            .await;
        assert_eq!(trav.status, ToolStatus::PermissionDenied);
    }

    #[tokio::test]
    async fn exec_command_tier1_bwrap_enforces_ro_rw_git_env_net_timeout_and_truncation() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let backend = super::SandboxBackend::detect();
        let super::SandboxBackend::Bubblewrap { .. } = backend else {
            panic!("expected Tier 1 Bubblewrap on this host, got {backend:?}");
        };

        let ws = TempDir::new("exec-bwrap");
        fs::create_dir_all(ws.0.join(".git")).unwrap();
        fs::write(ws.0.join(".git/config"), "[core]\n").unwrap();
        fs::write(ws.0.join(".env"), "SECRET_KEY=supersecret\n").unwrap();
        fs::write(ws.0.join(".envrc"), "export SECRET=1\n").unwrap();
        fs::write(ws.0.join(".env.example"), "SECRET_KEY=changeme\n").unwrap();
        fs::write(ws.0.join("data.txt"), "hello bwrap\n").unwrap();

        // 1. Read-only exec: reads workspace, sees .env empty, sees .env.example, hides host HOME, blocks writes
        let re = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_exec()).unwrap());
        let res = re
            .invoke_async(
                "exec_command",
                json!({
                    "program": "sh",
                    "args": ["-c", "cat data.txt; echo ENV=$(wc -c < .env); echo EX=$(cat .env.example); echo HOME=$HOME"]
                }),
            )
            .await;
        assert_eq!(res.status, ToolStatus::Ok, "err={:?}", res.error);
        let out = res.result.unwrap();
        assert_eq!(out["backend"], "bwrap");
        assert_eq!(out["exit_code"], 0);
        let stdout = out["stdout"].as_str().unwrap();
        let stderr = out["stderr"].as_str().unwrap();
        assert!(stdout.contains("hello bwrap"), "stdout={stdout:?} stderr={stderr:?}");
        assert!(stdout.contains("ENV=0"), "stdout={stdout:?} stderr={stderr:?}");
        assert!(stdout.contains("EX=SECRET_KEY=changeme"), "stdout={stdout:?} stderr={stderr:?}");
        assert!(stdout.contains("HOME=/tmp/mcptun-home"), "stdout={stdout:?} stderr={stderr:?}");

        let ro_write = re
            .invoke_async(
                "exec_command",
                json!({ "program": "sh", "args": ["-c", "touch blocked.txt"] }),
            )
            .await;
        assert_eq!(ro_write.status, ToolStatus::Ok);
        assert_ne!(ro_write.result.unwrap()["exit_code"], 0);
        assert!(!ws.0.join("blocked.txt").exists());

        // 2. Read-only network isolation (--unshare-net)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicBool::new(false));
        let accepted_bg = Arc::clone(&accepted);
        let accept_task = tokio::spawn(async move {
            if listener.accept().await.is_ok() {
                accepted_bg.store(true, Ordering::SeqCst);
            }
        });
        let net_res = re
            .invoke_async(
                "exec_command",
                json!({
                    "program": "git",
                    "args": ["ls-remote", format!("http://127.0.0.1:{port}/repo.git")]
                }),
            )
            .await;
        assert_eq!(net_res.status, ToolStatus::Ok);
        assert_ne!(net_res.result.unwrap()["exit_code"], 0);
        assert!(!accepted.load(Ordering::SeqCst), "network must be isolated inside bwrap");
        accept_task.abort();

        // 3. Writable exec (--allow-edit + --allow-exec): workspace writes succeed, .git and .env stay locked
        let rwe = Arc::new(WorkspaceEngine::open(&ws.0, Capabilities::read_edit_exec()).unwrap());
        let rw_ok = rwe
            .invoke_async(
                "exec_command",
                json!({
                    "program": "sh",
                    "args": ["-c", "echo created > ok.txt && (echo bad > .git/config 2>/dev/null; echo GIT=$?) && (rm -f .env 2>/dev/null; echo ENV_RM=$?)"]
                }),
            )
            .await;
        assert_eq!(rw_ok.status, ToolStatus::Ok);
        let rw_out = rw_ok.result.unwrap();
        assert_eq!(fs::read_to_string(ws.0.join("ok.txt")).unwrap(), "created\n");
        let rw_stdout = rw_out["stdout"].as_str().unwrap();
        assert!(rw_stdout.contains("GIT=1") || rw_stdout.contains("GIT=2"));
        assert!(rw_stdout.contains("ENV_RM=1"));
        assert_eq!(fs::read_to_string(ws.0.join(".git/config")).unwrap(), "[core]\n");
        assert_eq!(fs::read_to_string(ws.0.join(".env")).unwrap(), "SECRET_KEY=supersecret\n");

        // 4. Non-git workspace must NOT be polluted with a placeholder .git file
        let no_git_ws = TempDir::new("exec-bwrap-nogit");
        let rwe_nogit = Arc::new(WorkspaceEngine::open(&no_git_ws.0, Capabilities::read_edit_exec()).unwrap());
        let nogit_res = rwe_nogit
            .invoke_async("exec_command", json!({ "program": "sh", "args": ["-c", "echo hi > a.txt"] }))
            .await;
        assert_eq!(nogit_res.status, ToolStatus::Ok);
        assert!(no_git_ws.0.join("a.txt").exists());
        assert!(!no_git_ws.0.join(".git").exists(), "bwrap must not create .git in non-git workspace");

        // 5. Timeout and output truncation
        let to_res = re
            .invoke_async(
                "exec_command",
                json!({ "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
            )
            .await;
        assert_eq!(to_res.status, ToolStatus::Ok);
        assert_eq!(to_res.result.unwrap()["timed_out"], true);

        let trunc_res = re
            .invoke_async(
                "exec_command",
                json!({ "program": "sh", "args": ["-c", "head -c 100000 /dev/zero | tr '\\0' 'x'"] }),
            )
            .await;
        assert_eq!(trunc_res.status, ToolStatus::Ok);
        let t_out = trunc_res.result.unwrap();
        assert_eq!(t_out["truncated"], true);
        assert!(t_out["stdout"].as_str().unwrap().len() <= 48 * 1024 + 128);
    }

    #[tokio::test]
    async fn exec_command_tier2_landlock_enforces_asymmetric_ro_containment_net_and_timeout() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let Some(abi) = super::doctor::probe_landlock_abi() else {
            return;
        };
        let ll_backend = super::SandboxBackend::Landlock {
            abi,
            tcp_isolated: abi >= 4,
            scoped_ipc: abi >= 6,
        };

        let ws = TempDir::new("exec-landlock");
        let outside = TempDir::new("exec-landlock-outside");
        fs::write(outside.0.join("secret.txt"), "outside-secret\n").unwrap();
        fs::write(ws.0.join("inside.txt"), "inside-ok\n").unwrap();
        fs::write(ws.0.join(".env"), "TOKEN=123\n").unwrap();

        let root = super::WorkspaceRoot::open(&ws.0).unwrap();

        // 1. Asymmetric degradation: writable exec denied under Landlock
        let denied = super::exec::exec_command(
            &root,
            &Capabilities::read_edit_exec(),
            &ll_backend,
            json!({ "program": "cat", "args": ["inside.txt"] }),
        )
        .await;
        assert!(matches!(denied, Err(super::ToolError::PermissionDenied(ref m)) if m.contains("bubblewrap")));

        // 2. Read-only Landlock: reads inside workspace, blocks write inside workspace & read outside
        let ok = super::exec::exec_command(
            &root,
            &Capabilities::read_exec(),
            &ll_backend,
            json!({ "program": "cat", "args": ["inside.txt"] }),
        )
        .await
        .unwrap();
        assert_eq!(ok["backend"], "landlock");
        assert_eq!(ok["exit_code"], 0);
        assert_eq!(ok["stdout"], "inside-ok\n");
        assert!(ok["warning"].as_str().unwrap().contains("Landlock cannot mask .env"));

        let write_blocked = super::exec::exec_command(
            &root,
            &Capabilities::read_exec(),
            &ll_backend,
            json!({ "program": "sh", "args": ["-c", "echo bad > pwn.txt"] }),
        )
        .await
        .unwrap();
        assert_ne!(write_blocked["exit_code"], 0);
        assert!(!ws.0.join("pwn.txt").exists());

        let outside_blocked = super::exec::exec_command(
            &root,
            &Capabilities::read_exec(),
            &ll_backend,
            json!({ "program": "cat", "args": [outside.0.join("secret.txt").to_string_lossy().into_owned()] }),
        )
        .await
        .unwrap();
        assert_ne!(outside_blocked["exit_code"], 0);

        // 3. TCP isolation when ABI >= 4
        if abi >= 4 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let accepted = Arc::new(AtomicBool::new(false));
            let accepted_bg = Arc::clone(&accepted);
            let accept_task = tokio::spawn(async move {
                if listener.accept().await.is_ok() {
                    accepted_bg.store(true, Ordering::SeqCst);
                }
            });
            let net_res = super::exec::exec_command(
                &root,
                &Capabilities::read_exec(),
                &ll_backend,
                json!({
                    "program": "git",
                    "args": ["ls-remote", format!("http://127.0.0.1:{port}/repo.git")]
                }),
            )
            .await
            .unwrap();
            assert_ne!(net_res["exit_code"], 0);
            assert!(!accepted.load(Ordering::SeqCst), "Landlock v4+ must block outbound TCP");
            accept_task.abort();
        }

        // 4. Timeout + process group kill
        let to_res = super::exec::exec_command(
            &root,
            &Capabilities::read_exec(),
            &ll_backend,
            json!({ "program": "sleep", "args": ["10"], "timeout_ms": 250 }),
        )
        .await
        .unwrap();
        assert_eq!(to_res["timed_out"], true);
    }

    #[test]
    fn search_supports_context_lines_and_files_only() {
        let ws = TempDir::new("search-ctx");
        fs::write(
            ws.0.join("alpha.rs"),
            "line1\nhit_one\nline3\nline4\nline5\nline6\nhit_two\nline8\n",
        )
        .unwrap();
        fs::write(ws.0.join("beta.rs"), "nothing\nhit_three\ntail\n").unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let ctx_res = engine.invoke(
            "search",
            json!({ "query": "hit_", "path": "alpha.rs", "context_lines": 1 }),
        );
        assert_eq!(ctx_res.status, ToolStatus::Ok);
        let ctx_val = ctx_res.result.unwrap();
        assert_eq!(ctx_val["match_count"], 2);
        let items = ctx_val["matches"].as_array().unwrap();
        // Expect: 1(ctx), 2(match), 3(ctx), break+6(ctx), 7(match), 8(ctx)
        assert_eq!(items.len(), 6);
        assert_eq!(items[0]["line"], 1);
        assert_eq!(items[0]["kind"], "context");
        assert_eq!(items[1]["line"], 2);
        assert_eq!(items[1]["kind"], "match");
        assert_eq!(items[2]["line"], 3);
        assert_eq!(items[2]["kind"], "context");
        assert_eq!(items[3]["line"], 6);
        assert_eq!(items[3]["kind"], "context");
        assert_eq!(items[3]["break"], true);
        assert_eq!(items[4]["line"], 7);
        assert_eq!(items[4]["kind"], "match");

        let fo_res = engine.invoke(
            "search",
            json!({ "query": "hit_", "files_only": true }),
        );
        assert_eq!(fo_res.status, ToolStatus::Ok);
        let fo_val = fo_res.result.unwrap();
        assert_eq!(fo_val["files_only"], true);
        let files: Vec<&str> = fo_val["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(files, vec!["alpha.rs", "beta.rs"]);
    }

    #[test]
    fn read_file_and_read_many_files_support_include_sha256_false_early_stop() {
        let ws = TempDir::new("read-fast");
        let lines: String = (1..=50).map(|i| format!("line-{i}\n")).collect();
        fs::write(ws.0.join("big.txt"), &lines).unwrap();
        fs::write(ws.0.join("small.txt"), "s1\ns2\n").unwrap();

        let engine = WorkspaceEngine::open(&ws.0, Capabilities::read_only()).unwrap();

        let fast = engine.invoke(
            "read_file",
            json!({ "path": "big.txt", "start_line": 2, "end_line": 4, "include_sha256": false }),
        );
        assert_eq!(fast.status, ToolStatus::Ok);
        let fv = fast.result.unwrap();
        assert!(fv["sha256"].is_null());
        assert!(fv["total_lines"].is_null());
        assert_eq!(fv["content"], "2: line-2\n3: line-3\n4: line-4\n");

        let full = engine.invoke(
            "read_file",
            json!({ "path": "big.txt", "start_line": 2, "end_line": 4, "include_sha256": true }),
        );
        assert_eq!(full.status, ToolStatus::Ok);
        let flv = full.result.unwrap();
        assert_eq!(flv["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(flv["total_lines"], 50);

        let batch = engine.invoke(
            "read_many_files",
            json!({
                "files": [
                    { "path": "big.txt", "start_line": 1, "end_line": 2 },
                    { "path": "small.txt" }
                ],
                "include_sha256": false
            }),
        );
        assert_eq!(batch.status, ToolStatus::Ok);
        let bval = batch.result.unwrap();
        let bfiles = bval["files"].as_array().unwrap();
        assert!(bfiles[0]["sha256"].is_null());
        assert_eq!(bfiles[0]["content"], "1: line-1\n2: line-2\n");
        assert!(bfiles[1]["sha256"].is_null());
        assert_eq!(bfiles[1]["total_lines"], 2);
    }
}
