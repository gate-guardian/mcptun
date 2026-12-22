#!/usr/bin/env bash
# Regression self-tests for scripts/check-deps.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
check_deps="$repo_root/scripts/check-deps.sh"

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

base_meta="$tmp_dir/base.json"
cargo metadata --manifest-path "$repo_root/Cargo.toml" --format-version 1 --locked --all-features >"$base_meta"

# 1. Real repository metadata passes (including Relay dev-dep on Agent).
"$check_deps" "$base_meta" >/dev/null

inject_edge() {
  local src="$1" dst="$2" kind="$3" out="$4"
  jq --arg s "$src" --arg d "$dst" --arg k "$kind" '
    (.workspace_members | map(. as $id | { (.): ($id | capture("/(?<n>[^/#]+)#").n) }) | add) as $ws_by_id
    | (.packages | map(select(.id as $id | $ws_by_id[$id] != null) | { (.name): .id }) | add) as $ids
    | (.resolve.nodes |= map(
        if .id == $ids[$s] then
          .deps += [{
            name: ($d | gsub("-"; "_")),
            pkg: $ids[$d],
            dep_kinds: [{ kind: (if $k == "null" then null else $k end), target: null }]
          }]
        else . end
      ))
  ' "$base_meta" >"$out"
}

assert_fails_with() {
  local file="$1" expected="$2" label="$3"
  local out
  if out="$("$check_deps" "$file" 2>&1)"; then
    echo "FAIL [$label]: expected check-deps.sh to fail" >&2
    exit 1
  fi
  if [[ "$out" != *"$expected"* ]]; then
    echo "FAIL [$label]: expected output to contain '$expected', got:" >&2
    echo "$out" >&2
    exit 1
  fi
}

# 2. Direct violation: mcptun-engine -> mcptun-mcp
f_direct="$tmp_dir/direct.json"
inject_edge "mcptun-engine" "mcptun-mcp" "null" "$f_direct"
assert_fails_with "$f_direct" "direct production dependency violation: mcptun-engine -> mcptun-mcp" "direct"

# 3. Transitive violation: mcptun-relay -> mcptun-mcp -> mcptun-engine
f_trans="$tmp_dir/trans.json"
inject_edge "mcptun-mcp" "mcptun-engine" "null" "$f_trans"
assert_fails_with "$f_trans" "transitive production dependency violation: mcptun-relay -> mcptun-mcp -> mcptun-engine" "transitive"

# 4. Simultaneous prod + dev dependency: mcptun-relay -> mcptun-agent (with both kind=null and kind=dev)
f_both="$tmp_dir/both.json"
inject_edge "mcptun-relay" "mcptun-agent" "null" "$f_both"
assert_fails_with "$f_both" "direct production dependency violation: mcptun-relay -> mcptun-agent" "prod+dev"

# 5. Reverse/forbidden protocol dependency: mcptun-protocol -> mcptun-engine
f_proto="$tmp_dir/proto.json"
inject_edge "mcptun-protocol" "mcptun-engine" "null" "$f_proto"
assert_fails_with "$f_proto" "direct production dependency violation: mcptun-protocol -> mcptun-engine" "protocol-zero-deps"

# 5b. Forbidden agent -> relay dependency
f_agent_relay="$tmp_dir/agent_relay.json"
inject_edge "mcptun-agent" "mcptun-relay" "null" "$f_agent_relay"
assert_fails_with "$f_agent_relay" "direct production dependency violation: mcptun-agent -> mcptun-relay" "agent-relay"

# 5c. Runtime cannot reach concrete implementations or be used by Relay.
for edge in runtime:engine runtime:agent relay:runtime mcp:runtime protocol:runtime \
    workspace:engine workspace:runtime workspace:sandbox runtime:workspace sandbox:workspace \
    sandbox:engine sandbox:runtime sandbox:protocol runtime:sandbox relay:sandbox; do
  src="mcptun-${edge%:*}"
  dst="mcptun-${edge#*:}"
  inject_edge "$src" "$dst" null "$tmp_dir/runtime.json"
  assert_fails_with "$tmp_dir/runtime.json" "direct production dependency violation: $src -> $dst" "$edge"
done

# Sandbox tests must run independently of the rest of the workspace.
inject_edge "mcptun-sandbox" "mcptun-engine" dev "$tmp_dir/sandbox.json"
assert_fails_with "$tmp_dir/sandbox.json" "isolated crate dependency: mcptun-sandbox -> mcptun-engine" "sandbox-dev"

inject_edge "mcptun-workspace" "mcptun-runtime" dev "$tmp_dir/workspace.json"
assert_fails_with "$tmp_dir/workspace.json" "isolated crate dependency: mcptun-workspace -> mcptun-runtime" "workspace-dev"

# 5d. Unknown workspace crate rejected
f_extra="$tmp_dir/extra.json"
extra_id="path+file://$repo_root/crates/mcptun-extra#mcptun-extra@0.1.0"
jq --arg ext "$extra_id" '
  .workspace_members += [$ext]
  | .packages += [{
      name: "mcptun-extra",
      version: "0.1.0",
      id: $ext,
      manifest_path: "/tmp/extra/Cargo.toml",
      dependencies: [],
      features: {},
      targets: [],
      edition: "2024"
    }]
  | .resolve.nodes += [{ id: $ext, dependencies: [], deps: [], features: [] }]
' "$base_meta" >"$f_extra"
assert_fails_with "$f_extra" "unknown workspace member crate: mcptun-extra" "extra-crate"

# 6. Workspace library reverse-dependency on workspace mcptun (even via dev)
f_rev="$tmp_dir/rev.json"
inject_edge "mcptun-relay" "mcptun" "dev" "$f_rev"
assert_fails_with "$f_rev" "library reverse-dependency on mcptun: mcptun-relay -> mcptun" "reverse-app"

# 7. External non-workspace crate named "mcptun" must NOT trigger false positive
f_ext_app="$tmp_dir/ext_app.json"
ext_id="registry+https://github.com/rust-lang/crates.io-index#mcptun@0.0.1"
jq --arg ext "$ext_id" '
  (.packages | map({ (.name): .id }) | add) as $ids
  | .packages += [{
      name: "mcptun",
      version: "0.0.1",
      id: $ext,
      manifest_path: "/tmp/ext/Cargo.toml",
      dependencies: [],
      features: {},
      targets: [],
      edition: "2024"
    }]
  | .resolve.nodes += [{ id: $ext, dependencies: [], deps: [], features: [] }]
  | (.resolve.nodes |= map(
      if .id == $ids["mcptun-relay"] then
        .deps += [{ name: "mcptun", pkg: $ext, dep_kinds: [{ kind: null, target: null }] }]
      else . end
    ))
' "$base_meta" >"$f_ext_app"
"$check_deps" "$f_ext_app" >/dev/null

# 8. Real minimal Cargo workspace with optional (disabled-by-default) dependency: Relay -> optional Engine
opt_ws="$tmp_dir/opt_ws"
for pkg in mcptun-protocol mcptun-engine mcptun-mcp mcptun-relay; do
  mkdir -p "$opt_ws/crates/$pkg/src"
  echo "" >"$opt_ws/crates/$pkg/src/lib.rs"
done
cat >"$opt_ws/Cargo.toml" <<'EOF'
[workspace]
resolver = "3"
members = [
    "crates/mcptun-protocol",
    "crates/mcptun-engine",
    "crates/mcptun-mcp",
    "crates/mcptun-relay",
]
EOF
cat >"$opt_ws/crates/mcptun-protocol/Cargo.toml" <<'EOF'
[package]
name = "mcptun-protocol"
version = "0.1.0"
edition = "2024"
EOF
cat >"$opt_ws/crates/mcptun-engine/Cargo.toml" <<'EOF'
[package]
name = "mcptun-engine"
version = "0.1.0"
edition = "2024"

[dependencies]
mcptun-protocol = { path = "../mcptun-protocol" }
EOF
cat >"$opt_ws/crates/mcptun-mcp/Cargo.toml" <<'EOF'
[package]
name = "mcptun-mcp"
version = "0.1.0"
edition = "2024"

[dependencies]
mcptun-protocol = { path = "../mcptun-protocol" }
EOF
cat >"$opt_ws/crates/mcptun-relay/Cargo.toml" <<'EOF'
[package]
name = "mcptun-relay"
version = "0.1.0"
edition = "2024"

[features]
leaky = ["dep:mcptun-engine"]

[dependencies]
mcptun-mcp = { path = "../mcptun-mcp" }
mcptun-protocol = { path = "../mcptun-protocol" }
mcptun-engine = { path = "../mcptun-engine", optional = true }
EOF

cargo generate-lockfile --manifest-path "$opt_ws/Cargo.toml" --offline >/dev/null 2>&1
if opt_out="$("$check_deps" --manifest-path "$opt_ws/Cargo.toml" 2>&1)"; then
  echo "FAIL [optional-dep]: expected check-deps.sh --all-features to reject optional mcptun-relay -> mcptun-engine" >&2
  exit 1
fi
if [[ "$opt_out" != *"mcptun-relay -> mcptun-engine"* ]]; then
  echo "FAIL [optional-dep]: unexpected output:" >&2
  echo "$opt_out" >&2
  exit 1
fi

echo "All check-deps regression tests passed."
