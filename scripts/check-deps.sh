#!/usr/bin/env bash
# Enforce internal workspace dependency boundaries from docs/DECISIONS.md (D01).
# Usage: ./scripts/check-deps.sh [--manifest-path <Cargo.toml>] [cargo-metadata.json]
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"

if ! command -v jq >/dev/null 2>&1; then
  echo "error: jq is required to check workspace dependencies" >&2
  exit 1
fi

manifest_path=""
meta_file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --manifest-path)
      if [[ $# -lt 2 ]]; then
        echo "error: --manifest-path requires a path" >&2
        exit 1
      fi
      manifest_path="$2"
      shift 2
      ;;
    -*)
      echo "error: unknown option '$1'" >&2
      exit 1
      ;;
    *)
      if [[ -n "$meta_file" ]]; then
        echo "error: unexpected argument '$1'" >&2
        exit 1
      fi
      meta_file="$1"
      shift
      ;;
  esac
done

tmp_meta=""
cleanup() {
  if [[ -n "$tmp_meta" && -f "$tmp_meta" ]]; then
    rm -f "$tmp_meta"
  fi
}
trap cleanup EXIT

if [[ -z "$meta_file" ]]; then
  tmp_meta="$(mktemp)"
  target_manifest="${manifest_path:-$repo_root/Cargo.toml}"
  cargo metadata --manifest-path "$target_manifest" --format-version 1 --locked --all-features >"$tmp_meta"
  meta_file="$tmp_meta"
fi

violations="$(jq -r '
  def direct_allowed: {
    "mcptun": ["mcptun-agent", "mcptun-relay", "mcptun-engine", "mcptun-mcp", "mcptun-protocol"],
    "mcptun-agent": ["mcptun-engine", "mcptun-runtime", "mcptun-protocol"],
    "mcptun-relay": ["mcptun-mcp", "mcptun-protocol"],
    "mcptun-sandbox": [],
    "mcptun-workspace": [],
    "mcptun-engine": ["mcptun-workspace", "mcptun-sandbox", "mcptun-runtime", "mcptun-protocol"],
    "mcptun-runtime": ["mcptun-protocol"],
    "mcptun-mcp": ["mcptun-protocol"],
    "mcptun-protocol": []
  };

  def expand_step($cur; $da):
    $cur | with_entries(
      .value = (
        .value + (
          [ .value | keys[] | ($da[.] // [])[] | { (.): true } ] | add // {}
        )
      )
    );

  def transitive_allowed_map($da):
    ($da | with_entries(.value = (.value | map({ (.): true }) | add // {})))
    | until(expand_step(.; $da) == .; expand_step(.; $da))
    | with_entries(.value |= keys);

  def is_prod_dep:
    ((.dep_kinds // []) | length == 0) or any(.dep_kinds[]; .kind != "dev");

  def bfs_violations($start_id; $start_name; $prod_only; $forbidden_ids; $label; $names; $nodes):
    def step_deps:
      if $prod_only then map(select(is_prod_dep)) else . end;
    {
      queue: [($nodes[$start_id].deps // [] | step_deps | map([.pkg, [$start_name, $names[.pkg]]]))[]],
      visited: { ($start_id): true },
      errors: []
    }
    | until(.queue | length == 0;
        .queue[0] as [$cur, $path]
        | .queue |= .[1:]
        | if .visited[$cur] then .
          else
            .visited[$cur] = true
            | (if $forbidden_ids[$cur] then
                 .errors += ["\($label): " + ($path | join(" -> "))]
               else . end)
            | . as $st
            | (($nodes[$cur].deps // []) | step_deps | map(.pkg) | map(select($st.visited[.] | not))) as $nexts
            | .queue += ($nexts | map([., ($path + [$names[.]])]))
          end
      )
    | .errors;

  (.packages | map({ (.id): .name }) | add) as $names
  | (.workspace_members | map({ (.): $names[.] }) | add // {}) as $ws
  | (.resolve.nodes | map({ (.id): . }) | add) as $nodes
  | ($ws | to_entries | map(select(.value == "mcptun") | { (.key): true }) | add // {}) as $app_ids
  | direct_allowed as $da
  | transitive_allowed_map($da) as $ta
  | [
      .workspace_members[] as $id
      | ($names[$id]) as $name
      | if ($da[$name] == null) or ($ta[$name] == null) then
          "unknown workspace member crate: \($name)"
        else
          (
            ($nodes[$id].deps // [])
            | map(select(is_prod_dep))
            | .[]
            | select($ws[.pkg] != null)
            | ($names[.pkg]) as $dep_name
            | select(($da[$name] | index($dep_name)) == null)
            | "direct production dependency violation: \($name) -> \($dep_name)"
          ),
          (
            ($ta[$name] | map({ (.): true }) | add // {}) as $allowed_names
            | ($ws | with_entries(select(.key != $id and ($allowed_names[.value] | not)) | .value = true)) as $forbidden_ws
            | bfs_violations($id; $name; true; $forbidden_ws; "transitive production dependency violation"; $names; $nodes)[]
          ),
          (
            if $name == "mcptun-sandbox" or $name == "mcptun-workspace" then
              ($ws | del(.[$id]) | map_values(true)) as $other_members
              | bfs_violations($id; $name; false; $other_members; "isolated crate dependency"; $names; $nodes)[]
            else empty end
          ),
          (
            if $name != "mcptun" then
              bfs_violations($id; $name; false; $app_ids; "library reverse-dependency on mcptun"; $names; $nodes)[]
            else empty end
          )
        end
    ]
  | unique[]
' "$meta_file")"

if [[ -n "$violations" ]]; then
  echo "Workspace dependency boundary violations detected:" >&2
  echo "$violations" >&2
  exit 1
fi

echo "Workspace dependency boundaries OK."
