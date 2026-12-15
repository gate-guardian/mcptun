#!/usr/bin/env bash
set -euo pipefail

MAX_TARGET_MB="${MAX_TARGET_MB:-1024}"
DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

if [[ ! -d target ]]; then
  echo "target/: not present (0 MiB)"
  exit 0
fi

size_mb() {
  du -sm target | awk '{print $1}'
}

BEFORE_MB="$(size_mb)"
if (( BEFORE_MB <= MAX_TARGET_MB )); then
  echo "target/: ${BEFORE_MB} MiB (limit ${MAX_TARGET_MB} MiB) - OK"
  exit 0
fi

echo "target/: ${BEFORE_MB} MiB exceeds limit (${MAX_TARGET_MB} MiB)"

if (( DRY_RUN == 1 )); then
  echo "[dry-run] would prune target/*/incremental and oldest files in target/*/deps & target/*/build until <= ${MAX_TARGET_MB} MiB"
  exit 0
fi

if command -v cargo-sweep >/dev/null 2>&1; then
  cargo sweep --maxsize "$MAX_TARGET_MB" >/dev/null 2>&1 || true
fi

if (( "$(size_mb)" > MAX_TARGET_MB )); then
  rm -rf target/*/incremental 2>/dev/null || true
fi

if (( "$(size_mb)" > MAX_TARGET_MB )); then
  # Prune oldest intermediate files in deps/build while preserving top-level binaries
  while IFS= read -r victim; do
    [[ -n "$victim" ]] || continue
    rm -f "$victim" 2>/dev/null || true
    if (( "$(size_mb)" <= MAX_TARGET_MB )); then
      break
    fi
  done < <(find target -mindepth 3 -maxdepth 4 -type f \( -path 'target/*/deps/*' -o -path 'target/*/build/*' \) -printf '%T@ %p\n' 2>/dev/null | sort -n | awk '{$1=""; sub(/^ /, ""); print}')
fi

if (( "$(size_mb)" > MAX_TARGET_MB )) && [[ -d target/debug ]]; then
  rm -rf target/debug
fi

AFTER_MB="$(size_mb)"
echo "target/: trimmed from ${BEFORE_MB} MiB -> ${AFTER_MB} MiB (limit ${MAX_TARGET_MB} MiB)"
