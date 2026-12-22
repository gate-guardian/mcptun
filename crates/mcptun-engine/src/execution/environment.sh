# Executed by bash -e inside the selected execution boundary.
if [[ ! -w $HOME/.cache && ! -w $HOME ]]; then
    export XDG_CACHE_HOME=/tmp
fi
cwd=$PWD
cd -- "$1"
provider=$2
session=$3
shift 3

# Keep hook output off the resident shell's completion pipe and protect its input.
if [[ $session == session ]]; then
    exec 3>&2 2>&1 4<&0 </dev/null
fi

# Linked checkouts can have a Git admin directory outside the mounted view.
flake=.
if [[ -f .git ]] && ! git rev-parse --git-dir >/dev/null 2>&1; then
    flake=path:.
fi

if [[ $provider == direnv ]]; then
    # Scope automatic trust to this launch. Leave the user's allow/deny records alone.
    exports=$(
        set -e
        state=$(mktemp -d)
        trap 'rm -rf -- "$state"' EXIT
        export XDG_DATA_HOME=$state DIRENV_CONFIG=$state/config DIRENV_LOG_FORMAT=
        mkdir "$DIRENV_CONFIG"
        printf '[global]\nstrict_env = true\n' > "$DIRENV_CONFIG/direnv.toml"
        if [[ $flake == path:. && -f flake.nix ]]; then
            cat > "$DIRENV_CONFIG/direnvrc" <<'EOF'
eval "$(declare -f use_flake | sed '1s/use_flake/use_original_flake/')"
use_flake() {
    if [[ $# == 0 ]]; then set -- path:.; fi
    use_original_flake "$@"
}
EOF
        fi
        direnv allow .envrc
        direnv export bash
    )
    set -- "$cwd" "$session" "$@"
    eval "$exports"
    cd -- "$1"
    if [[ $2 == session ]]; then
        exec 2>&3 3>&- 0<&4 4<&-
    fi
    shift 2
    exec -- "$@"
fi

exec nix --extra-experimental-features 'nix-command flakes' develop "$flake" -c bash -ec '
    cd -- "$1"
    if [[ $2 == session ]]; then
        exec 2>&3 3>&- 0<&4 4<&-
    fi
    shift 2
    exec -- "$@"
' mcptun "$cwd" "$session" "$@"
