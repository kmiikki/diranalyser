#!/usr/bin/env bash
# Standalone Diranalyser Environment frontend for Micromamba.
set -uo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
spec=$here/environment.yml
optional=$(sed -n 's/^# Optional packages: //p' "$spec")
store=${DIRANALYSER_MAMBA_HOME:-${XDG_DATA_HOME:-$HOME/.local/share}/diranalyser-mamba}
manager=${MAMBA_EXE:-}
root=${MAMBA_ROOT_PREFIX:-}
action=${1:-managed}
if (( $# )); then shift; fi
while (( $# )); do
    case $1 in
        --root) root=${2:?Missing root}; shift 2 ;;
        --micromamba) manager=${2:?Missing executable}; shift 2 ;;
        *) echo "Usage: bash install.sh [managed|install|update|remove|info|doctor|validate] [--root PATH] [--micromamba PATH]"; exit 2 ;;
    esac
done

fail() { printf '%s\n' "$*" >&2; return 1; }
confirm() {
    local answer
    read -r -p "$1 [y/N] " answer && [[ ${answer,,} == y ]]
}

store=$(realpath -m -- "$store") || exit 1
owned=$store/micromamba
owner=$store/root-prefix
asset=micromamba-linux-64
case $(uname -m) in
    x86_64) ;;
    aarch64|arm64) asset=micromamba-linux-aarch64 ;;
    *) asset=unsupported ;;
esac
read -r version < "$here/micromamba-assets.txt"
digest=$(awk -v asset="$asset" '$1 == asset {print $2}' "$here/micromamba-assets.txt")

verified() {
    [[ -n $digest && -f $1 && ! -L $1 ]] &&
        [[ $(sha256sum -- "$1" | cut -d ' ' -f1) == "$digest" ]]
}

if [[ -z $manager ]]; then
    manager=$(type -P micromamba || :)
fi
if [[ -z $manager && $action == managed && -x $owned ]] && verified "$owned"; then
    manager=$owned
fi
if [[ -n $manager ]]; then
    manager=$(command -v -- "$manager") && "$manager" --version >/dev/null ||
        { fail "Micromamba could not be run."; exit 1; }
fi
if [[ -z $root && $manager == "$owned" && -f $owner ]]; then
    read -r root < "$owner"
fi
if [[ -z $root && -n $manager ]]; then
    root=$("$manager" info --base) || exit 1
fi
root=$(realpath -m -- "${root:-$store/root}") || exit 1

bootstrap() {
    [[ -n $manager ]] && return 0
    [[ -n $digest && ! -e $owned && ! -L $owned ]] ||
        { fail "No verified bootstrap for this platform or the destination already exists."; return 1; }
    confirm "Download checked Micromamba $version into $store?" || return 1
    mkdir -p -m 700 -- "$store" || return 1
    (
        file=$(mktemp "$store/.micromamba.XXXXXXXX") || exit 1
        trap 'rm -f -- "$file"' EXIT
        curl --fail --location --proto '=https' --proto-redir '=https' \
            "https://github.com/mamba-org/micromamba-releases/releases/download/$version/$asset" \
            --output "$file" &&
        verified "$file" && chmod 700 -- "$file" &&
        { [[ -f $owner && ! -L $owner && $(<"$owner") == "$root" ]] ||
            (set -o noclobber; printf '%s\n' "$root" > "$owner"); } &&
        ln -- "$file" "$owned"
    ) || { fail "Micromamba download, SHA-256 verification or installation failed."; return 1; }
    manager=$owned
}

target() {
    [[ -n $manager ]] || { fail "Micromamba is required. Use Managed or supply --micromamba."; return 1; }
    [[ $root != / && ! -L $root/envs && ! -L $prefix && ! -L $pending &&
        ! -L $prefix/conda-meta && ! -L $prefix/conda-meta/history ]] ||
        { fail "The selected root or environment redirects to another location."; return 1; }
    if [[ -d $prefix ]] && mountpoint -q -- "$prefix"; then
        fail "The environment is a mount point."
        return 1
    fi
    if [[ $manager == "$owned" && -f $owner && $(<"$owner") != "$root" ]]; then
        fail "Use this managed executable with its recorded root."
        return 1
    fi
}

run_mamba() {
    "$manager" "$@" --root-prefix "$root" --prefix "$prefix"
}

validate() {
    target && "$manager" run --root-prefix "$root" --prefix "$prefix" python -B "$here/validate.py"
}

change_environment() (
    local operation=$1
    shift
    target || return 1
    if [[ $operation == remove && ! -d $root/envs ]]; then
        echo "Diranalyser environment is already absent."
        return 0
    fi
    mkdir -p -- "$root/envs" || return 1
    [[ -w $root/envs ]] || { fail "The environment directory is not writable."; return 1; }
    exec 9< "$root/envs" || return 1
    flock -n 9 || { fail "Another installer is using this Micromamba root."; return 1; }
    target || return 1
    if [[ $operation == remove ]]; then
        if [[ ! -e $prefix && ! -f $pending ]]; then
            echo "Diranalyser environment is already absent."
            return 0
        fi
        [[ -s $prefix/conda-meta/history || -f $pending && $(<"$pending") == "$prefix" ]] ||
            { fail "Unknown directory. Ownership of an incomplete installation could not be established."; return 1; }
        confirm "Remove $prefix? Move any personal files out of this environment first." || return 1
        if [[ -s $prefix/conda-meta/history ]]; then
            run_mamba env remove --yes || return 1
        elif [[ -d $prefix ]]; then
            rm -rf --one-file-system -- "$prefix" || return 1
        fi
        if [[ -e $prefix ]]; then
            fail "Some files remain in $prefix. Review their contents before removing them."
            return 1
        fi
        rm -f -- "$pending"
        return
    fi
    [[ ! -e $pending ]] || { fail "Interrupted first install. Choose Remove, then Install."; return 1; }
    printf 'Target: %s\n' "$prefix"
    if [[ -s $prefix/conda-meta/history && $operation != install ]]; then
        run_mamba env update --file "$spec" || return
    elif [[ ! -e $prefix && $operation != update ]]; then
        (set -o noclobber; printf '%s\n' "$prefix" > "$pending") || return
        run_mamba create --file "$spec" || return
        [[ -s $prefix/conda-meta/history ]] || { fail "Creation did not complete. Review or remove the pending installation."; return 1; }
        rm -f -- "$pending"
    else
        fail "Install requires a new prefix. Use Update for an existing Diranalyser environment."
        return 1
    fi
    if (( $# )); then
        run_mamba install --override-channels -c conda-forge "$@"
    fi
)

remove_mamba() {
    [[ -f $owner && ! -L $owner && $(<"$owner") == "$root" ]] && verified "$owned" ||
        { fail "No verified Diranalyser-managed Micromamba owns the selected root."; return 1; }
    if [[ -L $root/envs || -e $root/conda-meta/history ]] ||
        [[ -d $root/envs && -n $(find "$root/envs" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
        fail "The root is still in use. Remove its environments before removing this executable."
        return 1
    fi
    confirm "Remove the managed executable $owned?" || return 1
    rm -- "$owned" "$owner" || return 1
    [[ $manager != "$owned" ]] || manager=
    echo "The Micromamba root and its package cache remain available."
}

info() {
    printf 'Micromamba: %s\nRoot: %s\nEnvironment: %s\nPackages: %s\n' "${manager:-unavailable}" "$root" "$prefix" "$spec"
    if [[ -e $pending ]]; then echo "An initial installation is pending recovery."; fi
}

prefix=$root/envs/diranalyser
pending=$root/envs/.diranalyser-installing
case $action in
    install|update|remove) change_environment "$action" ;;
    doctor|validate) validate ;;
    info) info ;;
    managed)
        info
        while true; do
            printf '\nDiranalyser Environment\n1  Install/update\nO  Add optional packages and install/update\n2  Remove environment\n3  Remove managed Micromamba\nI  Info\nD  Diagnostics\nV  Validation\nC  Package definition\nQ  Quit\n'
            read -r -p "Select: " option || break
            case ${option^^} in
                1) bootstrap && change_environment auto ;;
                O)
                    read -r -a packages -p "Optional packages ($optional): "
                    valid=true
                    for package in "${packages[@]}"; do
                        [[ " $optional " == *" $package "* ]] || valid=false
                    done
                    if $valid && (( ${#packages[@]} )); then
                        bootstrap && change_environment auto "${packages[@]}"
                    else
                        fail "Choose one or more of the listed packages."
                    fi ;;
                2) change_environment remove ;;
                3) remove_mamba ;;
                I) info ;;
                D) info; if target; then "$manager" info --root-prefix "$root" --envs; fi ;;
                V) validate ;;
                C) printf '%s\n' "$spec" ;;
                Q) break ;;
            esac
        done ;;
    *) fail "Unknown action: $action"; exit 2 ;;
esac
