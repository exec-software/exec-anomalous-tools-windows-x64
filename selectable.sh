#!/usr/bin/env bash
# The disk always contains both empty templates. Ask the running guest
# which one to use before offering any bytes of the selected executable.
set -euo pipefail
export LC_ALL=C
mode=${1:-}
case $mode in
    image|smoke) [[ $# == 1 ]] || exit 2 ;;
    launch)
        [[ $# == 5 ]] || exit 2
        case $3 in
            getkey) profile=getkey; limit=1 ;;
            rot13) profile=rot13; limit=32 ;;
            live) profile=rot13; limit=16; mode=live-launch ;;
            *) echo 'Expected getkey, rot13 or live.' >&2; exit 2 ;;
        esac
        text=$5
        if [[ -z $text || ${#text} -gt $limit || $text == *[![:print:]]* ]]; then
            echo "Expected 1 to $limit printable ASCII bytes." >&2
            exit 2
        fi
        [[ -d $2 && -f $4 ]] || { echo 'Expected an image directory and an executable file.' >&2; exit 2; }
        bundle=$(realpath -e -- "$2")
        file=$(realpath -e -- "$4") ;;
    *) echo 'usage: selectable.sh image|smoke | launch IMAGE_DIR getkey|rot13|live EXE TEXT' >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/../.." && pwd -P)
src=$root/tools/windows-x64
source "$src/vessel.sh"
source "$src/plan/selectable.sh"
mkdir -p "$root/build/windows-x64"
run=$(mktemp -d "$root/build/windows-x64/selectable.XXXXXXXX")
echo "Selectable evidence: $run"
sha256sum "$src"/{selectable.sh,vessel.sh,plan/{driver,package,selectable}.sh} >"$run/toolchain.txt"

if [[ $mode == image || $mode == smoke ]]; then
    seal_selectable_image
    echo "Selectable image directory: $run"
    if [[ $mode == image ]]; then exit 0; fi
else
    # Only copy known data files. Reconstruct the entire manifest locally,
    # including the unselected profile, before comparing the supplied text.
    (
        cd "$run"
        mkdir -p {getkey,rot13}/plan
        for asset in "${selectable_assets[@]}"; do
            [[ -f "$bundle/$asset" ]]
            cp -- "$bundle/$asset" "$asset"
        done
        sha256sum "${selectable_assets[@]}" >verified.sha256
        cmp verified.sha256 "$bundle/verified.sha256"
    )
fi

# Resolve local executable paths in the caller's directory. The smoke
# test also needs the other, independently verified file for cross-offers.
stage_release() (
    profile=$1
    run=$run/$profile
    source "$src/plan/driver.sh"
    acquire_release "$2"
)

if [[ $mode == smoke ]]; then
    stage_release getkey "${ANOMALOUS_GETKEY_EXE:-}"
    stage_release rot13 "${ANOMALOUS_ROT13_EXE:-}"
else
    stage_release "$profile" "$file"
fi
qemu-system-x86_64 --version >>"$run/toolchain.txt"
source_root=$root
export CARGO_TARGET_DIR="$root/build/windows-x64/host"
xtask=(cargo run --quiet --locked --package xtask --)

run_profile() (
    profile=$1
    run=$run/$profile
    cd "$run"
    source "$src/plan/driver.sh"
    plan_trace_range="0x$(symbol_address anomalous_ny_vessel_image_start)+0x2000"
    sha256sum --status -c "$profile.sha256"
    if [[ $mode != smoke ]]; then
        if [[ $profile == getkey ]]; then
            input=$(printf '%d' "'$text")
            expected=$((input | 32))
        else
            expected=$(expected_output "$text")
        fi
        boot_selected_peer "$text" "$expected" 96M tcg
        exit 0
    fi

    if [[ $profile == getkey ]]; then
        other=rot13
        expected=97
        boot_selected_peer A 97 96M tcg
        boot_selected_peer Z 122 320M tcg
        for sample in version id; do
            boot_selected_peer A 97 96M tcg ny_plan_selection_invalid getkey.exe "ny_plan_selection_invalid_$sample"
        done
        boot_selected_peer A 97 96M tcg ny_plan_selection_failed
    else
        other=getkey
        expected=N
        boot_selected_peer A N 96M tcg
        text=0123456789ABCDefZYXWVUTSRQPONMLK
        boot_selected_peer "$text" "$(expected_output "$text")" 320M tcg
        mode=live-smoke boot_selected_peer 'Hello, ' 'Uryyb, ' 96M tcg <<<'Ny!'
        printf 'Uryyb, Al!' | cmp - "stdout-tcg-96M-live-$(hex_text 'Hello, ').bin"
        mode=live-smoke boot_selected_peer AB NO 320M tcg </dev/null
    fi
    # A valid file of the same length cannot switch a chosen profile.
    (cd "../$other" && sha256sum --status -c "$other.sha256")
    boot_selected_peer A "$expected" 96M tcg ny_plan_declined "../$other/$other.exe" ny_plan_declined_swap
    verify_plan_refusals boot_selected_peer
    sha256sum --status -c "$profile.sha256"
)

if [[ $mode == smoke ]]; then
    run_profile getkey
    run_profile rot13
else
    run_profile "$profile"
fi
(cd "$run" && sha256sum --status -c verified.sha256)
