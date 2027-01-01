#!/usr/bin/env bash
# The disk always contains both empty templates. Ask the running guest
# which one to use before offering any bytes of the selected executable.
set -euo pipefail
export LC_ALL=C
root=$(cd "$(dirname "$0")/../.." && pwd -P)
src=$(cd "$(dirname "$0")" && pwd -P)
source "$src/plan/pair.sh"

validate_input() {
    local limit
    case $1 in
        getkey) limit=1 ;;
        rot13) limit=32 ;;
        live) limit=16 ;;
        stream)
            if [[ ${3:-} != stream-relaunch ]]; then
                echo 'Use stream only for the second program after stream EOF.' >&2
                exit 2
            fi
            limit=16 ;;
        *)
            if [[ ${3:-} == stream-relaunch ]]; then
                echo 'Expected getkey, rot13, live or stream.' >&2
            else
                echo 'Expected getkey, rot13 or live.' >&2
            fi
            exit 2 ;;
    esac
    if [[ -z $2 || ${#2} -gt $limit || $2 == *[![:print:]]* ]]; then
        if [[ $limit == 1 ]]; then
            echo "Expected one printable ASCII byte." >&2
        else
            echo "Expected 1 to $limit printable ASCII bytes." >&2
        fi
        exit 2
    fi
}

mode=${1:-}
case $mode in
    image|smoke|pair-smoke|recover-smoke|failover-smoke|write-failure-smoke|short-write-smoke|short-continue-smoke|stream-smoke|stream-relaunch-smoke) [[ $# == 1 ]] || exit 2 ;;
    pair|recover|failover|write-failure|short-write|short-continue|stream-relaunch)
        case $mode in
            pair)
                [[ $# == 8 ]] || exit 2
                validate_input "$5" "$6"
                validate_input "$7" "$8" ;;
            write-failure)
                [[ $# == 8 ]] || exit 2
                validate_write_reply "$5" "$6"
                validate_input "$7" "$8" ;;
            short-write)
                [[ $# == 9 ]] || exit 2
                validate_write_reply "$5" "$6" "$7"
                validate_input "$8" "$9" ;;
            short-continue)
                [[ $# == 10 ]] || exit 2
                validate_write_reply "$5" "$6" "$7" "$8"
                validate_input "$9" "${10}" ;;
            stream-relaunch|failover|recover)
                [[ $# == 7 ]] || exit 2
                if [[ $mode == failover || $mode == stream-relaunch ]]; then
                    validate_input live "$5"
                else
                    [[ $5 == getkey || $5 == rot13 ]] || exit 2
                fi
                validate_input "$6" "$7" "$mode" ;;
        esac
        [[ -d $2 && -f $3 && -f $4 ]] || { echo 'Expected an image directory and both executable files.' >&2; exit 2; }
        bundle=$(realpath -e -- "$2")
        key_file=$(realpath -e -- "$3")
        filter_file=$(realpath -e -- "$4") ;;
    stream)
        [[ $# == 4 ]] || exit 2
        validate_input live "$4"
        [[ -d $2 && -f $3 ]] || { echo 'Expected an image directory and ROT13 executable.' >&2; exit 2; }
        bundle=$(realpath -e -- "$2")
        file=$(realpath -e -- "$3")
        profile=rot13 ;;
    launch)
        [[ $# == 5 ]] || exit 2
        validate_input "$3" "$5"
        profile=$3
        text=$5
        if [[ $profile == live ]]; then profile=rot13; mode=live-launch; fi
        [[ -d $2 && -f $4 ]] || { echo 'Expected an image directory and an executable file.' >&2; exit 2; }
        bundle=$(realpath -e -- "$2")
        file=$(realpath -e -- "$4") ;;
    *) echo 'usage: selectable.sh image|smoke|pair-smoke|recover-smoke|failover-smoke|write-failure-smoke|short-write-smoke|short-continue-smoke|stream-smoke|stream-relaunch-smoke | stream IMAGE_DIR ROT13_EXE FIRST | stream-relaunch IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST MODE TEXT | launch IMAGE_DIR getkey|rot13|live EXE TEXT | pair IMAGE_DIR GETKEY_EXE ROT13_EXE MODE1 TEXT1 MODE2 TEXT2 | recover IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST_PROFILE MODE TEXT | failover IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST_TEXT MODE TEXT | write-failure IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST_TEXT REPLY MODE TEXT | short-write IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST_TEXT REPLY COUNT MODE TEXT | short-continue IMAGE_DIR GETKEY_EXE ROT13_EXE FIRST_TEXT REPLY COUNT NEXT MODE TEXT' >&2; exit 2 ;;
esac

source "$src/vessel.sh"
source "$src/plan/selectable.sh"
mkdir -p "$root/build/windows-x64"
run=$(mktemp -d "$root/build/windows-x64/selectable.XXXXXXXX")
echo "Selectable evidence: $run"
sha256sum "$src"/{selectable.sh,vessel.sh,plan/{driver,package,selectable,stream,pair,pair_trace,recovery,recovery_trace}.sh} >"$run/toolchain.txt"

if [[ $mode == image || $mode == smoke || $mode == *-smoke ]]; then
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

if [[ $mode == pair || $mode == recover || $mode == failover || $mode == write-failure ||
      $mode == short-write || $mode == short-continue || $mode == stream-relaunch ]]; then
    stage_release getkey "$key_file"
    stage_release rot13 "$filter_file"
elif [[ $mode == stream-smoke ]]; then
    stage_release rot13 "${ANOMALOUS_ROT13_EXE:-}"
elif [[ $mode == smoke || $mode == *-smoke ]]; then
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

if [[ $mode == stream || $mode == stream-smoke ||
      $mode == stream-relaunch || $mode == stream-relaunch-smoke ]]; then
    source "$src/plan/stream.sh"
    case $mode in
        stream) boot_stream "$4" 96M tcg stream ;;
        stream-smoke) smoke_stream ;;
        stream-relaunch) boot_stream_relaunch "$5" "$6" "$7" 96M tcg stream-relaunch ;;
        stream-relaunch-smoke) smoke_stream_relaunch ;;
    esac
elif [[ $mode == recover || $mode == recover-smoke ]]; then
    source "$src/plan/recovery.sh"
    if [[ $mode == recover ]]; then
        boot_recovery "$5" ny_plan_declined "$6" "$7" 96M tcg recover
    else
        smoke_recovery
    fi
elif [[ $mode == pair || $mode == pair-smoke || $mode == failover || $mode == failover-smoke ||
        $mode == write-failure || $mode == write-failure-smoke ||
        $mode == short-write || $mode == short-write-smoke ||
        $mode == short-continue || $mode == short-continue-smoke ]]; then
    case $mode in
        pair) boot_pair "$5" "$6" "$7" "$8" 96M tcg pair ;;
        pair-smoke) smoke_pairs ;;
        failover) boot_failover "$5" "$6" "$7" 96M tcg failover ;;
        failover-smoke) smoke_failover ;;
        write-failure) boot_write_failure "$5" "$6" "$7" "$8" 96M tcg write-failure ;;
        write-failure-smoke) smoke_write_failure ;;
        short-write) boot_short_write "$5" "$6" "$7" "$8" "$9" 96M tcg short-write ;;
        short-write-smoke) smoke_short_write ;;
        short-continue) boot_short_continue "$5" "$6" "$7" "$8" "$9" "${10}" 96M tcg short-continue ;;
        short-continue-smoke) smoke_short_continue ;;
    esac
elif [[ $mode == smoke ]]; then
    run_profile getkey
    run_profile rot13
else
    run_profile "$profile"
fi
(cd "$run" && sha256sum --status -c verified.sha256)
