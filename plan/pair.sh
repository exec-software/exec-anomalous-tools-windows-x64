# Two selections share the same disk, QEMU process, UART and raw transcript.
# Wait for retirement, a fresh prompt, selection and readiness before
# offering the second executable.
source "$src/plan/pair_trace.sh"

send_next_selection() {
    case $visit_label in
        ny_plan_selection_invalid_single) printf 'NYS1\x02' ;;
        ny_plan_selection_invalid_pair) printf 'NYP1\x02' ;;
        ny_plan_selection_invalid_version) printf 'NYN2\x02' ;;
        ny_plan_selection_invalid_id) printf 'NYN1\x03' ;;
        ny_plan_selection_failed) printf 'NYN1' ;;
        *) send_selection "$visit_label" NYN1 ;;
    esac
}

# All delivery and continuation state is local to this exchange, including
# when the same application runs twice.
exchange_pair_member() {
    local index=$1 protocol=$2 refusal=$3
    local profile=${profiles[index]} key=${keys[index]} live=0 second= sent=0 deliveries=1
    local expected application=$profile/$profile.exe pin image_command
    source "$src/plan/package.sh"
    if [[ $profile == rot13 ]]; then
        expected=$(expected_output "$key")
        if [[ ${modes[index]} == live ]]; then
            live=1
        else
            deliveries=$(( (${#key} + 15) / 16 ))
        fi
    else
        expected=$(( $(printf '%d' "'$key") | 32 ))
    fi
    if [[ $protocol == NYN1 ]]; then
        case $refusal in
            ny_plan_declined) application=getkey/getkey.exe ;;
            ny_plan_digest_mismatch) application=$refusal.bin ;;
        esac
        send_next_selection >&"$in"
        selection=sent
    fi
    exchange_peer "$protocol"
    continuations[index]=$second
    counts[index]=$deliveries
    outputs[index]=$expected
    if [[ -z $refusal && $sent != $((2 + live)) ]]; then
        echo "Incomplete exchange for $profile in $visit_label" >&2
        exit 1
    fi
}

# A refusal must match a verified good session byte-for-byte through its
# final permitted action, then stop immediately.
verify_pair_refusal() {
    local reference=tcg-96M-key-filter stop=ready occurrence=2
    case $refusal in
        ny_vessel_peer_input_not_printable)
            reference=tcg-96M-live-eof
            stop=released
            occurrence=1 ;;
        ny_plan_selection_early) stop=released; occurrence=1 ;;
        ny_plan_selection_*) stop=next; occurrence=1 ;;
    esac
    {
        awk -v event="\"event\":\"kernel.ny_vessel.$stop\"" -v count="$occurrence" '
            { print }
            index($0, event) && ++seen == count { exit }
            END { if (seen != count) exit 1 }
        ' "serial-$reference.log"
        printf '{"schema":1,"event":"kernel.ny_vessel.failed","level":"fatal","reason":"%s"}\r\n' "$refusal"
    } | cmp - "$serial"
    printf 'Guest refused %s (%s)\n' "$refusal" "$visit_label" | tee -a refusals.txt
}

# Render only after the verifier has checked the whole original transcript.
report_pair_member() (
    local index=$1 profile=${profiles[$1]} expected=${outputs[$1]} input
    local part=launch-$visit_label-$((index + 1)).log
    if (( index == 0 )); then
        sed '/"event":"kernel.ny_vessel.next"/q' "$serial" >"$part"
    else
        sed -n '/"event":"kernel.ny_vessel.next"/,$p' "$serial" >"$part"
    fi
    grep -Fq "\"image_bytes\":$(stat -c %s "$profile/vessel_rx.bin")," "$part"
    if [[ $profile == getkey ]]; then input=$(printf '%d' "'${keys[index]}"); fi
    serial=$part
    visit_label=$visit_label-$((index + 1))
    report_peer
)

boot_pair() (
    local modes=("$1" "$3") keys=("$2" "$4") memory=$5 accel=$6 visit_label=$7 refusal=${8:-}
    local trace=execution-$visit_label.log serial=serial-$visit_label.log image=ny-vessel-test.img
    local profiles=("${1/live/rot13}" "${3/live/rot13}") continuations=('' '') counts=(0 0) outputs=()
    local first_failure= second_failure=$refusal rc=0 selection=pending input_error=0
    local pid in out plan_trace_range profile=getkey pin image_command
    local next_prompt='{"schema":1,"event":"kernel.ny_vessel.next","level":"info","protocol":"NYN1","launch":2}'
    cd "$run"
    source "$src/plan/driver.sh"
    for profile in getkey rot13; do
        (cd "$profile" && sha256sum --status -c "$profile.sha256")
    done
    if [[ $accel == tcg ]]; then
        plan_trace_range="0x$(cd getkey && symbol_address anomalous_ny_vessel_image_start)+0x2000"
    fi
    case $refusal in
        ny_plan_selection_early|ny_vessel_peer_input_not_printable)
            first_failure=$refusal
            second_failure= ;;
    esac
    start_peer_guest
    exchange_pair_member 0 NYP1 "$first_failure"
    if [[ -z $first_failure ]]; then
        [[ $selection == next ]] || { echo "Missing handoff in $run/$serial" >&2; exit 1; }
        if (( input_error )); then exit 2; fi
        exchange_pair_member 1 NYN1 "$second_failure"
    elif [[ $selection == next ]]; then
        echo 'Unexpected handoff after failed first launch' >&2
        exit 1
    fi
    wait "$pid" || rc=$?
    trap - EXIT
    if [[ -n $refusal ]]; then
        [[ $rc == 35 ]] || { echo "Expected refusal for $visit_label, got $rc" >&2; exit 1; }
        verify_pair_refusal
    else
        [[ $rc == 33 ]] || { echo "QEMU failed for $visit_label with status $rc" >&2; exit 1; }
        (cd "$source_root" && "${xtask[@]}" verify-ny-pair-transcript "$run/$serial" \
            "$1" "$2" "${continuations[0]}" "$3" "$4" "${continuations[1]}")
    fi
    if [[ $accel == tcg ]]; then
        verify_pair_visits "$trace" "$visit_label" "${profiles[0]}" "${counts[0]}" \
            "${profiles[1]}" "${counts[1]}" "$refusal" >/dev/null
    fi
    if [[ -z $refusal ]]; then
        if (( input_error )); then exit 2; fi
        report_pair_member 0
        report_pair_member 1
    fi
)

smoke_pairs() (
    local sample reason profile=getkey pin image_command
    cd "$run"
    source "$src/plan/package.sh"
    check_block_retries
    boot_pair getkey A rot13 'Hello, Ny!' 96M tcg tcg-96M-key-filter
    boot_pair rot13 0123456789ABCDefZYXWVUTSRQPONMLK getkey Z 320M tcg tcg-320M-filter-key
    boot_pair getkey A getkey Z 96M tcg tcg-96M-key-key
    boot_pair live AB getkey B 96M tcg tcg-96M-live-eof </dev/null
    boot_pair live 'Hello, ' live 'Reset' 320M tcg tcg-320M-live-live <<<$'Ny!\nAgain'
    printf 'Uryyb, Al!' | cmp - stdout-tcg-320M-live-live-1.bin
    printf 'ErfrgNtnva' | cmp - stdout-tcg-320M-live-live-2.bin

    # A bad live response or queued selector before the first release
    # must prevent the handoff, even when the application itself exited.
    reason=ny_vessel_peer_input_not_printable
    boot_pair live AB getkey B 96M tcg "$reason" "$reason"
    for sample in single pair version id; do
        boot_pair getkey A rot13 'Hello, Ny!' 96M tcg "ny_plan_selection_invalid_$sample" ny_plan_selection_invalid
    done
    cp rot13/rot13.exe ny_plan_digest_mismatch.bin
    printf '\0' | dd of=ny_plan_digest_mismatch.bin bs=1 seek=1024 conv=notrunc status=none
    for reason in ny_plan_selection_early ny_plan_selection_failed ny_plan_declined \
                  ny_plan_trailer_invalid ny_plan_digest_mismatch; do
        boot_pair getkey A rot13 'Hello, Ny!' 96M tcg "$reason" "$reason"
    done
)
