# One supervised retry after a complete executable was refused. A valid
# first offer runs immediately. No path sends a third selection.
source "$src/plan/recovery_trace.sh"

# Before sending any more bytes require the original frame baseline and
# a complete rollback. The offline verifier also checks the whole boot.
require_recovery_record() {
    local frames expected_record
    frames=$(sed -n '/"event":"kernel.memory.ready"/s/.*"free_frames":\([0-9]*\).*/\1/p' "$serial")
    [[ $frames =~ ^[1-9][0-9]*$ ]]
    expected_record='{"schema":1,"event":"kernel.ny_vessel.image.refused","level":"info","reason":"'"$first_reason"'","input_bytes":9864,"planner_exits":1,"planner_released":true,"source_released":true,"free_frames":'"$frames"',"initial_free_frames":'"$frames"',"data_owned_frames":0,"table_owned_frames":0,"active_leases":0,"bound_leases":0,"application_started":false}'
    if [[ $1 != "$expected_record" ]]; then
        echo "Unexpected image refusal or incomplete rollback in $run/$serial" >&2
        exit 1
    fi
}

# Both original releases stay pinned. Use the other file for a profile
# mismatch, or alter a private copy for the policy and identity tests.
recovery_application() {
    local reason=$1 original=$profile/$profile.exe lookup=1632 table
    application=$original
    case $reason in
        ny_plan_declined)
            if [[ $profile == getkey ]]; then application=rot13/rot13.exe
            else application=getkey/getkey.exe; fi ;;
        ny_plan_digest_mismatch|ny_plan_policy_mismatch)
            application=$profile/plan/$reason.bin
            cp "$original" "$application"
            if [[ $reason == ny_plan_digest_mismatch ]]; then
                printf '\0' | dd of="$application" bs=1 seek=1024 conv=notrunc status=none
            else
                # The planner resolves the names in the changed order, but
                # the kernel expects the original seven placement transfers.
                if [[ $profile == rot13 ]]; then lookup=1648; fi
                for table in 1536 "$lookup"; do
                    {
                        dd if="$original" bs=1 skip=$((table+8)) count=8 status=none
                        dd if="$original" bs=1 skip="$table" count=8 status=none
                    } | dd of="$application" bs=1 seek="$table" conv=notrunc status=none
                done
            fi ;;
    esac
}

# All fatal cases use the first successful key-to-filter exchange as a
# reference. No record may follow the exact terminal failure.
verify_recovery_refusal() {
    local stop=ready occurrence=2
    if [[ -z $first_reason ]]; then
        occurrence=1
    elif [[ $terminal == ny_plan_selection_early ]]; then
        stop=image.refused
        occurrence=1
    elif [[ $terminal == ny_plan_selection_invalid ]]; then
        stop=retry
        occurrence=1
    fi
    {
        awk -v event="\"event\":\"kernel.ny_vessel.$stop\"" -v count="$occurrence" '
            { print }
            index($0, event) && ++seen == count { exit }
            END { if (seen != count) exit 1 }
        ' serial-tcg-96M-key-filter.log
        printf '{"schema":1,"event":"kernel.ny_vessel.failed","level":"fatal","reason":"%s"}\r\n' "$terminal"
    } | cmp - "$serial"
    printf 'Guest refused %s (%s)\n' "$terminal" "$visit_label" | tee -a refusals.txt
}

boot_recovery() (
    local first=$1 first_reason=$2 mode=$3 key=$4 memory=$5 accel=$6 visit_label=$7 terminal=${8:-}
    local trace=execution-$visit_label.log serial=serial-$visit_label.log image=ny-vessel-test.img
    local profile=$first pin image_command next=${mode/live/rot13} application refusal=$first_reason
    local pid in out rc=0 selection=pending sent=0 live=0 second= input_error=0 deliveries=1
    local expected input plan_trace_range
    local retry_prompt='{"schema":1,"event":"kernel.ny_vessel.retry","level":"info","protocol":"NYN1","attempt":2}'
    cd "$run"
    source "$src/plan/driver.sh"
    (cd getkey && sha256sum --status -c getkey.sha256)
    (cd rot13 && sha256sum --status -c rot13.sha256)
    if [[ $accel == tcg ]]; then
        plan_trace_range="0x$(cd getkey && symbol_address anomalous_ny_vessel_image_start)+0x2000"
    fi
    if [[ $mode == getkey ]]; then
        input=$(printf '%d' "'$key")
        expected=$((input | 32))
    else
        expected=$(expected_output "$key")
        if [[ $mode == live ]]; then live=1; else deliveries=$(( (${#key} + 15) / 16 )); fi
    fi

    recovery_application "$first_reason"
    if [[ -z $first_reason || $terminal == ny_plan_selection_early ]]; then refusal=$terminal; fi
    start_peer_guest
    exchange_peer NYR1
    if [[ -n $first_reason && $terminal != ny_plan_selection_early ]]; then
        [[ $selection == retry ]] || { echo "Missing recovery prompt in $run/$serial" >&2; exit 1; }
        profile=$next
        source "$src/plan/package.sh"
        refusal=$terminal
        recovery_application "$terminal"
        case $visit_label in
            ny_plan_selection_invalid_phase) printf 'NYR1\x02' >&"$in" ;;
            ny_plan_selection_invalid_id) printf 'NYN1\x03' >&"$in" ;;
            *) send_selection "$visit_label" NYN1 >&"$in" ;;
        esac
        selection=sent
        sent=0
        exchange_peer NYN1
    elif [[ $selection == retry ]]; then
        echo "Unexpected retry prompt in $run/$serial" >&2
        exit 1
    fi
    wait "$pid" || rc=$?
    trap - EXIT
    if [[ -n $terminal ]]; then
        [[ $rc == 35 ]] || { echo "Expected refusal for $visit_label, got $rc" >&2; exit 1; }
        verify_recovery_refusal
        deliveries=0
    else
        if (( rc != 33 || sent != 2 + live )); then
            echo "Recovery failed for $visit_label with status $rc. See $run/$serial" >&2
            exit 1
        fi
        if [[ -n $first_reason ]]; then
            (cd "$source_root" && "${xtask[@]}" verify-ny-recovery-transcript "$run/$serial" \
                "$first" "$first_reason" "$mode" "$key" "$second")
        else
            # A valid GetKey in the opening slot uses the original lifecycle.
            (cd "$source_root" && "${xtask[@]}" verify-ny-selected-sectioned-peer-transcript \
                "$run/$serial" "$input" "$expected")
        fi
    fi
    if [[ $accel == tcg ]]; then
        verify_recovery_visits "$trace" "$visit_label" "$first" "$first_reason" \
            "$next" "$deliveries" "$terminal" >/dev/null
    fi
    if [[ -z $terminal ]]; then
        if (( input_error )); then exit 2; fi
        if [[ -n $first_reason ]]; then
            printf 'Guest refused the first %s offer (%s) and released it before retrying %s.\n' \
                "$first" "$first_reason" "$profile"
        fi
        report_peer
    fi
)

smoke_recovery() (
    local reason terminal
    cd "$run"
    boot_recovery getkey ny_plan_declined rot13 'Hello, Ny!' 96M tcg tcg-96M-key-filter
    boot_recovery rot13 ny_plan_declined getkey Z 320M tcg tcg-320M-filter-key
    boot_recovery getkey ny_plan_policy_mismatch getkey A 96M tcg tcg-96M-key-key
    boot_recovery rot13 ny_plan_digest_mismatch rot13 0123456789ABCDefZYXWVUTSRQPONMLK 320M tcg tcg-320M-filter-filter
    boot_recovery rot13 ny_plan_policy_mismatch live AB 96M tcg tcg-96M-live-eof </dev/null
    boot_recovery getkey ny_plan_digest_mismatch live 'Hello, ' 320M tcg tcg-320M-live <<<'Ny!'
    printf 'NO' | cmp - stdout-tcg-96M-live-eof.bin
    printf 'Uryyb, Al!' | cmp - stdout-tcg-320M-live.bin
    boot_recovery getkey '' getkey A 96M tcg tcg-96M-valid-first

    boot_recovery getkey '' rot13 'Hello, Ny!' 96M tcg ny_plan_trailer_invalid_first ny_plan_trailer_invalid
    for reason in ny_plan_selection_early ny_plan_selection_invalid_phase ny_plan_selection_invalid_id \
                  ny_plan_declined ny_plan_policy_mismatch ny_plan_digest_mismatch ny_plan_trailer_invalid; do
        terminal=$reason
        if [[ $reason == ny_plan_selection_invalid_* ]]; then terminal=ny_plan_selection_invalid; fi
        boot_recovery getkey ny_plan_declined rot13 'Hello, Ny!' 96M tcg "$reason" "$terminal"
    done
)
