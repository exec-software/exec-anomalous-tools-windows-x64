# Two selections share the same disk, QEMU process, UART and raw transcript.
# Wait for retirement, a fresh prompt, selection and readiness before
# offering the second executable.
source "$src/plan/pair_trace.sh"

send_next_selection() {
    case $visit_label in
        ny_plan_selection_invalid_stream_id) printf 'NYU1\x01' ;;
        ny_plan_selection_invalid_stream) printf 'NYL1\x02' ;;
        ny_plan_selection_invalid_relaunch) printf 'NYT1\x02' ;;
        ny_plan_selection_invalid_single) printf 'NYS1\x02' ;;
        ny_plan_selection_invalid_pair) printf 'NYP1\x02' ;;
        ny_plan_selection_invalid_version) printf 'NYN2\x02' ;;
        ny_plan_selection_invalid_phase) printf 'NYF1\x02' ;;
        ny_plan_selection_invalid_id) printf 'NYN1\x03' ;;
        ny_plan_selection_failed) printf 'NYN1' ;;
        *) send_selection "$visit_label" "$1" ;;
    esac
}

# All delivery and continuation state is local to this exchange, including
# when the same application runs twice.
exchange_pair_member() {
    local index=$1 protocol=$2 refusal=$3
    local profile=${profiles[index]} key=${keys[index]} live=0 second= sent=0 deliveries=1
    local expected= application=$profile/$profile.exe pin image_command closed=0
    source "$src/plan/package.sh"
    if [[ $protocol == NYT1 || $protocol == NYU1 ]]; then
        # Each write is checked and saved while this stream is live.
        [[ $profile == rot13 ]]
        local input_file=${histories[index]} output_file=${stream_outputs[index]}
    elif [[ $profile == rot13 ]]; then
        expected=$(expected_output "$key")
        if [[ ${modes[index]} == live ]]; then
            # Number of replies required before the next selection.
            live=1
            if [[ ${4:-} == write_continue ]]; then live=2; fi
        else
            deliveries=$(( (${#key} + 15) / 16 ))
        fi
    else
        expected=$(( $(printf '%d' "'$key") | 32 ))
    fi
    if (( index == 1 )); then
        case $refusal in
            ny_plan_declined)
                if [[ $profile == rot13 ]]; then application=getkey/getkey.exe
                else application=rot13/rot13.exe; fi ;;
            ny_plan_digest_mismatch) application=$refusal.bin ;;
        esac
        send_next_selection "$protocol" >&"$in"
        selection=sent
    fi
    exchange_peer "$protocol" "${4:-prompt}"
    continuations[index]=$second
    counts[index]=$deliveries
    outputs[index]=$expected
    if [[ -z $refusal && ( $sent != $((2 + live)) ||
          ( $protocol == NYU1 && $closed != 1 ) ) ]]; then
        echo "Incomplete exchange for $profile in $visit_label" >&2
        exit 1
    fi
}

# A refusal must match a verified good session byte-for-byte through its
# final permitted action, then stop immediately.
verify_pair_refusal() {
    local reference=tcg-96M-key-filter stop=ready occurrence=2 exit_sequence=3
    if [[ $scenario != pair ]]; then reference=tcg-96M-key; fi
    case $refusal in
        ny_vessel_peer_input_early)
            # A queued third answer must not even receive a second prompt.
            reference=tcg-96M-control; stop=released; occurrence=1 ;;
        ny_vessel_peer_input_not_printable|ny_vessel_peer_input_length|ny_vessel_peer_input_failed)
            reference=tcg-96M-control
            occurrence=1
            case $scenario in
                pair) reference=tcg-96M-live-eof; stop=released ;;
                stream)
                    if (( second_stream )); then
                        # Both tasks ran. The malformed frame takes the
                        # same EOF and release path as the second control.
                        reference=tcg-96M-dual
                        if [[ $refusal == ny_vessel_peer_input_not_printable ]]; then
                            reference=tcg-96M-dual-eof
                        fi
                        occurrence=2
                    else
                        reference=tcg-96M-key
                    fi
                    stop=released ;;
                write_failed|write_short) stop=peer.committed ;;
                write_continue)
                    if [[ $visit_label == ny_vessel_peer_input_length_ordinary ]]; then
                        stop=peer.committed
                    else
                        reference=tcg-96M-key; stop=peer.write_short; exit_sequence=5
                    fi ;;
                *) stop=released ;;
            esac ;;
        ny_plan_selection_early)
            if (( first_read_failed || first_write_failed )); then stop=peer.failed; else stop=released; fi
            occurrence=1 ;;
        ny_plan_selection_*) stop=next; occurrence=1 ;;
    esac
    {
        awk -v event="\"event\":\"kernel.ny_vessel.$stop\"" -v count="$occurrence" '
            { print }
            index($0, event) && ++seen == count { exit }
            END { if (seen != count) exit 1 }
        ' "serial-$reference.log"
        if [[ $stop == peer.committed || $stop == peer.write_short ]]; then
            # A malformed reply produces EOF after the last valid write.
            printf '{"schema":1,"event":"kernel.ny_vessel.exited","level":"info","sequence":%d,"status":"ok","run":"peering","code":0,"returned_from_ny":false}\r\n' "$exit_sequence"
            grep -Fm1 '"event":"kernel.ny_vessel.released"' "serial-$reference.log"
        fi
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
    if (( first_stream && (index == 0 || second_stream) )); then
        local input_file=${histories[index]} output_file=${stream_outputs[index]}
        report_stream "${counts[index]}"
    else
        serial=$part
        visit_label=$visit_label-$((index + 1))
        report_peer "${2:-0}"
    fi
)

# Never offer a second program on the strength of the prompt alone.
# Match the first application's writes, exit, release and any failure
# record consecutively, using this boot's free frame count.
require_filter_retirement() {
    local frames code=$((first_read_failed + first_write_failed)) deliveries=${counts[0]}
    local count=$((3 + deliveries + code)) first=${keys[0]} next=${continuations[0]} attempted
    frames=$(sed -n '/"event":"kernel.memory.ready"/s/.*"free_frames":\([0-9]*\).*/\1/p' "$serial")
    [[ $frames =~ ^[1-9][0-9]*$ ]]
    [[ $(grep -Fc '"run":"peering"' "$serial") == 1 ]]
    [[ $(grep -Fc '"event":"kernel.ny_vessel.released"' "$serial") == 1 ]]
    [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.failed"' "$serial") == "$code" ]]
    [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.write_failed"' "$serial") == "$first_write_failed" ]]
    [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.write_short"' "$serial") == "$first_write_short" ]]
    local commits=$((deliveries - first_write_failed - first_write_short))
    if (( first_stream )); then
        # Every delivery was already checked at its prompt. Only the
        # cumulative close, exit, release and next prompt remain.
        commits=0
        count=4
        [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.stream"' "$serial") == "$deliveries" ]]
        [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.stream_closed"' "$serial") == 1 ]]
    fi
    [[ $(grep -Fc '"event":"kernel.ny_vessel.peer.committed"' "$serial") == "$commits" ]]
    {
        if (( first_stream )); then
            printf '{"schema":1,"event":"kernel.ny_vessel.peer.stream_closed","level":"info","sequence":%d,"status":"ok","bytes":%d,"deliveries":%d,"grant":37}\r\n' \
                "$((2 * deliveries))" "$(stat -c %s "${stream_outputs[0]}")" "$deliveries"
        else
            filter_commit_record 1 "$first"
        fi
        if (( first_write_failed )); then
            printf '{"schema":1,"event":"kernel.ny_vessel.peer.write_failed","level":"info","sequence":4,"status":"interrupted","bytes":0,"input_hex":"%s","attempted_hex":"%s","grant":37,"delivery_sequence":2}\r\n' \
                "$(hex_text "$next")" "$(hex_text "$(expected_output "$next")")"
        elif (( first_write_short )); then
            attempted=$(expected_output "$next")
            printf '{"schema":1,"event":"kernel.ny_vessel.peer.write_short","level":"info","sequence":4,"status":"ok","bytes":%d,"input_hex":"%s","attempted_hex":"%s","output_hex":"%s","grant":37,"delivery_sequence":2}\r\n' \
                "$short_count" "$(hex_text "$next")" "$(hex_text "$attempted")" "$(hex_text "${attempted:0:short_count}")"
            if (( deliveries == 3 )); then filter_commit_record 3 "$supplied_next"; fi
        elif (( !first_stream && deliveries == 2 )); then
            filter_commit_record 2 "$next"
        fi
        printf '{"schema":1,"event":"kernel.ny_vessel.exited","level":"info","sequence":%d,"status":"ok","run":"peering","code":%d,"returned_from_ny":false}\r\n' "$((2 * deliveries + 1))" "$code"
        printf '{"schema":1,"event":"kernel.ny_vessel.released","level":"info","free_frames":%s,"initial_free_frames":%s,"data_owned_frames":0,"table_owned_frames":0,"active_circles":0,"active_tasks":0,"active_mappings":0,"channel_retired":true,"region_wiped":true,"transition_stack_wiped":true}\r\n' "$frames" "$frames"
        if (( first_read_failed )); then
            printf '{"schema":1,"event":"kernel.ny_vessel.peer.failed","level":"info","launch":1,"profile":"rot13","operation":"ReadFile","code":1,"deliveries":1,"retired":true}\r\n'
        elif (( first_write_failed )); then
            printf '{"schema":1,"event":"kernel.ny_vessel.peer.failed","level":"info","launch":1,"profile":"rot13","operation":"WriteFile","code":1,"deliveries":2,"retired":true}\r\n'
        fi
        printf '%s\r\n' "$next_prompt"
    } | cmp - <(tail -n "$count" "$serial")
}

filter_commit_record() {
    printf '{"schema":1,"event":"kernel.ny_vessel.peer.committed","level":"info","sequence":%d,"status":"ok","bytes":%d,"composed_by":"image","issued_by":"binding","from_region":false,"entered_ny":false,"input_hex":"%s","output_hex":"%s","grant":37,"delivery_sequence":%d}\r\n' \
        "$((2 * $1))" "${#2}" "$(hex_text "$2")" "$(hex_text "$(expected_output "$2")")" "$1"
}

boot_pair() (
    local modes=("$1" "$3") keys=("$2" "$4") memory=$5 accel=$6 visit_label=$7 refusal=${8:-}
    local trace=execution-$visit_label.log serial=serial-$visit_label.log image=ny-vessel-test.img
    local profiles=("${1/live/rot13}" "${3/live/rot13}") continuations=('' '') counts=(0 0) outputs=()
    local first_failure= second_failure=$refusal rc=0 selection=pending input_error=0
    local scenario=${9:-pair} opening=NYP1 reply=prompt first_read_failed=0 first_write_failed=0
    local supplied_reply=${10:-} short_count=${11:-0} supplied_next=${12:-} first_write_short=0
    local pid in out plan_trace_range profile=getkey pin image_command
    local first_stream=0 second_stream=0 lifetime=120 replacement=NYN1
    local histories=("input-$visit_label.txt")
    local stream_outputs=("stdout-$visit_label-1.bin" "stdout-$visit_label-2.bin")
    local next_prompt='{"schema":1,"event":"kernel.ny_vessel.next","level":"info","protocol":"NYN1","launch":2}'
    cd "$run"
    source "$src/plan/driver.sh"
    for profile in getkey rot13; do
        (cd "$profile" && sha256sum --status -c "$profile.sha256")
    done
    if [[ $accel == tcg ]]; then
        plan_trace_range="0x$(cd getkey && symbol_address anomalous_ny_vessel_image_start)+0x2000"
    fi
    case $scenario in
        pair) ;;
        stream)
            opening=NYT1
            first_stream=1
            lifetime=0
            if [[ ${modes[1]} == stream ]]; then
                replacement=NYU1
                profiles[1]=rot13
                second_stream=1
                histories=("input-$visit_label-1.txt" "input-$visit_label-2.txt")
            fi ;;
        eof) opening=NYF1; reply=eof ;;
        failure)
            opening=NYF1
            reply=read_failed
            first_read_failed=1
            case $refusal in
                ny_plan_selection_early) reply=queued ;;
                # Exercise the ordinary pair's rejection of the same byte.
                ny_vessel_peer_input_length) opening=NYP1; first_read_failed=0 ;;
                ny_vessel_peer_input_not_printable) reply=prompt; first_read_failed=0 ;;
            esac ;;
        write_failed|write_short|write_continue|write_control)
            opening=NYF1
            reply=$scenario
            if [[ $visit_label == ny_vessel_peer_input_length_ordinary ]]; then
                opening=NYP1
            elif [[ $scenario == write_continue ]]; then
                first_write_short=1
            elif [[ $refusal != ny_vessel_peer_input_* ]]; then
                case $scenario in
                    write_failed) first_write_failed=1 ;;
                    write_short) first_write_short=1 ;;
                esac
            fi ;;
        *) exit 2 ;;
    esac
    case $refusal in
        ny_plan_selection_early|ny_vessel_peer_input_*)
            # The second stream also exercises input refusal after handoff.
            if (( !second_stream )) || [[ $refusal == ny_plan_selection_early ]]; then
                first_failure=$refusal
                second_failure=
            fi ;;
    esac
    start_peer_guest "$lifetime"
    exchange_pair_member 0 "$opening" "$first_failure" "$reply"
    if [[ -z $first_failure ]]; then
        [[ $selection == next ]] || { echo "Missing handoff in $run/$serial" >&2; exit 1; }
        if [[ $opening == NYF1 || $opening == NYT1 ]]; then require_filter_retirement; fi
        if (( input_error )); then exit 2; fi
        exchange_pair_member 1 "$replacement" "$second_failure"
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
        if (( second_stream )); then
            (cd "$source_root" && "${xtask[@]}" verify-ny-stream-pair-transcript "$run/$serial" \
                "$run/${histories[0]}" "$run/${histories[1]}")
        elif (( first_stream )); then
            (cd "$source_root" && "${xtask[@]}" verify-ny-stream-relaunch-transcript "$run/$serial" \
                "$run/${histories[0]}" "$3" "$4" "${continuations[1]}")
        elif (( first_write_failed )); then
            (cd "$source_root" && "${xtask[@]}" verify-ny-write-failure-transcript "$run/$serial" \
                "$2" "$supplied_reply" "$3" "$4" "${continuations[1]}")
        elif [[ $scenario == write_continue ]]; then
            (cd "$source_root" && "${xtask[@]}" verify-ny-short-continue-transcript "$run/$serial" \
                "$2" "$supplied_reply" "$short_count" "$supplied_next" "$3" "$4" "${continuations[1]}")
        elif (( first_write_short )); then
            (cd "$source_root" && "${xtask[@]}" verify-ny-short-write-transcript "$run/$serial" \
                "$2" "$supplied_reply" "$short_count" "$3" "$4" "${continuations[1]}")
        elif (( first_read_failed )); then
            (cd "$source_root" && "${xtask[@]}" verify-ny-failover-transcript "$run/$serial" \
                "$2" "$3" "$4" "${continuations[1]}")
        else
            (cd "$source_root" && "${xtask[@]}" verify-ny-pair-transcript "$run/$serial" \
                "$1" "$2" "${continuations[0]}" "$3" "$4" "${continuations[1]}")
        fi
    fi
    if [[ $accel == tcg ]]; then
        verify_pair_visits "$trace" "$visit_label" "${profiles[0]}" "${counts[0]}" \
            "${profiles[1]}" "${counts[1]}" "$refusal" "$first_read_failed" "$first_write_failed" "$first_write_short" \
            "$first_stream" "$second_stream" >/dev/null
    fi
    if [[ -z $refusal ]]; then
        if (( input_error )); then exit 2; fi
        report_pair_member 0 "$((first_read_failed + first_write_failed))"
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

# Supply the supervised first reply separately from the second program's
# stdin. A regular EOF is the control for the one-byte device error.
boot_failover() {
    boot_pair live "$1" "$2" "$3" "$4" "$5" "$6" "${7:-}" "${8:-failure}"
}

smoke_failover() (
    local label reason
    cd "$run"
    boot_failover AB getkey Z 96M tcg tcg-96M-key
    boot_failover 0123456789ABCDef rot13 0123456789ABCDefZYXWVUTSRQPONMLK 320M tcg tcg-320M-filter
    boot_failover 'Hello, ' live Reset 320M tcg tcg-320M-live <<<'Again'
    boot_failover A live AB 96M tcg tcg-96M-live-eof </dev/null
    boot_failover AB getkey Z 96M tcg tcg-96M-control '' eof
    printf 'NO' | cmp - stdout-tcg-96M-key-1.bin
    printf 'ErfrgNtnva' | cmp - stdout-tcg-320M-live-2.bin

    for label in ny_vessel_peer_input_not_printable ny_vessel_peer_input_length \
                 ny_plan_selection_early ny_plan_selection_invalid_phase ny_plan_selection_invalid_id \
                 ny_plan_declined ny_plan_trailer_invalid; do
        reason=$label
        if [[ $label == ny_plan_selection_invalid_* ]]; then reason=ny_plan_selection_invalid; fi
        boot_failover AB getkey Z 96M tcg "$label" "$reason"
    done
)

# Both supervised write outcomes consume a complete, bounded second
# input. The ordinary control delivers the same bytes without a tag.
validate_write_reply() {
    if [[ -z $1 || ${#1} -gt 16 || $1 == *[![:print:]]* ||
          -z $2 || ${#2} -gt ${#1} || $2 == *[![:print:]]* ]]; then
        echo 'Expected printable input of 1–16 bytes and a nonempty reply no longer than the input.' >&2
        return 2
    fi
    if [[ $# -ge 3 && ( ! $3 =~ ^([1-9]|1[0-5])$ || $3 -ge ${#2} ) ]]; then
        echo 'Expected a positive decimal count smaller than the reply length.' >&2
        return 2
    fi
    if [[ $# == 4 && ( -z $4 || ${#4} -gt $3 || $4 == *[![:print:]]* ) ]]; then
        echo 'Expected a nonempty printable ASCII continuation no longer than the accepted count.' >&2
        return 2
    fi
}

boot_write_failure() {
    local scenario=write_failed
    validate_write_reply "$1" "$2" || return 2
    case ${9:-} in
        '') ;;
        control) scenario=write_control ;;
        *) return 2 ;;
    esac
    boot_pair live "$1" "$3" "$4" "$5" "$6" "$7" "${8:-}" "$scenario" "$2"
}

boot_short_write() {
    local scenario=write_short
    validate_write_reply "$1" "$2" "$3" || return 2
    case ${10:-} in
        '') ;;
        control) scenario=write_control ;;
        *) return 2 ;;
    esac
    boot_pair live "$1" "$4" "$5" "$6" "$7" "$8" "${9:-}" "$scenario" "$2" "$3"
}

boot_short_continue() {
    validate_write_reply "$1" "$2" "$3" "$4" || return 2
    boot_pair live "$1" "$5" "$6" "$7" "$8" "$9" "${10:-}" write_continue "$2" "$3" "$4"
}

smoke_write_failure() (
    local label reason
    cd "$run"
    boot_write_failure AB CD getkey Z 96M tcg tcg-96M-key
    boot_write_failure 0123456789ABCDef ZYXWVUTSRQPONMLK rot13 0123456789ABCDefZYXWVUTSRQPONMLK 320M tcg tcg-320M-filter
    boot_write_failure 'Hello, ' 'Ny!' live Reset 320M tcg tcg-320M-live <<<'Again'
    boot_write_failure A B live AB 96M tcg tcg-96M-live-eof </dev/null
    boot_write_failure AB CD getkey Z 96M tcg tcg-96M-control '' control
    printf 'NO' | cmp - stdout-tcg-96M-key-1.bin
    printf 'NOPQ' | cmp - stdout-tcg-96M-control-1.bin
    printf 'ErfrgNtnva' | cmp - stdout-tcg-320M-live-2.bin

    for label in ny_vessel_peer_input_not_printable ny_vessel_peer_input_length \
                 ny_vessel_peer_input_length_zero ny_vessel_peer_input_length_ordinary \
                 ny_plan_selection_early ny_plan_selection_invalid_phase \
                 ny_plan_declined ny_plan_trailer_invalid; do
        reason=$label
        case $label in
            ny_vessel_peer_input_length_*) reason=ny_vessel_peer_input_length ;;
            ny_plan_selection_invalid_*) reason=ny_plan_selection_invalid ;;
        esac
        boot_write_failure AB CD getkey Z 96M tcg "$label" "$reason"
    done
)

smoke_short_write() (
    local label reason
    cd "$run"
    boot_short_write AB CD 1 getkey Z 96M tcg tcg-96M-key
    boot_short_write 0123456789ABCDef ZYXWVUTSRQPONMLK 15 rot13 0123456789ABCDefZYXWVUTSRQPONMLK 320M tcg tcg-320M-filter
    boot_short_write 'Hello, ' 'Ny!' 2 live Reset 320M tcg tcg-320M-live <<<'Again'
    boot_short_write AB ' !' 1 live AB 96M tcg tcg-96M-live-eof </dev/null
    boot_short_write AB CD 1 getkey Z 96M tcg tcg-96M-control '' control
    printf 'NOP' | cmp - stdout-tcg-96M-key-1.bin
    printf 'NOPQ' | cmp - stdout-tcg-96M-control-1.bin
    printf 'Uryyb, Al' | cmp - stdout-tcg-320M-live-1.bin
    printf 'ErfrgNtnva' | cmp - stdout-tcg-320M-live-2.bin
    printf 'NO ' | cmp - stdout-tcg-96M-live-eof-1.bin
    for label in ny_vessel_peer_input_not_printable ny_vessel_peer_input_length \
                 ny_vessel_peer_input_length_zero ny_vessel_peer_input_length_ordinary \
                 ny_vessel_peer_input_length_equal ny_vessel_peer_input_length_excess \
                 ny_vessel_peer_input_length_empty ny_plan_selection_early \
                 ny_plan_selection_invalid_phase ny_plan_declined ny_plan_trailer_invalid; do
        reason=$label
        case $label in
            ny_vessel_peer_input_length_*) reason=ny_vessel_peer_input_length ;;
            ny_plan_selection_invalid_*) reason=ny_plan_selection_invalid ;;
        esac
        boot_short_write AB CD 1 getkey Z 96M tcg "$label" "$reason"
    done
)

smoke_short_continue() (
    local label reason
    cd "$run"
    boot_short_continue AB CD 1 E getkey Z 96M tcg tcg-96M-key
    boot_short_continue 0123456789ABCDef ZYXWVUTSRQPONMLK 15 abcdefghijklmno rot13 0123456789ABCDefZYXWVUTSRQPONMLK 320M tcg tcg-320M-filter
    boot_short_continue 'Hello, ' 'Ny!' 2 '?' live Reset 320M tcg tcg-320M-live <<<'Again'
    boot_short_continue AB ' !' 1 '~' live AB 96M tcg tcg-96M-live-eof </dev/null
    boot_short_write AB CD 1 getkey Z 96M tcg tcg-96M-control
    printf 'NOPR' | cmp - stdout-tcg-96M-key-1.bin
    printf 'NOP' | cmp - stdout-tcg-96M-control-1.bin
    printf 'Uryyb, Al?' | cmp - stdout-tcg-320M-live-1.bin
    printf 'ErfrgNtnva' | cmp - stdout-tcg-320M-live-2.bin
    printf 'NO ~' | cmp - stdout-tcg-96M-live-eof-1.bin
    for label in ny_vessel_peer_input_not_printable ny_vessel_peer_input_length \
                 ny_vessel_peer_input_length_zero ny_vessel_peer_input_length_ordinary \
                 ny_vessel_peer_input_failed ny_vessel_peer_input_early ny_plan_selection_early \
                 ny_plan_selection_invalid_phase ny_plan_declined ny_plan_trailer_invalid; do
        reason=$label
        case $label in
            ny_vessel_peer_input_length_*) reason=ny_vessel_peer_input_length ;;
            ny_plan_selection_invalid_*) reason=ny_plan_selection_invalid ;;
        esac
        boot_short_continue AB CD 1 E getkey Z 96M tcg "$label" "$reason"
    done
)
