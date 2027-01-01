# A genuine repeated entry must still count twice. Only a cancelled
# attempt between two identical trace lines may be discounted.
check_block_retries() (
    local entry='Trace 0: 0xabc [00000000/0000600000001000/0000c8b3/ff020200]'
    local stop='Stopped execution of TB chain before 0xabc [0000600000001000]'
    local actual bad
    actual=$(printf '%s\n' "$entry" "$stop" "$entry" "$entry" | executed_blocks -)
    [[ $actual == "$entry"$'\n'"$entry" ]]
    for bad in "${stop/abc/def}" "${stop/1000/1098}"; do
        if printf '%s\n' "$entry" "$bad" "$entry" | executed_blocks - >/dev/null 2>&1; then exit 1; fi
    done
    if printf '%s\n' "$entry" "$stop" | executed_blocks - >/dev/null 2>&1; then exit 1; fi
    if printf '%s\n' "$entry" "$stop" "${entry/1000/1098}" | executed_blocks - >/dev/null 2>&1; then exit 1; fi
)

# The two profiles reuse the same user window. In particular, planner_entry
# aliases the Ny entry, and planner code can alias the Windows peer. Split
# only at the last exit of the first speaking run, then check each launch
# against its own symbol tables with the ordinary planner/peer verifier.
verify_pair_visits() (
    local log=blocks-$2.log label=$2 first=$3 second=$5 refusal=${7:-}
    local entry resume first_gate second_gate boundary starts=9 first_read_failed=${8:-0} first_write_failed=${9:-0} first_write_short=${10:-0}
    local first_stream=${11:-0} second_stream=${12:-0}
    # One planner and its speaking vessel, then (on success) another
    # planner and the complete six-run vessel suite. A refusal can also
    # end the session before the second planner, or just after it exits.
    case $refusal in
        '') ;;
        ny_plan_selection_invalid|ny_plan_selection_failed|ny_plan_selection_early|\
        ny_plan_frame_invalid|ny_plan_length_invalid|\
        ny_plan_trailer_invalid|ny_plan_transfer_failed|ny_vessel_peer_input_early)
            starts=2 ;;
        ny_vessel_peer_input_not_printable|ny_vessel_peer_input_length|ny_vessel_peer_input_failed)
            # A bad second-stream reply still retires the second pair.
            # Neither refusal can reach the five remaining native runs.
            if (( second_stream )); then starts=4; else starts=2; fi ;;
        ny_plan_declined|ny_plan_policy_mismatch|ny_plan_digest_mismatch) starts=3 ;;
        *) echo "Unexpected pair refusal: $refusal" >&2; exit 1 ;;
    esac

    executed_blocks "$1" >"$log"
    entry=$(cd "$first" && symbol_address anomalous_ny_vessel_entry)
    [[ $entry == "$(cd "$second" && symbol_address anomalous_ny_vessel_entry)" ]]
    # The compact ROT13 header changes its exit site. Identify the two-byte
    # INT from each linked profile separately, including repeated launches.
    resume=$(cd "$first" && symbol_address anomalous_ny_vessel_exit_return)
    [[ $resume =~ ^[0-9a-f]{16}$ ]]
    printf -v first_gate '%016x' "$((16#$resume - 2))"
    resume=$(cd "$second" && symbol_address anomalous_ny_vessel_exit_return)
    [[ $resume =~ ^[0-9a-f]{16}$ ]]
    printf -v second_gate '%016x' "$((16#$resume - 2))"
    boundary=$(awk -v start="/$entry/" -v first="/$first_gate/" -v second="/$second_gate/" -v expected="$starts" '
        index($0, start) {
            if (remaining) invalid = 1
            runs++
            if (runs == 2 || runs == 4) remaining = 2
            if (runs > 4) remaining = 1
        }
        # The planners have their own exit path. Check those separately.
        runs == 1 || runs == 3 { next }
        /^Trace / && !remaining { invalid = 1 }
        index($0, (runs == 2 ? first : second)) && --remaining == 0 && runs == 2 { end = NR }
        END {
            if (invalid || remaining || !end || runs != expected) exit 1
            print end
        }
    ' "$log") || { echo "Missing or unexpected user execution across launches: $label" >&2; exit 1; }

    local profile=$first visit_label=$label-1 trace=execution-$label-1.log
    head -n "$boundary" -- "$log" >"$first/$trace"
    # Only the first launch can be offered an I/O error or a short write.
    # A second ROT13 launch must return to full writes and ordinary EOF.
    (cd "$first" && verify_planned_visits '' "$4" "$first_read_failed" "$first_write_failed" "$first_write_short" "$first_stream") | tee -a visits.txt
    if (( starts == 2 )); then return 0; fi

    profile=$second
    visit_label=$label-2
    trace=execution-$label-2.log
    tail -n "+$((boundary + 1))" -- "$log" >"$second/$trace"
    # A late refusal follows the committed writes and the peer's normal EOF.
    if (( starts == 4 )); then refusal=; fi
    (cd "$second" && verify_planned_visits "$refusal" "$6" 0 0 0 "$second_stream") | tee -a visits.txt
)
