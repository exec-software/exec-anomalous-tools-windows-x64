# All attempts reuse the same user window. A rejected planner is the only
# user task allowed before the retry. Split at its exit, never at an address
# that may also occur inside the planner or the next program.
verify_recovery_visits() (
    local log=blocks-$2.log label=$2 first=$3 reason=$4 second=$5 terminal=${7:-}
    local planners=1 runs=0 start submit resume planner_gate vessel_gate boundary
    executed_blocks "$1" >"$log"
    case $reason in
        '')
            # A valid opening file runs normally. A framing error cannot
            # start even the first planner and never grants a retry.
            if [[ -n $terminal ]]; then
                [[ $terminal == ny_plan_trailer_invalid && ! -s $log ]] ||
                    { echo "Unexpected first refusal or execution: $label" >&2; exit 1; }
                return 0
            fi
            runs=6 ;;
        ny_plan_declined|ny_plan_policy_mismatch|ny_plan_digest_mismatch)
            case $terminal in
                '') planners=2; runs=6 ;;
                ny_plan_declined|ny_plan_policy_mismatch|ny_plan_digest_mismatch) planners=2 ;;
                ny_plan_selection_early|ny_plan_selection_failed|ny_plan_selection_invalid|\
                ny_plan_frame_invalid|ny_plan_length_invalid|ny_plan_trailer_invalid|ny_plan_transfer_failed) ;;
                *) echo "Unexpected retry refusal: $terminal" >&2; exit 1 ;;
            esac ;;
        *) echo "Unexpected recovery reason: $reason" >&2; exit 1 ;;
    esac

    # Both planner bindings use the same entry, submit and exit slots.
    # The two-byte INT after POPF is a distinct block in each exit path.
    start=$(cd "$first/plan" && symbol_address planner_entry)
    submit=$(cd "$first/plan" && symbol_address planner_submit)
    resume=$(cd "$first/plan" && symbol_address planner_exit_return)
    [[ $resume =~ ^[0-9a-f]{16}$ ]]
    printf -v planner_gate '%016x' "$((16#$resume - 2))"
    if (( planners == 2 )); then
        [[ $start == "$(cd "$second/plan" && symbol_address planner_entry)" ]]
        [[ $submit == "$(cd "$second/plan" && symbol_address planner_submit)" ]]
        [[ $resume == "$(cd "$second/plan" && symbol_address planner_exit_return)" ]]
    fi
    local profile=$first
    if (( planners == 2 )); then profile=$second; fi
    [[ $start == "$(cd "$profile" && symbol_address anomalous_ny_vessel_entry)" ]]
    resume=$(cd "$profile" && symbol_address anomalous_ny_vessel_exit_return)
    [[ $resume =~ ^[0-9a-f]{16}$ ]]
    printf -v vessel_gate '%016x' "$((16#$resume - 2))"

    # After each planner submission the only permitted block is its exit.
    # Then demand the next entry immediately or the end of the trace. The
    # speaking vessel yields to the peer, so their run has two exit gates.
    boundary=$(awk -v start="/$start/" -v submit="/$submit/" -v plan="/$planner_gate/" \
        -v gate="/$vessel_gate/" -v planners="$planners" -v total="$((planners + runs))" '
        /^Trace / {
            if (index($0, start)) {
                if (remaining) exit 1
                run++
                remaining = 1 + (run == planners + 1)
            }
            if (!remaining) exit 1
            if (run <= planners) {
                if (submitted) {
                    if (!index($0, plan)) exit 1
                    if (run == 1) boundary = NR
                    remaining = submitted = 0
                } else if (index($0, submit)) submitted = 1
                else if (index($0, gate) || index($0, plan)) exit 1
            } else if (index($0, gate)) remaining--
        }
        END {
            if (remaining || !boundary || run != total) exit 1
            print boundary
        }
    ' "$log") || { echo "Missing or unexpected user execution during recovery: $label" >&2; exit 1; }

    local visit_label=$label-1 trace=execution-$label-1.log
    profile=$first
    if (( planners == 2 )); then
        head -n "$boundary" -- "$log" >"$first/$trace"
    else
        cp -- "$log" "$first/$trace"
    fi
    (cd "$first" && verify_planned_visits "$reason" "$6") | tee -a visits.txt
    if (( planners == 2 )); then
        profile=$second
        visit_label=$label-2
        trace=execution-$label-2.log
        tail -n "+$((boundary + 1))" -- "$log" >"$second/$trace"
        (cd "$second" && verify_planned_visits "$terminal" "$6") | tee -a visits.txt
    fi
)
