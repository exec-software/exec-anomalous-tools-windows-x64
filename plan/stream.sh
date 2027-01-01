# One ROT13 instance owns the stream until EOF. Keep only its current
# line and counters in Bash and save the full history on disk.
start_stream() {
    local tag trailer=
    if [[ $protocol != NYL1 && $second_stream == 1 ]]; then
        printf 'ROT13 stream %d started.\n' "$((index + 1))"
    fi
    printf '%s\n' "$key" >"$input_file"
    : >"$output_file"
    printf -v tag '\\%03o' "$((128 + ${#key}))"
    if [[ $refusal == ny_vessel_peer_input_early ]]; then trailer=$'\x01X'; fi
    printf '%b%s%s' "$tag" "$key" "$trailer" >&"$in"
}

# Compare every field before displaying a result or reading another line.
# Keep the per-byte checks in the shell so long streams do not need to
# start a pipeline of host processes for each prompt.
continue_stream() {
    local i byte input_hex= output_hex= expected result= length
    if (( sent != 2 || closed )); then
        echo 'Unexpected ROT13 stream prompt' >&2
        exit 1
    fi
    for ((i=0; i<${#key}; i++)); do
        printf -v byte '%d' "'${key:i:1}"
        printf -v input_hex '%s%02x' "$input_hex" "$byte"
        case ${key:i:1} in
            [A-Ma-m]) byte=$((byte + 13)) ;;
            [N-Zn-z]) byte=$((byte - 13)) ;;
        esac
        printf -v output_hex '%s%02x' "$output_hex" "$byte"
    done
    printf -v expected '{"schema":1,"event":"kernel.ny_vessel.peer.stream","level":"info","sequence":%d,"delivery_sequence":%d,"capacity":%d,"input_hex":"%s","output_hex":"%s","grant":37}' \
        "$((2 * deliveries))" "$deliveries" "${#key}" "$input_hex" "$output_hex"
    if [[ $1 != "$expected" ]]; then
        echo "Unexpected ROT13 stream record for delivery $deliveries" >&2
        exit 1
    fi
    output_hex=${1#*'"output_hex":"'}
    for ((i=0; i<2*${#key}; i+=2)); do
        printf -v result '%s%b' "$result" "\\x${output_hex:i:2}"
    done
    printf '%s' "$result" >>"$output_file"
    printf 'ROT13 write %d: %s\n' "$deliveries" "$result"

    # Refusal fixtures deliberately break the wire protocol after the
    # indicated commit. No malformed line is added to the input history.
    case $refusal/$deliveries in
        ny_plan_selection_early/4) printf '\0NYN1\x01' >&"$in"; closed=1; return ;;
        ny_vessel_peer_input_length/4) printf '\x02' >&"$in"; closed=1; return ;;
        ny_vessel_peer_input_not_printable/1) printf '\x01\n' >&"$in"; closed=1; return ;;
        ny_vessel_peer_input_failed/1) printf '\x02A' >&"$in"; closed=1; return ;;
        ny_vessel_peer_input_early/*) echo 'Unexpected prompt after queued input' >&2; exit 1 ;;
    esac
    if ! read_live_line "${#key}"; then
        # Close input so ROT13 still exits and releases its resources.
        input_error=1
        second=''
    fi
    if [[ -z $second ]]; then
        closed=1
        printf '\0' >&"$in"
        return
    fi
    key=$second
    deliveries=$((deliveries + 1))
    printf '%s\n' "$key" >>"$input_file"
    printf -v length '\\%03o' "${#key}"
    printf '%b%s' "$length" "$key" >&"$in"
}

# Compare the entire session through release with a verified EOF control.
# A queued byte is rejected before the guest emits the first prompt.
verify_stream_refusal() {
    local control=tcg-96M-eof
    if [[ $refusal == ny_vessel_peer_input_length ]]; then control=tcg-96M-shrink; fi
    {
        awk -v early="$refusal" '
            early == "ny_vessel_peer_input_early" && /"event":"kernel.ny_vessel.peer.stream"/ { next }
            { print }
            /"event":"kernel.ny_vessel.released"/ { found=1; exit }
            END { if (!found) exit 1 }
        ' "serial-$control.log"
        printf '{"schema":1,"event":"kernel.ny_vessel.failed","level":"fatal","reason":"%s"}\r\n' "$refusal"
    } | cmp - "$serial"
    printf 'Guest refused %s after %d %s and release\n' "$refusal" "$deliveries" "$write_unit" | tee -a refusals.txt
}

boot_stream() (
    local key=$1 memory=$2 accel=$3 visit_label=$4 refusal=${5:-}
    local profile=rot13 pin image_command application=rot13/rot13.exe image=ny-vessel-test.img
    local trace=execution-$visit_label.log serial=serial-$visit_label.log plan_trace_range
    local input_file=input-$visit_label.txt output_file=stdout-$visit_label.bin
    local pid in out rc=0 selection=pending sent=0 live=0 deliveries=1 second= closed=0 input_error=0
    local write_unit=writes
    cd "$run"
    source "$src/plan/driver.sh"
    (cd rot13 && sha256sum --status -c rot13.sha256)
    if [[ $accel == tcg ]]; then
        plan_trace_range="0x$(cd rot13 && symbol_address anomalous_ny_vessel_image_start)+0x2000"
    fi
    start_peer_guest 0
    exchange_peer NYL1
    wait "$pid" || rc=$?
    trap - EXIT
    if [[ $sent != 2 || ( $closed != 1 && $refusal != ny_vessel_peer_input_early ) ]]; then
        echo "Incomplete ROT13 stream in $run/$serial" >&2
        exit 1
    fi
    if (( deliveries == 1 )); then write_unit=write; fi
    if [[ -n $refusal ]]; then
        [[ $rc == 35 ]] || { echo "Expected refusal for $refusal, got $rc" >&2; exit 1; }
        verify_stream_refusal
    else
        [[ $rc == 33 ]] || { echo "QEMU failed for $visit_label with status $rc" >&2; exit 1; }
        (cd "$source_root" && "${xtask[@]}" verify-ny-stream-transcript "$run/$serial" "$run/$input_file")
        grep -Fq "\"image_bytes\":$(stat -c %s rot13/vessel_rx.bin)," "$serial"
    fi
    if [[ $accel == tcg ]]; then
        executed_blocks "$trace" >"rot13/blocks-$visit_label.log"
        (cd rot13 && trace=blocks-$visit_label.log verify_planned_visits '' "$deliveries" 0 0 0 1) >>visits.txt
    fi
    if (( input_error )); then exit 2; fi
    if [[ -z $refusal ]]; then report_stream "$deliveries"; fi
)

report_stream() {
    local deliveries=$1 bytes byte_unit=bytes write_unit=writes
    tr -d '\n' <"$input_file" | tr 'A-Za-z' 'N-ZA-Mn-za-m' | cmp - "$output_file"
    bytes=$(stat -c %s "$output_file")
    if (( bytes == 1 )); then byte_unit=byte; fi
    if (( deliveries == 1 )); then write_unit=write; fi
    printf 'ROT13 (%s %s) committed %d %s in %d %s and exited 0\n' \
        "$accel" "$memory" "$bytes" "$byte_unit" "$deliveries" "$write_unit" | tee -a results.txt
}

stream_cases() (
    local accel=$1 i
    cd "$run"
    boot_stream AB 96M "$accel" "$accel-96M-eof" </dev/null
    boot_stream 'Hello, ' 96M "$accel" "$accel-96M-shrink" <<<$'Ny!\nAB\nC'
    boot_stream 0123456789ABCDef 320M "$accel" "$accel-320M-full" <<<$'ZYXWVUTSRQPONMLK\n0123456789ABCDef'
    boot_stream ' A\Z!~' 96M "$accel" "$accel-96M-special" <<<$' $%`\n  \n \n\nignored'
    # Exercise both sides of an eight-bit delivery counter wrap.
    for ((i=0; i<256; i++)); do printf 'A\n'; done | boot_stream A 320M "$accel" "$accel-320M-long"
    printf 'NO' | cmp - "stdout-$accel-96M-eof.bin"
    printf 'Uryyb, Al!NOP' | cmp - "stdout-$accel-96M-shrink.bin"
    printf '0123456789NOPQrsMLKJIHGFEDCBAZYX0123456789NOPQrs' | cmp - "stdout-$accel-320M-full.bin"
    printf '%s' ' N\M!~ $%`   ' | cmp - "stdout-$accel-96M-special.bin"
    printf '%0257d' 0 | tr 0 N | cmp - "stdout-$accel-320M-long.bin"
)

smoke_stream() (
    local refusal
    stream_cases tcg
    for refusal in ny_vessel_peer_input_not_printable ny_vessel_peer_input_failed ny_vessel_peer_input_early; do
        boot_stream AB 96M tcg "$refusal" "$refusal" </dev/null
    done
    boot_stream 'Hello, ' 96M tcg ny_vessel_peer_input_length ny_vessel_peer_input_length <<<$'Ny!\nAB\nC'
)

# A blank line closes one stream. A fresh live or streaming program
# consumes its own replies only after the first verified write.
boot_stream_relaunch() {
    boot_pair rot13 "$1" "$2" "$3" "$4" "$5" "$6" "${7:-}" stream
}

stream_relaunch_cases() (
    local accel=$1 i
    cd "$run"
    boot_stream_relaunch 'Hello, ' getkey Z 96M "$accel" "$accel-96M-key" <<<$'Ny!\nAB\nC'
    # The first task ended with capacity one. The new one must accept
    # two full chunks, including a separate reply after the blank line.
    boot_stream_relaunch 'Hello, ' live 0123456789ABCDef 320M "$accel" "$accel-320M-live" \
        <<<$'Ny!\nAB\nC\n\nZYXWVUTSRQPONMLK'
    boot_stream_relaunch AB rot13 0123456789ABCDefZYXWVUTSRQPONMLK 96M "$accel" "$accel-96M-filter" </dev/null
    for ((i=0; i<256; i++)); do printf 'A\n'; done |
        boot_stream_relaunch A live Reset 320M "$accel" "$accel-320M-long"
    printf 'Uryyb, Al!NOP' | cmp - "stdout-$accel-96M-key-1.bin"
    printf 'Uryyb, Al!NOP' | cmp - "stdout-$accel-320M-live-1.bin"
    printf '0123456789NOPQrsMLKJIHGFEDCBAZYX' | cmp - "stdout-$accel-320M-live-2.bin"
    printf 'NO' | cmp - "stdout-$accel-96M-filter-1.bin"
    cmp "stdout-$accel-320M-live-2.bin" "stdout-$accel-96M-filter-2.bin"
    printf '%0257d' 0 | tr 0 N | cmp - "stdout-$accel-320M-long-1.bin"
    printf 'Erfrg' | cmp - "stdout-$accel-320M-long-2.bin"

    # Close the first stream at capacity one and start the second with
    # two full chunks. Independently shrink its next read twice.
    boot_stream_relaunch 'Hello, ' stream 0123456789ABCDef 96M "$accel" "$accel-96M-dual" \
        <<<$'Ny!\nAB\nC\n\nZYXWVUTSRQPONMLK\nNy!\nA'
    printf 'Uryyb, Al!NOP' | cmp - "stdout-$accel-96M-dual-1.bin"
    printf '0123456789NOPQrsMLKJIHGFEDCBAZYXAl!N' | cmp - "stdout-$accel-96M-dual-2.bin"
    boot_stream_relaunch AB stream Z 96M "$accel" "$accel-96M-dual-eof" </dev/null
    printf 'NO' | cmp - "stdout-$accel-96M-dual-eof-1.bin"
    printf 'M' | cmp - "stdout-$accel-96M-dual-eof-2.bin"

    # Both delivery counters cross 255, with different terminal counts.
    {
        for ((i=0; i<256; i++)); do printf 'A\n'; done
        printf '\n'
        for ((i=0; i<258; i++)); do printf 'B\n'; done
    } | boot_stream_relaunch A stream B 320M "$accel" "$accel-320M-dual-long"
    printf '%0257d' 0 | tr 0 N | cmp - "stdout-$accel-320M-dual-long-1.bin"
    printf '%0259d' 0 | tr 0 O | cmp - "stdout-$accel-320M-dual-long-2.bin"
)

smoke_stream_relaunch() (
    local label reason
    cd "$run"
    stream_relaunch_cases tcg
    for label in ny_vessel_peer_input_length ny_plan_selection_early \
                 ny_plan_selection_invalid_stream ny_plan_selection_invalid_relaunch ny_plan_declined; do
        reason=$label
        if [[ $label == ny_plan_selection_invalid_* ]]; then reason=ny_plan_selection_invalid; fi
        boot_stream_relaunch 'Hello, ' getkey Z 96M tcg "$label" "$reason" <<<$'Ny!\nAB\nC'
    done
    boot_stream_relaunch 'Hello, ' stream A 96M tcg ny_plan_selection_invalid_stream_id \
        ny_plan_selection_invalid <<<$'Ny!\nAB\nC'
    boot_stream_relaunch 'Hello, ' stream 0123456789ABCDef 96M tcg ny_vessel_peer_input_length_second \
        ny_vessel_peer_input_length <<<$'Ny!\nAB\nC\n\nZYXWVUTSRQPONMLK\nNy!\nA'
    boot_stream_relaunch AB stream Z 96M tcg ny_vessel_peer_input_not_printable_second \
        ny_vessel_peer_input_not_printable </dev/null
)
