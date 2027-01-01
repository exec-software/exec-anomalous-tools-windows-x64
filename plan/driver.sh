# Shared disk packaging, serial delivery and trace checks for the two
# opt-in Windows console proofs. The caller selects a profile explicitly.
source "$src/vessel.sh"
source "$src/plan/package.sh"

# Read a local path before changing directory, or unpack just the reviewed
# member of the publisher archive. Both paths verify the same release pin.
# Leave the caller in its private evidence directory.
acquire_release() {
    local file=$1 archive archive_pin limit
    if [[ -n $file ]]; then
        [[ -f $file ]]
        head -c 9865 -- "$file" >"$run/$profile.exe"
        cd "$run"
    else
        case $profile in
            getkey)
                archive=getkey64.zip
                archive_pin=29db97aafbd4f61b911ce36864ed70966c558a051cccf0c96653bc72aecfd79c
                limit=5645 ;;
            rot13)
                archive=exefiles.zip
                archive_pin=36744cdec89c29b59c15b09ac78da8733064ce05194cd5da6f478bfd7393ef0a
                limit=2172956 ;;
        esac
        cd "$run"
        curl -fsS --proto '=https' --max-time 45 --max-filesize "$limit" \
            "https://static.ltr-data.se/files/win64/$archive" -o "$archive"
        echo "$archive_pin  $archive" | sha256sum -c -
        unzip -p "$archive" "$profile.exe" >"$profile.exe"
    fi
    echo "$pin  $profile.exe" >"$profile.sha256"
    sha256sum -c "$profile.sha256"
}

# The loader build is independent of the publisher file and hosted SDK.
seal_image() {
    prepare_vessel
    prepare_planned_peer
    build_planned_peer
    cd "$source_root"
    retain_vessel "$run"
    verify_planned_peer
    sha256sum symbols.txt plan/symbols.txt >>verified.sha256
}

prepare_disk() {
    if [[ $mode == launch || $mode == live-launch ]]; then
        # Copy exactly the known data files into the new run. Never execute a
        # host program from the supplied directory or interpret its manifest.
        mkdir plan
        assets=(vessel.elf vessel_rx.bin ny-vessel-test.img plan/planner.bin plan/planner.elf symbols.txt plan/symbols.txt)
        for asset in "${assets[@]}"; do
            [[ -f "$bundle/$asset" ]]
            cp -- "$bundle/$asset" "$asset"
        done
        sha256sum "${assets[@]}" >verified.sha256
        cmp verified.sha256 "$bundle/verified.sha256"
        plan_trace_range="0x$(symbol_address anomalous_ny_vessel_image_start)+0x2000"
        qemu-system-x86_64 --version >>toolchain.txt
        source_root=$root
        export CARGO_TARGET_DIR="$root/build/windows-x64/host"
        xtask=(cargo run --quiet --locked --package xtask --)
    else
        seal_image
    fi
    sha256sum --status -c "$profile.sha256"
}

# One versioned envelope on COM1. A second, separate handshake supplies
# application input only after the guest accepts the complete application.
send_image() {
    case $1 in
        ny_plan_frame_invalid) printf 'NYI2\x88\x26\0\0'; return ;;
        ny_plan_length_invalid) printf 'NYI1\x89\x26\0\0'; return ;;
    esac
    printf 'NYI1\x88\x26\0\0'
    if [[ $1 == ny_plan_transfer_failed ]]; then head -c 200 -- "$2"; return; fi
    cat -- "$2"
    case ${3:-}/$1 in
        */ny_plan_trailer_invalid) printf 'END2' ;;
        NYR1/ny_plan_selection_early) printf 'END1NYN1\x02' ;;
        *) printf 'END1' ;;
    esac
}

# Independent host expectation. Only input bytes are sent to the guest.
expected_output() {
    printf '%s' "$1" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
}

hex_text() {
    printf '%s' "$1" | od -An -v -tx1 | tr -d '[:space:]'
}

# Keep terminal line editing, including Backspace and Ctrl-D. For pipes,
# read with a NUL delimiter so binary bytes cannot disappear silently.
# All bytes share one deadline. An empty line or EOF closes the input.
read_live_line() {
    local capacity=$1 deadline=$((SECONDS + 30)) byte remaining status
    local unit=bytes
    if (( capacity == 1 )); then unit=byte; fi
    if [[ -t 0 || ${streaming:-0} == 0 ]]; then
        printf 'Next input (up to %d printable ASCII %s, Enter for EOF): ' "$capacity" "$unit" >&2
    fi
    second=''
    if [[ -t 0 ]]; then
        status=0
        IFS= read -r -t 30 second || status=$?
        if (( status > 1 )); then
            echo 'Timed out waiting for the next input.' >&2
            return 2
        fi
        if [[ $second == *[![:print:]]* || ${#second} -gt $capacity ]]; then
            echo "Expected at most $capacity printable ASCII $unit." >&2
            return 2
        fi
        return 0
    fi
    while :; do
        remaining=$((deadline - SECONDS))
        status=0
        if (( remaining > 0 )); then
            IFS= read -r -d '' -n 1 -t "$remaining" byte || status=$?
        fi
        if (( remaining <= 0 || status > 1 )); then
            echo 'Timed out waiting for the next input.' >&2
            return 2
        fi
        if (( status == 1 )) || [[ $byte == $'\n' ]]; then return 0; fi
        if [[ $byte != [[:print:]] || ${#second} -ge $capacity ]]; then
            echo "Expected at most $capacity printable ASCII $unit." >&2
            return 2
        fi
        second+=$byte
    done
}

# The verified first write is already visible. Only then may the host
# prompt for a second line. Return an empty frame on local input errors
# so the guest can still perform its normal EOF and release sequence.
continue_filter() {
    local message=$1 capacity=${#key} prefix hex preview
    prefix='{"schema":1,"event":"kernel.ny_vessel.peer.waiting","level":"info","sequence":2,"delivery_sequence":1,"capacity":'"$capacity"',"output_hex":"'
    if [[ $sent != 2 || $message != "$prefix$(hex_text "$expected")"'"}' ]]; then
        echo 'Unexpected ROT13 wait record' >&2
        exit 1
    fi
    hex=${message#"$prefix"}
    printf -v preview '%b' "$(printf '%s' "${hex:0:capacity*2}" | sed 's/../\\x&/g')"
    printf 'ROT13 first write: %s\n' "$preview"
    # The first program's supervised reply never consumes the second
    # program's stdin. On a failed write the second read succeeds, but
    # the expected console bytes must still end with the first write.
    case ${2:-prompt} in
        read_failed) printf '\xff' >&"$in"; return ;;
        queued) printf '\xffNYN1\x01' >&"$in"; return ;;
        eof) printf '\0' >&"$in"; return ;;
        write_failed|write_short|write_continue|write_control)
            local tag= trailer=
            case $2/$visit_label in
                write_continue/ny_vessel_peer_input_length_ordinary) printf '\xfc' >&"$in"; return ;;
                write_continue/ny_vessel_peer_input_early) trailer=$'\x01E' ;;
                write_continue/*) ;; # A queued selector follows the final answer.
                write_short/ny_vessel_peer_input_length_ordinary) printf '\xfd' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_length_zero) printf '\xfd\0\x02' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_length_equal) printf '\xfd\x02\x02' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_length_excess) printf '\xfd\x03\x02' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_length_empty) printf '\xfd\x01\0' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_length) printf '\xfd\x01\x03' >&"$in"; return ;;
                write_short/ny_vessel_peer_input_not_printable) printf '\xfd\x01\x02C\n' >&"$in"; return ;;
                write_failed/ny_vessel_peer_input_length_ordinary) printf '\xfe' >&"$in"; return ;;
                write_failed/ny_vessel_peer_input_length_zero) printf '\xfe\0' >&"$in"; return ;;
                write_failed/ny_vessel_peer_input_length) printf '\xfe\x03' >&"$in"; return ;;
                write_failed/ny_vessel_peer_input_not_printable) printf '\xfe\x01\n' >&"$in"; return ;;
                */ny_plan_selection_early) trailer=$'NYN1\x01' ;;
            esac
            second=$supplied_reply
            deliveries=2
            if [[ $2 == write_failed ]]; then
                tag=$'\xfe'
            elif [[ $2 == write_short || $2 == write_continue ]]; then
                # Send the accepted count and the complete second input.
                # The output device commits only the transformed prefix.
                if [[ $2 == write_short ]]; then tag=$'\xfd'; else tag=$'\xfc'; fi
                printf -v tag '%s%b' "$tag" "\\$(printf '%03o' "$short_count")"
                expected+=$(expected_output "${second:0:short_count}")
            else
                expected+=$(expected_output "$second")
            fi
            printf '%s%b%s%s' "$tag" "\\$(printf '%03o' "${#second}")" "$second" "$trailer" >&"$in"
            return ;;
    esac
    case $refusal in
        ny_vessel_peer_input_length) printf '\x03' >&"$in" ;;
        ny_vessel_peer_input_not_printable) printf '\x01\n' >&"$in" ;;
        ny_vessel_peer_input_failed) printf '\x02A' >&"$in" ;;
        '')
            if ! read_live_line "$capacity"; then
                input_error=1
                second=''
            fi
            printf '%b%s' "\\$(printf '%03o' "${#second}")" "$second" >&"$in"
            if [[ -n $second ]]; then
                deliveries=2
                expected+=$(expected_output "$second")
            fi ;;
        *) echo "Unexpected live refusal $refusal" >&2; exit 1 ;;
    esac
}

# The third input must remain on the host until the guest has acknowledged
# the exact committed prefix and advertised the smaller read capacity.
continue_after_short() {
    local prefix trailer= committed
    committed=$(expected_output "${second:0:short_count}")
    prefix='{"schema":1,"event":"kernel.ny_vessel.peer.waiting","level":"info","sequence":4,"delivery_sequence":2,"capacity":'"$short_count"',"output_hex":"'
    if [[ $sent != 3 || $1 != "$prefix$(hex_text "$committed")"'"}' ]]; then
        echo 'Unexpected ROT13 short-write wait record' >&2
        exit 1
    fi
    printf 'ROT13 short write: %s\n' "$committed"
    case $visit_label in
        ny_vessel_peer_input_length_zero) printf '\0' >&"$in"; return ;;
        ny_vessel_peer_input_length) printf '\x02' >&"$in"; return ;;
        ny_vessel_peer_input_not_printable) printf '\x01\n' >&"$in"; return ;;
        ny_vessel_peer_input_failed) printf '\x01' >&"$in"; return ;;
        ny_plan_selection_early) trailer=$'NYN1\x01' ;;
    esac
    deliveries=3
    expected+=$(expected_output "$supplied_next")
    printf '%b%s%s' "\\$(printf '%03o' "${#supplied_next}")" "$supplied_next" "$trailer" >&"$in"
}

# Only the selectable disk requests this exchange. The first byte
# after the tag is a binary profile identifier.
send_selection() {
    case $2/$1 in
        NYS1/ny_plan_selection_invalid_version) printf 'NYS2\x01' ;;
        NYS1/ny_plan_selection_invalid_id) printf 'NYS1\x03' ;;
        NYS1/ny_plan_selection_failed) printf 'NYS1' ;;
        *)
            case $profile in
                getkey) printf '%s\x01' "$2" ;;
                rot13) printf '%s\x02' "$2" ;;
            esac ;;
    esac
}

# Each session owns a single QEMU process. Its
# descriptors stay open across all exchanges until the terminal status.
start_peer_guest() {
    local options=() lifetime=${1:-120}
    if [[ $accel == tcg ]]; then
        options=(-d exec,nochain -dfilter "$plan_trace_range" -D "$trace")
    else
        options=(-cpu host)
    fi
    # The UART is reset at boot. Wait until the kernel has initialized it
    # and announced readiness. Every case boots the same loader disk.
    # A stream uses a per-record deadline in exchange_peer instead of a
    # wall-clock limit on the whole conversation. timeout 0 disables it.
    coproc guest {
        exec timeout "$lifetime" qemu-system-x86_64 -machine q35 -accel "$accel" -m "$memory" \
            -drive "format=raw,file=$image,snapshot=on" \
            -nic none -no-reboot -display none -monitor none -serial stdio \
            -device isa-debug-exit,iobase=0xf4,iosize=0x04 "${options[@]}"
    }
    pid=$guest_PID
    trap 'kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :' EXIT
    exec {out}<&"${guest[0]}" {in}>&"${guest[1]}"
}

# Keep the full transcript across exchanges. A pair resumes after task
# retirement. Recovery resumes only after a verified image refusal.
exchange_peer() {
    local protocol=$1 line streaming=0
    if [[ $protocol == NYL1 || $protocol == NYT1 || $protocol == NYU1 ]]; then streaming=1; fi
    local offer='{"schema":1,"event":"kernel.ny_vessel.select","level":"info","protocol":"NYS1","profiles":2}'
    local selected='{"schema":1,"event":"kernel.ny_vessel.selected","level":"info","profile":"'"$profile"'"}'
    local accepted='{"schema":1,"event":"kernel.ny_vessel.image.accepted","level":"info","transport":"com1","input_bytes":9864,"sha256":"'"$pin"'"}'
    while :; do
        IFS= read -r -t 120 line <&"$out" || {
            if (( $? > 128 )); then
                echo 'Timed out waiting for a guest serial record.' >&2
                exit 1
            fi
            break
        }
        printf '%s\n' "$line" >>"$serial"
        if [[ $protocol == NYR1 && $line == *'"event":"kernel.ny_vessel.image.refused"'* ]]; then
            [[ $selection == confirmed && $sent == 1 && -n $first_reason ]]
            require_recovery_record "${line%$'\r'}"
            selection=refused
        elif [[ $protocol == NYR1 && ${line%$'\r'} == "$retry_prompt" ]]; then
            [[ $selection == refused ]] || { echo 'Premature retry prompt' >&2; exit 1; }
            selection=retry
            return
        elif [[ ( $protocol == NYP1 || $protocol == NYF1 || $protocol == NYT1 ) &&
                ${line%$'\r'} == "$next_prompt" ]]; then
            if (( sent != 2 + live || (streaming && !closed) )); then
                echo 'Premature second prompt' >&2
                exit 1
            fi
            selection=next
            return
        elif [[ $selection == pending && ${line%$'\r'} == "$offer" ]]; then
            send_selection "$visit_label" "$protocol" >&"$in"
            selection=sent
        elif [[ $selection == sent && ${line%$'\r'} == "$selected" ]]; then
            selection=confirmed
        elif [[ $sent == 0 && $line == *'"event":"kernel.ny_vessel.ready"'* ]]; then
            if [[ $selection != single && $selection != confirmed ]]; then
                echo "Missing selection acknowledgment for $profile" >&2
                exit 1
            fi
            send_image "$refusal" "$application" "$protocol" >&"$in"
            sent=1
        elif [[ $sent == 1 && ${line%$'\r'} == "$accepted" ]]; then
            if [[ $protocol == NYR1 && -n $first_reason ]]; then
                echo 'Unexpected admission of the first offer' >&2
                exit 1
            fi
            if (( streaming )); then
                start_stream
                sent=2
                continue
            fi
            if (( live )); then
                printf '%b%s' "\\$(printf '%03o' "$((128 + ${#key}))")" "$key" >&"$in"
                sent=2
                continue
            fi
            case $refusal in
                ny_plan_selection_early) printf '%sNYN1\x02' "$key" >&"$in" ;;
                ny_vessel_peer_input_length) printf '\x21' >&"$in" ;;
                # A valid first chunk cannot admit a malformed second one.
                ny_vessel_peer_input_not_printable) printf '\x11ABCDEFGHIJKLMNOP\n' >&"$in" ;;
                ny_vessel_peer_input_failed) printf '\x11ABCDEFGHIJKLMNOP' >&"$in" ;;
                '')
                    if [[ $profile == rot13 ]]; then
                        printf '%b' "\\$(printf '%03o' "${#key}")" >&"$in"
                    fi
                    printf '%s' "$key" >&"$in" ;;
                *) echo "Unexpected admission for $refusal" >&2; exit 1 ;;
            esac
            sent=2
        elif [[ $streaming == 1 && $line == *'"event":"kernel.ny_vessel.peer.stream"'* ]]; then
            continue_stream "${line%$'\r'}"
        elif (( live )) && [[ $line == *'kernel.ny_vessel.peer.waiting'* ]]; then
            if [[ $live == 2 && $sent == 3 ]]; then
                continue_after_short "${line%$'\r'}"
            else
                continue_filter "${line%$'\r'}" "${2:-prompt}"
            fi
            sent=$((sent + 1))
        fi
    done
    if [[ -n $line ]]; then
        printf '%s' "$line" >>"$serial"
        echo "Truncated guest serial record in $serial" >&2
        exit 1
    fi
}

report_peer() {
    # Display the verified guest values, independently of the test inputs.
    local echo_byte actual_exit echo_char output_hex output
    actual_exit=$(sed -n '/"run":"peering"/s/.*"code":\([0-9]*\).*/\1/p' "$serial")
    if [[ $profile == rot13 ]]; then
        # The verifier checked each write separately. Reassemble stdout in commit order.
        output_hex=$(sed -nE '/"event":"kernel\.ny_vessel\.peer\.(committed|write_short)"/s/.*"output_hex":"([0-9a-f]*)".*/\1/p' "$serial" | tr -d '\n')
        # A short write can commit 15 bytes after the first 16, then
        # admit one last read of at most those same 15 bytes.
        [[ $output_hex =~ ^([0-9a-f]{2}){1,46}$ && $actual_exit == "${1:-0}" ]]
        printf -v output '%b' "$(printf '%s' "$output_hex" | sed 's/../\\x&/g')"
        [[ $output == "$expected" ]]
        printf '%s' "$output" >"stdout-$visit_label.bin"
        if (( input_error )); then exit 2; fi
        printf 'ROT13 (%s %s) printed %s and exited %d\n' "$accel" "$memory" "$output" "$actual_exit" | tee -a results.txt
        return 0
    fi
    echo_byte=$(sed -n '/"event":"kernel.ny_vessel.peer.committed"/s/.*"output_byte":\([0-9]*\).*/\1/p' "$serial")
    [[ $echo_byte == "$input" && $actual_exit == "$expected" ]]
    printf -v echo_char '%b' "\\$(printf '%03o' "$echo_byte")"
    printf 'GetKey (%s %s) echoed %q and exited %d\n' "$accel" "$memory" "$echo_char" "$actual_exit" | tee -a results.txt
}

# Keep the mode separate from the first application input, which may
# itself be any printable string within the profile's length limit.
boot_peer() {
    boot_profile single "$@"
}

boot_selected_peer() {
    boot_profile pending "$@"
}

boot_profile() (
    local selection=$1
    shift
    local key=$1 expected=$2 memory=$3 accel=$4 input rc=0 sent=0
    local live=0 second= input_error=0 deliveries=1
    local label reference=65 verifier=verify-ny-sectioned-peer-transcript
    if [[ $profile == rot13 ]]; then
        verifier=verify-ny-filter-peer-transcript
        input=$key
        label=$(hex_text "$key")
        reference=41
        case ${mode:-} in
            live|live-launch|live-smoke)
                live=1
                label=live-$label
                reference=live-4142
                verifier=verify-ny-live-filter-peer-transcript ;;
            *) deliveries=$(( (${#key} + 15) / 16 )) ;;
        esac
    else
        input=$(printf '%d' "'$key")
        label=$input
    fi
    local refusal=${5:-} application=${6:-$profile.exe} image=ny-vessel-test.img
    if [[ $selection == pending ]]; then
        image=../ny-vessel-test.img
        verifier=${verifier/verify-ny-/verify-ny-selected-}
    fi
    local visit_label=$accel-$memory-$label
    if [[ -n $refusal ]]; then
        # Keep separate evidence for layouts that share a refusal reason.
        visit_label=${7:-$refusal}
    fi
    local trace=execution-$visit_label.log serial=serial-$visit_label.log
    local pid in out
    start_peer_guest
    exchange_peer NYS1
    wait "$pid" || rc=$?
    trap - EXIT
    if [[ $accel == tcg ]]; then
        executed_blocks "$trace" >"blocks-$visit_label.log"
        trace=blocks-$visit_label.log
    fi
    if [[ -n $refusal ]]; then
        # An invalid continuation must preserve the first write and
        # complete teardown. Earlier refusals must prevent peer entry.
        local stop=ready frames=1
        if [[ $refusal == ny_plan_selection_* ]]; then
            [[ $selection == sent ]]
            stop=select
            frames=0
        elif (( live )); then
            stop=released
            frames=3
        elif [[ $refusal == ny_vessel_peer_input_* ]]; then
            stop=image.accepted
            frames=2
        fi
        [[ $rc == 35 && $sent == "$frames" ]] || { echo "Expected a guest refusal for $refusal" >&2; exit 1; }
        {
            sed '/"event":"kernel.ny_vessel.'"$stop"'"/q' "serial-tcg-96M-$reference.log"
            printf '{"schema":1,"event":"kernel.ny_vessel.failed","level":"fatal","reason":"%s"}\r\n' "$refusal"
        } | cmp - "$serial"
        if (( live )); then
            verify_planned_visits '' 1
            echo "Guest refused $refusal after one write and release" | tee -a plan/refusals.txt
        else
            verify_planned_visits "$refusal"
            echo "Guest refused $refusal before peer entry${7:+ ($visit_label)}" | tee -a plan/refusals.txt
        fi
        exit 0
    fi
    if (( rc != 33 || sent != 2 + live )); then
        echo "QEMU failed for $visit_label with status $rc. See $run/$serial" >&2
        exit 1
    fi
    local inputs=("$input")
    if (( live )); then inputs+=("$second"); fi
    (cd "$source_root" && "${xtask[@]}" "$verifier" "$run/$serial" "${inputs[@]}" "$expected")
    grep -Fq "\"image_bytes\":$(stat -c %s vessel_rx.bin)," "$serial"
    if [[ $accel == tcg ]]; then
        if (( live )); then
            # Keep the trace counts in visits.txt without mixing them into the dialogue.
            verify_planned_visits "$refusal" "$deliveries" >/dev/null
        else
            verify_planned_visits "$refusal" "$deliveries"
        fi
    fi
    report_peer
)
