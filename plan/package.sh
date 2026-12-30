# Sourced by the Windows driver. Everything the proof builds, links
# or modifies lives under its private run directory.
case $profile in
    getkey)
        pin=2f27a4973bb8a036a1383daac8be8bb2f775d39da37da4e080ca6536e7432cea
        image_command=ny-planned-peer-image ;;
    rot13)
        pin=990842d8ea734d2756a2ec3636a9c09b88036e58295f02b244ee7f5c35ce49b7
        image_command=ny-filter-peer-image ;;
    *) echo "Unknown Windows planner profile: $profile" >&2; exit 2 ;;
esac

prepare_planned_peer() (
    cd "$root"
    local vessel=vessels/ny-vessel carrier=$source_root/build/ny-plan
    mkdir -p "$carrier"
    sha256sum "$src/plan"/{build.sh,entry.S,"$profile.ny",placement.ny,package.sh,planner.ld} >>"$run/toolchain.txt"
    bash "$src/plan/build.sh" "$run/plan" "$profile"
    nm -n "$run/plan/planner.elf" >"$run/plan/symbols.txt"
    cp "$run/plan/planner.bin" "$carrier/"
    local mailbox digest_bytes
    mailbox=$(cd "$run/plan" && symbol_address mailbox)

    # The peer's console and input paths call the freestanding runtime.
    # Keep its text on page one. Move the native display and link code
    # into the gap between PE sections in this private copy of the vessel.
    # Omit the unused fallback peer and its message from the serial build.
    sed -e '/^\.global anomalous_rite_display_fill$/i\.pushsection .text.ny_native_only,"ax",@progbits' \
        -e '/^\.global anomalous_rite_input_read$/i\.popsection' \
        -e '/^\.global anomalous_ny_vessel_peer_entry$/,/^\.section \.bss\.ny_vessel_state/{ /^\.section \.bss\.ny_vessel_state/!d; }' \
        -e "s/^\\.set vessel_mailbox_address, .*/.set vessel_mailbox_address, 0x$mailbox/" \
        "$root/$vessel/entry.S" >"$source_root/$vessel/entry.S"
    # Only ROT13 can receive an interrupted or short write. Preserve the
    # generic acknowledgment for every other operation and profile.
    if [[ $profile == rot13 ]]; then
        sed -i '1i.set anomalous_ny_compact_headers, 1' "$source_root/$vessel/entry.S"
        sed -i '/^anomalous_ny_vessel_console_return:$/,/^\.size anomalous_rite_console_write,/s/callq \.Lvessel_ack$/callq .Lrot13_console_ack/' "$source_root/$vessel/entry.S"
        [[ $(grep -Fc 'callq .Lrot13_console_ack' "$source_root/$vessel/entry.S") == 1 ]]
    fi
    cat "$src/$profile.S" >>"$source_root/$vessel/entry.S"
    sed -e '/anomalous_ny_vessel_compiledcode_start =/i\        *libnilruntime_freestanding.a:*(.text)\n        . = ALIGN(16);\n        KEEP(*(.'"$profile"'_code))\n        KEEP(*(.text.ny_peer_ack))\n        ASSERT(DEFINED(rot13_entry) ? ABSOLUTE(.) > rot13_entry + 288 : 1, "Missing ROT13 console adapter");\n        ASSERT(ABSOLUTE(.) <= anomalous_ny_vessel_image_start + 0x1000, "Windows peer text exceeds executable page");\n        KEEP(*(.text.ny_native_only))\n        . = ALIGN(16);' \
        -e '/anomalous_ny_vessel_compiledcode_end =/a\        . = '"$profile"'_entry + 0x1000;\n        KEEP(*(.'"$profile"'_imports))' \
        -e '/anomalous_ny_vessel_image_end =/i\    .ny_peer_policy anomalous_ny_vessel_image_start + 0x1f40 : { KEEP(*(.ny_peer_policy)) } :image' \
        "$root/$vessel/vessel.ld" >"$source_root/$vessel/vessel.ld"

    # The disk carries the planner, an approved digest and the terminal
    # return address. The executable arrives separately after boot.
    digest_bytes=$(echo "$pin" | sed -E 's/(..)/0x\1,/g; s/,$//')
    cat >"$carrier/payload.S" <<ASM
.section .rodata.ny_plan,"a",@progbits
.balign 16
.global x86_64_ny_plan_code_start, x86_64_ny_plan_code_end
x86_64_ny_plan_code_start:
.incbin "planner.bin"
x86_64_ny_plan_code_end:
.balign 8
.global x86_64_ny_plan_digest
x86_64_ny_plan_digest:
.byte $digest_bytes
.global x86_64_ny_plan_exit
x86_64_ny_plan_exit:
.quad planner_exit_return
.section .note.GNU-stack,"",@progbits
ASM
    printf '\nINPUT(build/ny-plan/payload.o)\n' >>"$source_root/boot/threshold/x86_64/kernel.ld"
)

build_planned_peer() (
    local carrier=$source_root/build/ny-plan return_address
    return_address=$(cd "$run/plan" && symbol_address planner_exit_return)
    cd "$carrier"
    as --64 --fatal-warnings --defsym "planner_exit_return=0x$return_address" -o payload.o payload.S
    cd "$source_root"
    "${xtask[@]}" "$image_command"
)

# Compare the final linked carrier with its original inputs. The carrier
# itself is temporary. Its offsets and hashes remain in the run directory.
verify_plan_carrier() (
    cd "$source_root/build"
    nm -n kernel.elf | awk '$3 ~ /^(kernel_rodata_(start|end)|x86_64_ny_(plan_|key_|vessel_(header|payload)_))/' >ny-plan/symbols.txt
    objcopy -O binary -j .rodata kernel.elf ny-plan/rodata.bin
    cd ny-plan
    local base start end digest exit_slot actual
    base=$(symbol_address kernel_rodata_start)
    start=$(symbol_address x86_64_ny_plan_code_start)
    end=$(symbol_address x86_64_ny_plan_code_end)
    digest=$(symbol_address x86_64_ny_plan_digest)
    exit_slot=$(symbol_address x86_64_ny_plan_exit)
    (( 16#$end - 16#$start == $(stat -c %s "$run/plan/planner.bin") ))
    (( 16#$digest == ((16#$end + 7) & ~7) && 16#$exit_slot == 16#$digest + 32 ))
    cmp -n "$((16#$end - 16#$start))" -i "0:$((16#$start - 16#$base))" "$run/plan/planner.bin" rodata.bin
    actual=$(od -An -v -tx1 -j "$((16#$digest - 16#$base))" -N32 rodata.bin | tr -d '[:space:]')
    [[ $actual == "$pin" ]] || {
        echo 'Unexpected application digest in the boot image' >&2
        exit 1
    }
    read -r actual < <(od -An -tx8 -j "$((16#$exit_slot - 16#$base))" -N8 rodata.bin)
    [[ $actual == "$(cd "$run/plan" && symbol_address planner_exit_return)" ]]
    cp symbols.txt "$run/plan/carrier-symbols.txt"
)

verify_planned_peer() {
    verify_plan_carrier
    local base entry imports policy text_offset data_offset i target address name
    # This is a reviewed placement policy. Building it needs no PE file.
    local code_raw=1024 code_size=154 data_raw=1536 data_size=230 code_rva=4096 data_rva=8192
    local targets=(entry imports exit_process get_std_handle read_file set_console_mode write_file)
    local slots=(4 2 3 1 0)
    if [[ $profile == rot13 ]]; then
        code_size=288
        data_size=236
        targets[5]=sleep
        slots=(4 3 2 1 0)
    fi
    base=$(symbol_address anomalous_ny_vessel_image_start)
    entry=$(symbol_address "${profile}_entry")
    imports=$(symbol_address "${profile}_imports")
    policy=$(symbol_address "${profile}_policy")
    text_offset=$((16#$entry - 16#$base))
    data_offset=$((16#$imports - 16#$base))
    (( text_offset >= 0 && text_offset + code_size <= 4096 ))
    (( data_offset - text_offset == data_rva - code_rva ))
    (( data_offset >= 4096 && data_offset + data_size <= 0x1f40 ))
    local mailbox
    mailbox=$(symbol_address vessel_mailbox_address)
    [[ $mailbox == "$(cd plan && symbol_address mailbox)" ]]
    if [[ $profile == rot13 ]]; then
        # The first 16 writable bytes must precede the unused arena.
        # The full PE .data must fit between native state and mailbox.
        local state_end buffer stack_top
        state_end=$(symbol_address anomalous_ny_vessel_state_end)
        buffer=$(symbol_address rot13_data)
        stack_top=$(symbol_address rot13_stack_top)
        (( 16#$state_end <= 0x600000003400 && 16#$buffer >= 0x600000003400 ))
        (( 16#$buffer == 16#$entry + 8192 && 16#$buffer + 16 <= 0x600000004000 ))
        (( 16#$mailbox == 0x600000006000 && 16#$buffer + 8192 <= 16#$mailbox ))
        (( 16#$stack_top == 0x600000009000 ))
    fi
    # The peer must never branch into the non-executable second page,
    # including on a return from a native rite.
    for name in nyrt_str_length nyrt_mem_copy anomalous_rite_input_read anomalous_rite_console_write \
        anomalous_ny_vessel_{serial_peer_entry,input_return,console_return,exit_return}; do
        target=$(symbol_address "$name")
        (( 16#$target >= 16#$base && 16#$target < 16#$entry )) || {
            echo "Peer code on the wrong page: $name" >&2
            return 1
        }
    done
    (( 16#$policy - 16#$base == 0x1f40 && $(stat -c %s vessel_rx.bin) == 0x1fe8 ))
    cmp -n "$code_size" -i "0:$text_offset" /dev/zero vessel_rx.bin
    cmp -n "$data_size" -i "0:$data_offset" /dev/zero vessel_rx.bin

    # Reconstruct the expected transfers from the pinned layout and import
    # order. Compare every byte of the linked policy.
    for i in "${!targets[@]}"; do
        name=${profile}_${targets[i]}
        target=$(symbol_address "$name")
        read -r address < <(od -An -tx8 -j "$((0x1f40 + 8*i))" -N8 vessel_rx.bin)
        [[ $address == "$target" ]] || { echo "Unexpected policy address for $name" >&2; return 1; }
    done
    local delta=$((data_rva - code_rva))
    {
        echo "0 $code_raw 0 $code_size"
        for i in "${!slots[@]}"; do
            echo "1 $((8 * slots[i])) $((delta + 8*i)) 8"
        done
        echo "0 $((data_raw + 40)) $((delta + 40)) $((data_size - 40))"
    } >plan/expected-spans.txt
    od -An -v -tu4 -w16 -j "$((0x1f40 + 56))" -N112 vessel_rx.bin | awk '{$1=$1; print}' >plan/linked-spans.txt
    cmp plan/expected-spans.txt plan/linked-spans.txt
    sha256sum plan/planner.bin plan/planner.elf >>verified.sha256
    # The two independent user address spaces share this two-page window.
    [[ $(cd plan && symbol_address planner_entry) == "$base" ]]
    plan_trace_range="0x$base+0x2000"
    echo 'Verified the application digest and planner in kernel rodata, both empty template ranges and all seven transfers.'
}

# QEMU logs a translation block before it tries to run it. A host
# interruption can cancel that attempt and retry the identical block.
# Keep the raw log. Count the retry once only when both host block and
# guest PC match the intervening stop record and the full trace repeats.
executed_blocks() {
    awk '
        retry {
            if ($0 != pending) exit 1
            retry = 0
            next
        }
        /^Stopped execution of TB chain before / {
            if (!pending || NF != 8 || $7 != host || $8 != pc) exit 1
            retry = 1
            next
        }
        {
            if (pending) print pending
            pending = ""
            if ($1 != "Trace") { print; next }
            pending = $0
            host = $3
            split($4, fields, "/")
            pc = "[" fields[2] "]"
        }
        END {
            if (retry) exit 1
            if (pending) print pending
        }
    ' "$1" || { echo "Unmatched TCG stop or retry in $1" >&2; return 1; }
}

# Ny and the planner use the same entry address. Identify the planner by
# its final submission and count only its own block of execution. Keep
# both the original TCG log and the two slices used for counting.
verify_planned_visits() (
    local first last start submit name spans=7 read_failed=${3:-0} write_failed=${4:-0} write_short=${5:-0}
    local stream=${6:-0}
    case $read_failed/$write_failed/$write_short/$stream in
        0/0/0/1) [[ $profile == rot13 && -z ${1:-} && ${2:-} =~ ^[1-9][0-9]*$ ]] || exit 1 ;;
        0/0/0/0) [[ -n ${1:-} || ${2:-} == 1 || ${2:-} == 2 ]] || exit 1 ;;
        1/0/0/0) [[ $profile == rot13 && -z ${1:-} && ${2:-} == 1 ]] || exit 1 ;;
        0/1/0/0) [[ $profile == rot13 && -z ${1:-} && ${2:-} == 2 ]] || exit 1 ;;
        0/0/1/0) [[ $profile == rot13 && -z ${1:-} && ( ${2:-} == 2 || ${2:-} == 3 ) ]] || exit 1 ;;
        *) echo 'Invalid Windows I/O outcome' >&2; exit 1 ;;
    esac
    case ${1:-} in
        ny_plan_selection_invalid|ny_plan_selection_failed|\
        ny_plan_frame_invalid|ny_plan_length_invalid|ny_plan_trailer_invalid|ny_plan_transfer_failed)
            # A framing failure must precede all activity in the user window.
            [[ -f $trace && ! -s $trace ]] || { echo 'Expected an empty user trace' >&2; exit 1; }
            exit 0 ;;
        ny_plan_declined) spans=0 ;;
        ny_plan_policy_mismatch|ny_plan_digest_mismatch|'') ;;
        ny_vessel_peer_input_length|ny_vessel_peer_input_not_printable|ny_vessel_peer_input_failed)
            [[ $profile == rot13 ]] ;;
        *) echo "Unexpected planner refusal $1" >&2; exit 1 ;;
    esac
    start=$(cd plan && symbol_address planner_entry)
    submit=$(cd plan && symbol_address planner_submit)
    read -r first last < <(awk -v start="/$start/" -v submit="/$submit/" '
        index($0, start) { entry = NR }
        index($0, submit) { count++; first = entry; last = NR }
        END { if (count == 1 && first && first < last) print first, last }
    ' "$trace") || { echo 'Missing or ambiguous Ny planner execution' >&2; exit 1; }
    sed -n "${first},${last}p" "$trace" >"plan/$trace"
    (
        cd plan
        require_visits planner_entry 1
        require_visits __ny_entry 1
        require_visits planner_span "$spans"
        require_visits planner_submit 1
    )
    tail -n "+$((last+1))" "$trace" >"after-$trace"
    trace=after-$trace
    if [[ -n ${1:-} ]]; then
        require_visits anomalous_ny_vessel_serial_peer_entry 0
        require_visits "${profile}_entry" 0
        exit 0
    fi
    require_visits anomalous_ny_vessel_serial_peer_entry 1
    require_visits "${profile}_entry" 1
    require_visits "${profile}_get_std_handle" 2
    # A stream has one successful read and one write per accepted line.
    local deliveries=$2
    if [[ $profile == rot13 ]]; then
        # Sleep precedes each WriteFile. A failed write exits immediately,
        # without returning to ReadFile for a final EOF.
        require_visits rot13_read_file "$((deliveries + 1 - write_failed))"
        require_visits rot13_sleep "$deliveries"
        require_visits rot13_read_failed "$read_failed"
        require_visits rot13_write_failed "$write_failed"
        require_visits rot13_write_short "$write_short"
        require_visits rot13_read_after_short "$((write_short && deliveries == 3))"
        require_visits rot13_stream_read "$((stream * deliveries))"
        require_visits rot13_eof "$((1 - read_failed - write_failed))"
    else
        require_visits getkey_read_file 1
        require_visits getkey_set_console_mode 1
    fi
    for name in read_returned write_file write_returned; do
        require_visits "${profile}_$name" "$deliveries"
    done
    require_visits "${profile}_exit_process" 1
)

# Repeat the boot with the same disk. Framing cases change the header,
# truncate the body or change the trailer. Private copies exercise section
# placement, full-width thunks, name resolution, policy and file identity.
verify_plan_refusals() (
    cd "$run"
    local boot=${1:-boot_peer}
    local reason table variant lookup=1632 name=0x6a0 expected=97
    if [[ $profile == rot13 ]]; then
        lookup=1648
        name=0x6b0
        expected=N
    fi
    for reason in ny_plan_frame_invalid ny_plan_length_invalid ny_plan_trailer_invalid ny_plan_transfer_failed \
                  ny_plan_declined ny_plan_policy_mismatch ny_plan_digest_mismatch; do
        sha256sum --status -c "$profile.sha256"
        variant=$run/$profile.exe
        case $reason in
            ny_plan_declined|ny_plan_policy_mismatch|ny_plan_digest_mismatch)
                variant=$run/plan/$reason.bin
                cp "$profile.exe" "$variant" ;;
        esac
        case $reason in
            ny_plan_declined)
                # Unknown import name. The planner must offer zero transfers.
                printf 'X' | dd of="$variant" bs=1 seek=$((name)) conv=notrunc status=none ;;
            ny_plan_policy_mismatch)
                # Swap the first two imports in both tables. A name-based
                # resolver produces seven transfers that disagree with policy.
                for table in 1536 "$lookup"; do
                    {
                        dd if="$profile.exe" bs=1 skip=$((table+8)) count=8 status=none
                        dd if="$profile.exe" bs=1 skip="$table" count=8 status=none
                    } | dd of="$variant" bs=1 seek="$table" conv=notrunc status=none
                done ;;
            ny_plan_digest_mismatch)
                # Change the first code byte, leaving the entire plan intact.
                printf '\0' | dd of="$variant" bs=1 seek=1024 conv=notrunc status=none ;;
        esac
        "$boot" A "$expected" 96M tcg "$reason" "$variant"
    done
    # Both profiles put the second section header at file offset 512.
    # Moving .rdata onto the code RVA must fail before the first span.
    variant=$run/plan/ny_plan_declined_rdata.bin
    cp "$profile.exe" "$variant"
    printf '\x00\x10\x00\x00' | dd of="$variant" bs=1 seek=524 conv=notrunc status=none
    "$boot" A "$expected" 96M tcg ny_plan_declined "$variant" ny_plan_declined_rdata

    # Both tables still agree. The name RVA itself must fit a DWORD.
    variant=$run/plan/ny_plan_declined_thunk.bin
    cp "$profile.exe" "$variant"
    for table in 1536 "$lookup"; do
        printf '\x80' | dd of="$variant" bs=1 seek=$((table+7)) conv=notrunc status=none
    done
    "$boot" A "$expected" 96M tcg ny_plan_declined "$variant" ny_plan_declined_thunk
    sha256sum plan/ny_plan_{declined,declined_rdata,declined_thunk,policy_mismatch,digest_mismatch}.bin \
        >plan/refusal-inputs.sha256
    if [[ $profile == rot13 ]]; then
        for reason in ny_vessel_peer_input_length ny_vessel_peer_input_not_printable ny_vessel_peer_input_failed; do
            "$boot" A N 96M tcg "$reason"
        done
    fi
)
