# Build the same two independent Ny artifacts used by the single-profile
# proofs. Only the final link is booted. The intermediate kernel supplies
# five read-only ranges, never executable files or a second boot path.
selectable_assets=(ny-vessel-test.img {getkey,rot13}/{vessel.elf,vessel_rx.bin,plan/planner.bin,plan/planner.elf,symbols.txt,plan/symbols.txt})

# Use the kernel's final symbol table and .rodata dump, not object-file
# offsets. The digest and terminal return slot have fixed widths. Reject
# any range outside this section before copying it to the next build.
extract_linked_profile() (
    local out=$1 vessel=$2 planner=$3 base limit name prefix start end
    cd "$source_root/build/ny-plan"
    mkdir "$out"
    base=$(symbol_address kernel_rodata_start)
    limit=$(symbol_address kernel_rodata_end)
    (( 16#$limit - 16#$base == $(stat -c %s rodata.bin) ))
    for name in header payload code digest exit; do
        prefix=$planner
        case $name in
            header|payload) prefix=$vessel ;;
        esac
        prefix=x86_64_ny_${prefix}_${name}
        case $name in
            digest|exit)
                start=$(symbol_address "$prefix")
                if [[ $name == digest ]]; then end=$((16#$start + 32)); else end=$((16#$start + 8)); fi ;;
            *)
                start=$(symbol_address "${prefix}_start")
                end=$(symbol_address "${prefix}_end")
                end=$((16#$end)) ;;
        esac
        start=$((16#$start))
        (( start >= 16#$base && start < end && end <= 16#$limit ))
        dd if=rodata.bin of="$out/$name.bin" bs=1 skip="$((start - 16#$base))" count="$((end - start))" status=none
    done
    cd "$out"
    sha256sum {header,payload,code,digest,exit}.bin >slices.sha256
)

# Keep all GetKey references local to this immutable, separately named
# carrier. The regular planner, header and payload symbols still name ROT13.
append_key_profile() (
    cd "$source_root/build/ny-plan"
    cp "$1"/{header,payload,code,digest,exit}.bin .
    cat >>payload.S <<'ASM'
.section .rodata.ny_key,"a",@progbits
.balign 16
.global x86_64_ny_key_header_start, x86_64_ny_key_header_end
x86_64_ny_key_header_start:
.incbin "header.bin"
x86_64_ny_key_header_end:
.balign 16
.global x86_64_ny_key_payload_start, x86_64_ny_key_payload_end
x86_64_ny_key_payload_start:
.incbin "payload.bin"
x86_64_ny_key_payload_end:
.balign 16
.global x86_64_ny_key_code_start, x86_64_ny_key_code_end
x86_64_ny_key_code_start:
.incbin "code.bin"
x86_64_ny_key_code_end:
.balign 8
.global x86_64_ny_key_digest, x86_64_ny_key_exit
x86_64_ny_key_digest:
.incbin "digest.bin"
x86_64_ny_key_exit:
.incbin "exit.bin"
ASM
)

# Each build owns its private source tree and cleanup trap. Finish all
# comparisons and retain the evidence before that tree is retired.
seal_selectable_profile() (
    local parent=$run
    profile=$1
    run=$parent/$profile
    mkdir "$run"
    source "$src/plan/package.sh"
    sha256sum "$src"/{"$profile.S",vessel.sh,plan/selectable.sh} >"$run/toolchain.txt"
    prepare_vessel
    prepare_planned_peer
    if [[ $profile == rot13 ]]; then
        append_key_profile "$parent/getkey/plan/linked"
        image_command=ny-selectable-peer-image
    fi
    build_planned_peer
    cd "$source_root"
    retain_vessel "$run"
    verify_planned_peer

    # verify_planned_peer already checked this profile's digest, terminal
    # return address, planner bytes, empty holes and all seven policy spans.
    # Compare the complete linked template and the inspected header as well.
    extract_linked_profile "$run/plan/linked" vessel plan
    cmp plan/linked/payload.bin vessel_rx.bin
    cmp plan/linked/code.bin plan/planner.bin
    objcopy -O binary -j .rodata.ny_vessel_header "$source_root/build/ny-vessel/payload.o" plan/header.bin
    [[ $(stat -c %s plan/header.bin) == 112 ]]
    cmp plan/linked/header.bin plan/header.bin
    if [[ $profile == getkey ]]; then
        [[ $(symbol_address vessel_mailbox_address) == 0000600000005000 ]]
        rm ny-vessel-test.img
    else
        extract_linked_profile "$run/plan/key" key key
        for name in header payload code digest exit; do
            cmp "plan/key/$name.bin" "$parent/getkey/plan/linked/$name.bin"
        done
        mv ny-vessel-test.img "$parent/"
    fi
    sha256sum vessel.elf vessel_rx.bin plan/planner.bin plan/planner.elf symbols.txt plan/symbols.txt >verified.sha256
)

seal_selectable_image() (
    seal_selectable_profile getkey
    seal_selectable_profile rot13
    cd "$run"
    sha256sum "${selectable_assets[@]}" >verified.sha256
    echo 'Verified both linked profile headers, templates, planners, digests and exit slots on one disk.'
)
