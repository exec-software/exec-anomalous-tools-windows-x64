#!/usr/bin/env bash
# This proof only builds the checked-in client. No caller-supplied images.
set -euo pipefail
if [[ $# != 1 || ( $1 != inspect && $1 != guest && $1 != wine ) ]]; then
    echo 'usage: tools/windows-x64/proof.sh inspect|guest|wine' >&2
    exit 2
fi
mode=$1
root=$(cd "$(dirname "$0")/../.." && pwd -P)
src=$root/tools/windows-x64
sdk=$(cd "${NY_RUNTIME_DIR:?set NY_RUNTIME_DIR to a hosted NIL SDK with checked binary readers}" && pwd -P)
mkdir -p "$root/build/windows-x64"
run=$(mktemp -d "$root/build/windows-x64/run.XXXXXXXX")
echo "Windows x64 evidence: $run"
cd "$run"
{
    clang-18 --version
    lld-link-18 --version
    sha256sum "$src"/{client.c,kernel32.def,bridge.S,inspect.ny,proof.sh,vessel.sh} "$sdk"/{nilcompiler,nilinterpreter}
} >toolchain.txt
"$sdk/nilcompiler" --quiet --no-bundle -I "$sdk/nilstd" -o inspect.nil "$src/inspect.ny"
inspect=("$sdk/nilinterpreter" --no-ai --strict-bounds --memory-mode=safe "$run/inspect.nil" --)
llvm-dlltool-18 -m i386:x86-64 -d "$src/kernel32.def" -l kernel32.lib

# Independent identities couple the bridge's stack slot, message location
# and RIP-relative addressing to reviewed machine code. Inspection alone
# never authorizes execution.
build_client() (
    local profile=$1 digest=$2 layout=$3
    shift 3
    mkdir "$run/$profile"
    cd "$run/$profile"
    clang-18 --target=x86_64-pc-windows-msvc -std=c11 -Oz -ffreestanding -fno-builtin \
        -fno-stack-protector -fno-unwind-tables -fno-asynchronous-unwind-tables \
        -mgeneral-regs-only -Wall -Wextra -Werror "$@" -c "$src/client.c" -o client.obj
    lld-link-18 /nologo /nodefaultlib /machine:x64 /entry:windows_entry /subsystem:console \
        /fixed /timestamp:0 /merge:.rdata=.text /out:client.exe client.obj ../kernel32.lib
    llvm-readobj-18 --file-headers --sections --coff-imports client.exe >headers.txt
    llvm-objdump-18 -d client.exe >client.disassembly
    "${inspect[@]}" --self-test client.exe
    "${inspect[@]}" client.exe >layout.txt
    sha256sum client.exe >client.sha256
    echo "$profile: $(<layout.txt)"
    if [[ $(<layout.txt) != "$layout" || $(<client.sha256) != "$digest  client.exe" ]]; then
        echo "Unreviewed Windows $profile fixture. Inspect $PWD before updating any pin." >&2
        exit 1
    fi
)

build_client console a25391a7fc0c1da4c2b1c5087f2dab84d5e66b1ef81fcb35594ade8c482576fd '512 264 0 168 176'
build_client close_stdout 8712fb12dda7c84cb9f1bc7189218588374e6c4bd9d5bad9335991770a4c3f24 \
    '512 504 0 384 392 368 376' -Dwindows_handles
build_client close_stderr 95b9f6d3d344a2671e8e5c15db991f930a68257f982228eb0f59dfd66e622dad \
    '512 504 0 384 392 368 376' -Dwindows_handles -Dwindows_close_stderr
if [[ $mode == wine ]]; then
    # Keep the Anomalous-only pointer and width refusals out of Wine.
    wine --version >>"$run/toolchain.txt"
    export WINEPREFIX="$run/prefix" WINEARCH=win64 DISPLAY= WINEDEBUG=-all
    export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
    trap 'rm -rf -- "$run/prefix"' EXIT
    for profile in console close_stdout close_stderr; do
        cd "$run/$profile"
        status=0
        # Wine reports prefix creation on the first launch. The subsequent
        # two launches require exact bytes on both redirected streams.
        error=stderr.bin
        if [[ $profile == console ]]; then error=wine.log; fi
        timeout 60 wine ./client.exe >stdout.bin 2>"$error" || status=$?
        if [[ $status != 23 ]]; then
            echo "Expected Wine status 23 for $profile, received $status. See $PWD/$error" >&2
            exit 1
        fi
        if [[ $profile == close_stdout ]]; then
            test ! -s stdout.bin
            printf '%s' 'ny saw the rite succeed' | cmp - stderr.bin
        else
            printf '%s' 'ny saw the rite succeed' | cmp - stdout.bin
            if [[ $profile == close_stderr ]]; then test ! -s stderr.bin; fi
        fi
        echo "Wine $profile returned 23 and wrote the expected 23 bytes."
    done
    timeout 30 wineserver -w
    exit 0
fi
build_client refusals 62cca687eadff9f434c219f6ca14e07f730fd925072c02f992e4fbe6af58ab78 '512 504 0 400 408' -Dwindows_refusals
if [[ $mode == inspect ]]; then exit 0; fi

source "$src/vessel.sh"
prepare_vessel

guest_proof() (
    local profile=$1 attempts=$2
    local evidence=$run/$profile
    read -r raw size entry handles writes close error <"$evidence/layout.txt"
    cp "$evidence/client.exe" "$source_root/"
    # The peer and failure stubs in the original assembly still write directly.
    # Only calls from the unchanged Ny object go through the private wrapper.
    binding=vessels/ny-vessel/entry.S
    {
        sed 's/anomalous_rite_console_write/windows_native_write/g' "$root/$binding"
        printf '\n.set pe_raw, %s\n.set pe_size, %s\n.set pe_entry, %s\n' "$raw" "$size" "$entry"
        printf '.set pe_handles, %s\n.set pe_writes, %s\n' "$handles" "$writes"
        if [[ -n $close ]]; then
            printf '.set pe_close, %s\n.set pe_error, %s\n' "$close" "$error"
        fi
        cat "$src/bridge.S"
    } >"$source_root/$binding"
    cd "$source_root"
    sha256sum -c "$evidence/client.sha256"
    "${xtask[@]}" ny-vessel-image
    retain_vessel "$evidence"

    # Compare all bytes on both sides of the IAT. Resolve the expected
    # pointers independently from the linked symbols on this x86-64 host.
    base=$(symbol_address anomalous_ny_vessel_image_start)
    section=$(symbol_address windows_section)
    offset=$((16#$section - 16#$base))
    targets=(windows_get_std_handle windows_write_file)
    if [[ -n $close ]]; then
        targets=(windows_close_handle windows_get_last_error "${targets[@]}")
        # The PE stays RX. Only this task's non-executable state page
        # may hold its two close flags and single-threaded error value.
        state=$(symbol_address anomalous_ny_vessel_state_start)
        state_end=$(symbol_address anomalous_ny_vessel_state_end)
        for cell in windows_stdout_closed windows_stderr_closed windows_last_error; do
            address=$(symbol_address "$cell")
            width=1
            if [[ $cell == windows_last_error ]]; then width=4; fi
            (( 16#$address >= 16#$state && 16#$address + width <= 16#$state_end ))
        done
    fi
    first=${close:-$handles}
    tail_offset=$((writes + 8))
    (( first + 8 * ${#targets[@]} == tail_offset ))
    cmp -n "$first" -i "$raw:$offset" client.exe vessel_rx.bin
    cmp -n "$((size - tail_offset))" -i "$((raw + tail_offset)):$((offset + tail_offset))" client.exe vessel_rx.bin
    for index in "${!targets[@]}"; do
        slot=$((offset + first + index * 8))
        target=${targets[index]}
        actual=$(od -An -tx8 -j "$slot" -N8 vessel_rx.bin | tr -d ' ')
        if [[ $actual != "$(symbol_address "$target")" ]]; then
            echo "Windows IAT slot $index does not name $target" >&2
            exit 1
        fi
    done

    image_size=$(stat -c %s vessel_rx.bin)
    start=$(symbol_address anomalous_rite_console_write)
    end=$(symbol_address windows_end)
    for memory in 96M 320M; do
        status=0
        trace="execution-$memory.log"
        serial="serial-$memory.log"
        timeout 60 qemu-system-x86_64 -machine q35 -accel tcg -m "$memory" \
            -drive format=raw,file=ny-vessel-test.img,snapshot=on -no-reboot -display none -monitor none \
            -serial "file:$serial" -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
            -d exec,nochain -dfilter "0x$start..0x$end" -D "$trace" || status=$?
        if [[ $status != 33 ]]; then
            echo "Windows $profile failed at $memory with QEMU status $status" >&2
            exit 1
        fi
        (cd "$source_root" && "${xtask[@]}" verify-ny-vessel-transcript "$evidence/$serial")
        if ! grep -Fq "\"image_bytes\":$image_size," "$serial"; then
            echo "Guest loaded a different Ny image size at $memory" >&2
            exit 1
        fi
        require_visits windows_entry 1
        if [[ -n $close ]]; then
            require_visits windows_get_std_handle 3
            require_visits windows_close_handle 3
            require_visits windows_close_committed 2
            require_visits windows_get_last_error 2
            require_visits windows_invalid_handle 3
            # The survivor is looked up for a successful write and close.
            # The other handle is open only at the first close.
            if [[ $profile == close_stdout ]]; then
                require_visits windows_stdout_open 1
                require_visits windows_stderr_open 2
            else
                require_visits windows_stdout_open 2
                require_visits windows_stderr_open 1
            fi
        else
            require_visits windows_get_std_handle 1
        fi
        require_visits windows_write_file "$attempts"
        require_visits windows_write_committed 1
    done
)
guest_proof console 1
guest_proof refusals 6
guest_proof close_stdout 3
guest_proof close_stderr 3
echo 'Windows x64 passed at 96 and 320 MiB. All four clients wrote 23 bytes once and returned to Ny.'
