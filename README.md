# Windows x64 on Anomalous

Anomalous runs two published [LTR Data command-line utilities](https://www.ltr-data.se/opencode.html/#CmdUtils)
in either order during one boot of an opt-in disk. A separate recovery
mode lets the guest refuse a file and ask for a fresh selection before
any application runs. GetKey echoes one key and sets an exit code.
ROT13 changes text in a writable buffer. It can [keep reading](#stream-rot13-until-eof)
until you close its input, with no delivery count set at launch.
After EOF you can [launch another program](#launch-another-program-after-stream-eof)
or [start a new ROT13 stream](#run-two-independent-rot13-streams)
in the same boot.
After a [failed read](#launch-another-program-after-a-failed-read) or
[failed write](#launch-another-program-after-a-failed-write), ROT13
exits 1 and the guest can launch a fresh program. A [short write](#return-a-short-write)
reports a successful prefix. ROT13 can [process another chunk](#read-after-a-short-write)
within the reduced read capacity before exiting 0.
Both run the publisher's original x64 instructions in a supervised
user task. The guest needs no Windows installation or Wine. Separate
[compiled console clients](#windows-console-handles) test independent
stdout and stderr lifetimes in a Ny vessel.

This source package mounts at `tools/windows-x64` in the [Anomalous workspace](https://github.com/exec-software/exec-anomalous/blob/0f24885b31f04b089c41bdd30cc0e3da996faab9/docs/source-units.md).
Run the commands below from an Anomalous checkout that pins this revision.
See [package instructions](package.md) for the standalone project.

## Choose a program after boot

Build one disk with a single Anomalous kernel, two Ny planners and
two empty templates. On x86-64 Linux use the freestanding SDK, QEMU,
Rust, GNU binutils and the pinned Oculus source described below.
No Windows executable is needed to build the disk.

```sh
./setup.sh --components
./djinn run -- windows-x64-selectable-image
```

Set `image` to the printed directory. Give each launch a local copy of
the corresponding original LTR Data x64 executable. Launches use the
host verifier and QEMU without rebuilding the guest or requiring an SDK.
Each command boots the same disk and starts one program.

```sh
image=/absolute/path/to/selectable-image-directory
./djinn run -- windows-x64-selectable-launch "$image" getkey /path/to/getkey.exe A
./djinn run -- windows-x64-selectable-launch "$image" rot13 /path/to/rot13.exe 'Hello, Ny!'
./djinn run -- windows-x64-selectable-launch "$image" live /path/to/rot13.exe 'Hello, '
```

GetKey echoes `A` and exits 97. ROT13 prints `Uryyb, Al!` and exits 0.
For the live launch, wait for `Uryyb, ` and type `Ny!` followed by Enter.
GetKey accepts one printable ASCII byte. ROT13 accepts 1–32 bytes
buffered or 1–16 bytes live followed by at most that many more.

After `boot.ready` the guest requests a selection on COM1. The driver
sends `NYS1` followed by byte 1 for GetKey or 2 for ROT13. The guest
confirms the profile before the driver offers the file. A selection
fixes the layout, digest and input rules for that launch. The
executable cannot change the choice. Neither release is stored on disk.

Run `./djinn run -- windows-x64-selectable-smoke` for both programs,
including live ROT13. Set `ANOMALOUS_GETKEY_EXE` and
`ANOMALOUS_ROT13_EXE` to use local files. Otherwise the driver obtains
the same pinned archives as the dedicated tests. The test checks six
successful boots and 26 refusals, including wrong selections, truncated
requests and both files offered to the opposite profile. The build checks
all five linked ranges per program and records one disk digest in
`verified.sha256`. Look under `getkey` and `rot13` for individual logs.
The three selection-aware replay commands require both selection records
immediately after `boot.ready` and then enforce the original transcript.

```sh
cargo xtask verify-ny-selected-sectioned-peer-transcript "$image/getkey/serial-tcg-96M-65.log" 65 97
cargo xtask verify-ny-selected-filter-peer-transcript "$image/rot13/serial-tcg-96M-41.log" A N
cargo xtask verify-ny-selected-live-filter-peer-transcript "$image/rot13/serial-tcg-96M-live-48656c6c6f2c20.log" 'Hello, ' 'Ny!' 'Uryyb, Al!'
```

For replay, set `image` to the **smoke** evidence directory. A build
without a launch has no serial transcripts. The single-profile commands
below remain available and retain their original wire format.

## Run two programs without rebooting

Use a selectable image built with this revision. Supply the original
GetKey and ROT13 executables in that order, followed by two mode and
text pairs. Each mode is `getkey`, `rot13` or `live`. Both files are
checked locally even if the same program runs twice.

```sh
./djinn run -- windows-x64-pair "$image" /path/to/getkey.exe /path/to/rot13.exe getkey A rot13 'Hello, Ny!'
./djinn run -- windows-x64-pair "$image" /path/to/getkey.exe /path/to/rot13.exe live 'Hello, ' getkey Z
```

In the first command GetKey echoes `A` and exits 97. Anomalous retires
both tasks, clears their storage and checks the original free frame
count before asking for a second selection. ROT13 prints `Uryyb, Al!`
and exits zero. In the second command, enter `Ny!` after the first ROT13
write. The next GetKey echoes `Z` and exits 122. The driver reports
both final results after verifying the complete transcript.

The opening selection uses `NYP1` and the same one-byte identifier.
Only after `kernel.ny_vessel.next` may the host send `NYN1` and the
second identifier. Each request has a separate acknowledgment,
executable transfer, planner, memory layout and application input.
There is no third launch. A failed request ends the test.

Run `./djinn run -- windows-x64-pair-smoke` for both orders, repeated
programs, live input and refusals. The same environment variables as
the single-launch test select local executables. The evidence directory
holds a raw serial log and execution trace for each boot. To check a
result offline, pass the mode, initial input and live reply for each
launch. Use an empty reply for buffered input, GetKey or live EOF.

```sh
cargo xtask verify-ny-pair-transcript "$evidence/serial-tcg-96M-key-filter.log" getkey A '' rot13 'Hello, Ny!' ''
cargo xtask verify-ny-pair-transcript "$evidence/serial-tcg-320M-live-live.log" live 'Hello, ' 'Ny!' live Reset Again
```

## Replace a rejected executable without rebooting

Use the same selectable disk and both local x64 releases. Choose which
profile should refuse the first file, then choose the replacement mode
and its input. The driver checks both originals and deliberately sends
the other program to the first profile. Each command uses one boot.

```sh
./djinn run -- windows-x64-recover "$image" /path/to/getkey.exe /path/to/rot13.exe getkey rot13 'Hello, Ny!'
./djinn run -- windows-x64-recover "$image" /path/to/getkey.exe /path/to/rot13.exe rot13 getkey Z
```

In the first example, the GetKey planner refuses ROT13. The guest
releases the planner and the entire file buffer, checks that free frames
match the boot count and reports `kernel.ny_vessel.image.refused`.
The driver checks that record and waits for `kernel.ny_vessel.retry`
before selecting ROT13 and sending the file again. The only application
to run prints `Uryyb, Al!` and exits zero. The second example runs GetKey
after a ROT13 refusal. GetKey echoes `Z` and exits 122. The replacement
can also use `live` with the same input limits as a single launch.

The first request is `NYR1` followed by the profile byte. A valid file
runs immediately. Only a clean planner decline, a placement mismatch or
a digest mismatch permits one new `NYN1` selection. Transfer errors,
incomplete cleanup or a second refusal end the test. The single and
paired modes retain their original failure behavior.

Run `./djinn run -- windows-x64-recover-smoke` for six recoveries,
a valid first offer and eight terminal refusals. The placement and digest
cases modify disposable copies. Each TCG trace checks the planner visits
and rules out application entry on a rejected attempt. Set `evidence`
to the printed directory to check a successful recovery offline. The
last argument is the live reply, empty for buffered input or EOF.

```sh
cargo xtask verify-ny-recovery-transcript "$evidence/serial-tcg-96M-key-filter.log" getkey ny_plan_declined rot13 'Hello, Ny!' ''
cargo xtask verify-ny-recovery-transcript "$evidence/serial-tcg-320M-live.log" getkey ny_plan_digest_mismatch live 'Hello, ' 'Ny!'
```

## Launch another program after a failed read

Use the selectable disk built with this revision. Supply the original
GetKey and ROT13 files, 1–16 printable ASCII characters for the first
ROT13 write, then the next program's mode and input.

```sh
./djinn run -- windows-x64-failover "$image" /path/to/getkey.exe /path/to/rot13.exe AB getkey Z
./djinn run -- windows-x64-failover "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' live Reset
```

In the first example ROT13 prints `NO`. The driver waits for the guest
to confirm that write, then simulates an input device failure on the
next `ReadFile`. The binding returns false with a zero byte count. The
original program calls `ExitProcess(1)`. After both tasks retire and the
free frame count returns to its boot value, GetKey echoes `Z` and exits
122. In the second example a new ROT13 instance prints `Erfrg` and waits.
Type `Again` to see `Ntnva` and a successful exit.

The initial request uses `NYF1` and profile byte 2. Only the first live
reply in that session reserves byte `0xff` for a read error. Zero still
means EOF and yields exit 0. A malformed reply still ends the test.
The failure record follows the first release. The driver checks both
before sending a new `NYN1` choice. There is no third selection. The
test covers a program handling a failed call and exiting on its own.
It does not recover a crashed process.

Run `./djinn run -- windows-x64-failover-smoke` for four failed reads
followed by successful launches, a normal EOF control and seven terminal
cases. Set `evidence` to the printed directory. Replay checks the original
stream, including both application exits and the release between them.
The last argument supplies the second program's live reply, empty for
GetKey, buffered input or EOF.

```sh
cargo xtask verify-ny-failover-transcript "$evidence/serial-tcg-96M-key.log" AB getkey Z ''
cargo xtask verify-ny-failover-transcript "$evidence/serial-tcg-320M-live.log" 'Hello, ' live Reset Again
```

## Launch another program after a failed write

Use a selectable disk built with this revision. Pass both publisher files
in GetKey and ROT13 order, two printable ASCII inputs for ROT13, then the
new program's mode and input. The first line takes 1–16 bytes. The reply
takes at least one byte and cannot exceed the first line's length.

```sh
./djinn run -- windows-x64-write-failure "$image" /path/to/getkey.exe /path/to/rot13.exe AB CD getkey Z
./djinn run -- windows-x64-write-failure "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' 'Ny!' live Reset
```

In the first boot ROT13 prints `NO`, reads `CD` and tries to write `PQ`.
The guest interrupts that console call before changing the screen. The
binding returns false from `WriteFile` and leaves its byte count at zero.
The original program exits 1. After cleanup GetKey echoes `Z` and exits
122. The second example runs a fresh ROT13 instance. Enter `Again` after
`Erfrg` to see the second instance finish with `ErfrgNtnva`.

Only the first live prompt under `NYF1` accepts byte `0xfe` followed by
a nonzero count and that many printable bytes. Without the tag the same
reply produces an ordinary second write. Missing, oversized and malformed
input still ends the test. The driver checks the first commit, attempted
bytes, zero bytes written, exit and retirement before it offers another
program. The `peer.write_failed` record never contributes to stdout.

Run the smoke test for four interrupted writes, a successful two-write
control and eight refusals. Set `evidence` to the printed directory to
replay a transcript. The last argument supplies the new instance's live
reply or an empty string for GetKey, buffered input or EOF.

```sh
./djinn run -- windows-x64-write-failure-smoke
cargo xtask verify-ny-write-failure-transcript "$evidence/serial-tcg-96M-key.log" AB CD getkey Z ''
```

## Return a short write

Use the selectable disk built with this revision. Give ROT13 two
printable ASCII inputs and the number of bytes the device will accept
on the second write. The first input takes 2–16 bytes. The reply takes
2 bytes up to the length of the first. Use a positive decimal count
strictly smaller than the reply length, without a sign or leading zeros.

```sh
./djinn run -- windows-x64-short-write "$image" /path/to/getkey.exe /path/to/rot13.exe AB CD 1 getkey Z
./djinn run -- windows-x64-short-write "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' 'Ny!' 2 live Reset
```

The first command prints `NOP`. ROT13 attempts `PQ` on the second write.
The guest commits `P` and returns true with a byte count of 1. ROT13
uses that count as its next read capacity. It observes EOF, exits 0
and leaves the console ready for GetKey to echo `Z`. The second
example prints `Uryyb, Al` and starts a fresh ROT13. Enter `Again`
after `Erfrg` to get `ErfrgNtnva` from the second program.

Only the first supervised live prompt under `NYF1` accepts `0xfd`,
a one-byte accepted count, a one-byte reply length and that many bytes.
The guest checks the full attempt, even the suffix that will never reach
stdout. Its `peer.write_short` record includes the attempted bytes and
the actual console prefix. The driver verifies that record, exit and
retirement before it sends another file. The device limit is simulated
and expires with the first program. The binding uses the Ny vessel's
compact request headers to fit the existing two-page template.

Set `evidence` to the directory printed by the smoke test. It covers
four short writes, a full-write control and eleven rejected sessions.
Replay expects the second program's live reply as its last argument.
Pass an empty string for GetKey, buffered input or EOF.

```sh
./djinn run -- windows-x64-short-write-smoke
cargo xtask verify-ny-short-write-transcript "$evidence/serial-tcg-96M-key.log" AB CD 1 getkey Z ''
```

## Stream ROT13 until EOF

Use the [selectable disk](#choose-a-program-after-boot) and a local
copy of the reviewed ROT13 executable. Give the first chunk on the
command line. Type each subsequent chunk when prompted or pipe lines
to the driver.

```sh
./djinn run -- windows-x64-stream "$image" /path/to/rot13.exe 'Hello, '
printf 'Ny!\nAB\nC\n' | ./djinn run -- windows-x64-stream "$image" /path/to/rot13.exe 'Hello, '
```

The piped example writes `Uryyb, `, `Al!`, `NO` and `P`. The concatenated
application output is `Uryyb, Al!NOP` in `stdout-stream.bin` under the
printed evidence directory. The driver displays each verified write
and waits for the next line. A blank line or end of input returns EOF
to ROT13. The program exits 0 and the guest releases its resources.

The first chunk must contain 1 to 16 printable ASCII bytes. ROT13
uses the previous write count for its next read, so each subsequent
line must fit that count. Spaces count. The line ending stays on the
host. A reply that exceeds the limit, contains an invalid byte or
takes longer than 30 seconds closes the stream and fails the driver.

This mode runs one ROT13 instance for the whole stream. The guest
reuses the same input and output storage on each iteration. Host logs
and TCG traces grow with the session. The independent verifier accepts
up to 16 MiB per evidence file. Use the two-program modes to test a
replacement launch or a simulated device error.

Run the smoke test with the same ROT13 source as [the filter check](#check-the-filter).
Set `evidence` to its printed directory. The second command checks a
captured session against the complete input history, including the
first chunk and one LF after each accepted chunk.

```sh
./djinn run -- windows-x64-stream-smoke
cargo xtask verify-ny-stream-transcript "$evidence/serial-tcg-96M-shrink.log" "$evidence/input-tcg-96M-shrink.txt"
```

## Launch another program after stream EOF

Use the [selectable image](#choose-a-program-after-boot)
and local copies of both published x64 executables. Supply the first
ROT13 chunk, then the second program's mode and initial input. Send the
rest of the stream as in [stream mode](#stream-rot13-until-eof).
A blank line or end of input closes the first program's input.

```sh
printf 'Ny!\nAB\nC\n' | ./djinn run -- windows-x64-stream-relaunch "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' getkey Z
printf 'Ny!\nAB\nC\n\nZYXWVUTSRQPONMLK\n' | ./djinn run -- windows-x64-stream-relaunch "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' live 0123456789ABCDef
```

Both examples print `Uryyb, Al!NOP` before ROT13 exits 0. The driver
waits for the guest to release the first tasks and request a new
selection before sending the next executable. The first example runs
GetKey, which echoes `Z` and exits 122.

In the second example the blank line separates the two programs.
The first ROT13 finishes with a one-byte read limit. The fresh ROT13
takes a full 16-byte chunk, writes its result and accepts a separate
16-byte reply. Its output is `0123456789NOPQrsMLKJIHGFEDCBAZYX`.
Use `rot13` in place of `live` for up to 32 buffered bytes and no reply.
Use `getkey` with one printable ASCII byte. A failed first stream or
premature selection ends the session without starting another program.

Set `ANOMALOUS_GETKEY_EXE` and `ANOMALOUS_ROT13_EXE` to use local
executables for the smoke test. Set `evidence` to the directory it
prints. For these examples the verifier reads the first stream's input
history. Its final three arguments describe the second launch, with an
empty reply for GetKey, buffered input or immediate EOF.

```sh
./djinn run -- windows-x64-stream-relaunch-smoke
cargo xtask verify-ny-stream-relaunch-transcript "$evidence/serial-tcg-96M-key.log" "$evidence/input-tcg-96M-key.txt" getkey Z ''
cargo xtask verify-ny-stream-relaunch-transcript "$evidence/serial-tcg-320M-live.log" "$evidence/input-tcg-320M-live.txt" live 0123456789ABCDef ZYXWVUTSRQPONMLK
```

The launch command keeps the stream output in
`stdout-stream-relaunch-1.bin`. A second ROT13 instance writes to
`stdout-stream-relaunch-2.bin`. The two programs share a serial log.
The smoke test also checks two independent streams and eight refused
exchanges.

## Run two independent ROT13 streams

Use `stream` as the second mode to keep reading after each write in
both programs. Pass each program's first chunk on the command line.
The blank line in the pipe closes the first stream. Lines after that
blank line go to the second program as it requests them.

```sh
printf 'Ny!\nAB\nC\n\nZYXWVUTSRQPONMLK\nNy!\nA\n' | ./djinn run -- windows-x64-stream-relaunch "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' stream 0123456789ABCDef
```

The first ROT13 writes `Uryyb, Al!NOP` and reaches EOF with a one-byte
read limit. After release, Anomalous loads the same file again. The
new process starts at delivery one and can read 16 bytes. It writes
`0123456789NOPQrsMLKJIHGFEDCBAZYXAl!N` in four chunks and exits 0.
A blank line or EOF closes this second stream and ends the session.
With empty stdin, both programs process just their initial chunks.

The host opens the first stream with `NYT1` and profile 2. Only after
confirming retirement and receiving the next selection prompt does it
send `NYU1` and profile 2. The second launch has its own planner,
input history and output file. Each stream follows the
[same input limits](#stream-rot13-until-eof).

Use the smoke test's evidence directory to replay the two histories.
Each contains one LF-terminated line per accepted chunk. Neither
contains an EOF delimiter.

```sh
cargo xtask verify-ny-stream-pair-transcript "$evidence/serial-tcg-96M-dual.log" "$evidence/input-tcg-96M-dual-1.txt" "$evidence/input-tcg-96M-dual-2.txt"
```

The smoke test also runs 257 writes followed by 259 in a fresh process.
It checks that a wrong profile cannot start a second stream. Oversized
and nonprintable replies in the second stream preserve all committed
output and stop the session after the guest releases the second pair
of tasks.

## Read after a short write

Use the same input and count rules as [the short write](#return-a-short-write).
Insert one more printable ASCII argument after the count. Its length
must be between 1 and the number of bytes committed. Use a selectable
disk built with this revision.

```sh
./djinn run -- windows-x64-short-continue "$image" /path/to/getkey.exe /path/to/rot13.exe AB CD 1 E getkey Z
./djinn run -- windows-x64-short-continue "$image" /path/to/getkey.exe /path/to/rot13.exe 'Hello, ' 'Ny!' 2 '?' live Reset
```

In the first example, ROT13 prints `NO` and attempts `PQ`. The guest
accepts `P` and asks for one more byte. Only then does the driver
send `E`. ROT13 prints `R`, observes EOF and exits 0. Its complete
output is `NOPR`. GetKey echoes `Z` and exits 122. The second example
prints `Uryyb, Al?` and starts a fresh filter with a five-byte input.
The driver reserves stdin for that second program.

The first supervised `NYF1` prompt accepts `0xfc` with the same count,
length and full reply as `0xfd`. The second prompt reports the committed
prefix alone. Answer with one length byte and exactly that many bytes.
Queued, missing, empty, oversized and nonprintable responses end the
session after cleanup. A successful run checks the application's next
read capacity twice, first against the prefix and then against the
final write, which can be shorter again.

The smoke test covers four continuations, an immediate EOF control
and ten refused sessions. Set `evidence` to its printed directory.
The last replay argument describes the second program's own live reply.

```sh
./djinn run -- windows-x64-short-continue-smoke
cargo xtask verify-ny-short-continue-transcript "$evidence/serial-tcg-96M-key.log" AB CD 1 E getkey Z ''
```

## Run ROT13

On x86-64 Linux, assemble the public workspace and install
the [freestanding Ny vessel SDK](https://github.com/exec-software/exec-anomalous/blob/b8b46642ecf5033b035f9fffcc633a88ac5d7e9f/docs/optional-runtime.md#uniscreen-guest).
The build uses Rust, GNU binutils and QEMU with TCG logging. The driver
accepts `ANOMALOUS_ROT13_EXE` pointing to the [reviewed release](https://github.com/exec-software/exec-anomalous/blob/b8b46642ecf5033b035f9fffcc633a88ac5d7e9f/notebook/Development/2026-12-28%20Windows%20x64%20text%20filter.md).
Otherwise it uses curl and unzip to extract only `rot13.exe` from the
[publisher's x64 archive](https://static.ltr-data.se/files/win64/exefiles.zip).
Both paths verify the file digest. A hosted NIL SDK is optional for this profile.

```sh
./setup.sh
./djinn run -- windows-x64-rot13 'Hello, Ny!'
./djinn run -- windows-x64-rot13 'Hello from the second delivery!'
```

The default `Hello, Ny!` produces `Uryyb, Al!`. The second example
produces `Uryyb sebz gur frpbaq qryvirel!`. Both exit with status 0.
Quote a single string of 1–32 printable ASCII characters.
The driver sends the length and text after the guest accepts the PE.
The [Ny planner](plan/placement.ny) uses the [ROT13 profile](plan/rot13.ny)
to check four sections and resolve five
imports. The guest verifies 524 prepared bytes and 8,192 zeroed bytes.
In this mode the guest checks all input before starting the utility. Up to
16 bytes arrive in the first read. The utility changes those bytes and
writes the result. For longer inputs, it reads the remaining 1–16 bytes
into the same buffer and writes again. The next read returns zero bytes
and the process exits. The input is fixed at launch.

Build a disk without the publisher file and reuse it with an external
copy. Set `image` to the printed ROT13 image directory. Launch uses
the assembled workspace, host verifier and QEMU. It needs no SDK.

```sh
./djinn run -- windows-x64-rot13-image
image=/absolute/path/to/rot13-image-directory
exe=/absolute/path/to/rot13.exe
./djinn run -- windows-x64-rot13-launch "$image" "$exe" 'Hello, Ny!'
```

### Send a second line after the first write

Use the live command to choose the next input while the Windows utility
is running. Start with 1–16 printable ASCII characters.

```sh
./djinn run -- windows-x64-rot13-live 'Hello, '
```

Wait for `ROT13 first write: Uryyb, `, then type `Ny!` and press Enter.
The combined output is `Uryyb, Al!` and the process exits with status 0.
The space at the end of the first argument belongs to the text. The two
writes are joined without a newline. To reuse a disk built with this
version, run the following command.

```sh
./djinn run -- windows-x64-rot13-live-launch "$image" "$exe" 'Hello, '
```

The second line can contain up to as many bytes as the first. ROT13 uses
its preceding write count as the size of the next read. Press Enter on
an empty line or close stdin to finish after one write. You have 30 seconds
to respond. The driver closes input and reports an error on timeout,
oversized input or a nonprintable byte. It never truncates a line to fit.
The guest permits one follow-up and preserves the first write if the
second frame fails validation.

To check a saved live transcript, supply the two input strings separately
and the combined output. Use `''` for an empty second string.

```sh
cargo xtask verify-ny-live-filter-peer-transcript LOG 'Hello, ' 'Ny!' 'Uryyb, Al!'
```

### Check the filter

```sh
./djinn run -- windows-x64-rot13-smoke
./djinn run -- windows-x64-rot13-wine
```

Both commands use 13 samples covering every printable ASCII byte and
lengths 1, 16, 17, 31 and 32. The 31-byte sample ends in a space.
The guest test traces every launch at 96 or 320 MiB. It also repeats
the nine file refusal cases below, swapping WriteFile and Sleep for
the import-order test, then checks oversized, nonprintable and truncated
input after file acceptance. The last two cases contain a valid first
chunk. All refusals must precede application entry.
The optional Wine command runs only on the host.

`./djinn run -- windows-x64-rot13-live-smoke` boots four live examples
including early EOF and a 16 + 16 byte pair. Three additional boots check
oversized, nonprintable and truncated responses. Each must leave exactly
one committed write and release both tasks before reporting the refusal.
The live protocol adds one `kernel.ny_vessel.peer.waiting` event between
the speaking task's entry and its deferred output records.

In the printed evidence directory, `stdout-*.bin` holds bytes decoded
from the verified guest output. Each `kernel.ny_vessel.peer.committed`
record carries one input and output pair in lowercase hexadecimal.
Buffered runs have 51 records for one write and 52 for two. Live runs
have 52 or 53 respectively. To check the second
smoke sample from the Anomalous root, run this command.

```sh
cargo xtask verify-ny-filter-peer-transcript /absolute/path/to/serial-tcg-320M-48656c6c6f2c204e7921.log 'Hello, Ny!' 'Uryyb, Al!'
```

[The original filter decision](https://github.com/exec-software/exec-anomalous/blob/b8b46642ecf5033b035f9fffcc633a88ac5d7e9f/docs/adr/0265-run-a-windows-text-filter.md) describes
the `Sleep(0)` behavior and the separate disk for each reviewed program.
Live input requires a matching guest image and host verifier.
Rebuild older images before using the live commands.

## Run GetKey

Start at the [repository root](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/readme.md#boot-in-qemu) on x86-64 Linux.
Use the [hosted NIL SDK](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/docs/optional-runtime.md#choose-an-installed-sdk)
with checked binary readers for the PE inspector. Guest builds also need
the Ny vessel's [pinned freestanding SDK](https://github.com/exec-software/exec-anomalous/blob/0f24885b31f04b089c41bdd30cc0e3da996faab9/tools/xtask/src/ny_vessel_artifact.rs)
in `runtime/`, the pinned Oculus source and QEMU with TCG logging.
The default download uses curl and unzip.

```sh
export NY_RUNTIME_DIR=/absolute/path/to/hosted/sdk
./setup.sh
./djinn run -- windows-x64-getkey A
```

The final line should read `GetKey (tcg 96M) echoed A and exited 97`.
Omit `A` to enter one printable ASCII character at the prompt. Use a
sample character. The test records its numeric value in a serial log.
Djinn returns success when the observed result passes verification.
The application's exit code appears in the log and the final line.

The [driver](getkey.sh) downloads the
[publisher's archive](https://static.ltr-data.se/files/win64/getkey64.zip)
into a fresh directory under `build/windows-x64/`. To use a local copy,
set `ANOMALOUS_GETKEY_EXE` to the path of the extracted x64 `getkey.exe`.
The driver checks the entire file against the
[recorded digest](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/notebook/Development/2026-12-27%20GetKey%20x64.md)
in both cases. A different build stops before execution. Keep the program
and images containing its code local. See the [notices](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/notice.md).

## Build once and launch a separate file

Build a loader disk with the freestanding SDK, Oculus and QEMU. This
command never downloads or opens GetKey. It also works with
`NY_RUNTIME_DIR` unset.

```sh
./djinn run -- windows-x64-getkey-image
```

Copy the printed `GetKey image directory` path into `image` below. Supply
the extracted publisher file as a separate argument. Launch uses the
hosted SDK for the Ny file checks and Cargo for the host transcript
verifier. It needs QEMU with TCG tracing. It does not rebuild the guest.

```sh
export NY_RUNTIME_DIR=/absolute/path/to/hosted/sdk
image=/absolute/path/to/the/printed/directory
exe=/absolute/path/to/getkey.exe
./djinn run -- windows-x64-getkey-launch "$image" "$exe" A
./djinn run -- windows-x64-getkey-launch "$image" "$exe" x
(cd "$image" && sha256sum -c verified.sha256)
```

The first run should echo `A` and exit 97. The second should echo `x`
and exit 120. Omit the key to use the prompt. Each launch checks the
seven files listed in `verified.sha256`, boots a private copy in snapshot
mode and saves fresh evidence. Use a loader you trust. These checksums
detect changes to files but do not authenticate the bundle.

## Check the application

```sh
./djinn run -- windows-x64-getkey-inspect
./djinn run -- windows-x64-getkey-smoke
./djinn run -- windows-x64-getkey-wine
```

The [Ny reader](getkey.ny) checks the sections, directories, import names,
thunks and metadata. Inspection needs only the hosted SDK and the input.
The smoke test boots the same image five times with different keys,
then checks nine expected refusals on that same disk.
The optional Wine command runs the executable on Linux with
redirected input and output in a temporary prefix.

| Key | Echo | Application exit |
| --- | --- | ---: |
| `A` | `A` | 97 |
| `a` | `a` | 97 |
| `Z` | `Z` | 122 |
| `7` | `7` | 55 |
| `@` | `@` | 96 |

For all 95 printable characters, the guest sweep requires KVM access.
It keeps the five TCG instruction traces and adds 95 KVM boots. The
Wine sweep checks the same characters on the host.

```sh
ANOMALOUS_GETKEY_SWEEP=1 ./djinn run -- windows-x64-getkey-smoke
ANOMALOUS_GETKEY_SWEEP=1 ./djinn run -- windows-x64-getkey-wine
```

Each invocation prints the evidence directory. Look in `results.txt`
for the observed outcomes. The guest run also retains `visits.txt`, the
traces and one serial log per input. A serial log records the committed
echo, the peer's exit, Ny's continuation and resource recovery. Replay
the log for `A` with the expected decimal input and exit values.

```sh
cargo xtask verify-ny-sectioned-peer-transcript /absolute/path/to/serial-tcg-96M-65.log 65 97
```

## How the guest loads the file

GetKey and ROT13 share [one Ny implementation](plan/placement.ny) for
validating the file, resolving imports and planning seven transfers.
The [GetKey profile](plan/getkey.ny) and [ROT13 profile](plan/rot13.ny)
compile separately. Each includes its own executable digest, native
bindings, placement policy and empty template. The selectable disk
carries both sets. Only the requested set reaches a user task.

| Profile | Code bytes | Read-only bytes | Writable zero-fill | Fourth binding |
| --- | ---: | ---: | ---: | --- |
| GetKey | 154 | 230 | 0 | `SetConsoleMode` |
| ROT13 | 288 | 236 | 8,192 | `Sleep` |

Both programs keep the IAT one page after the entry. The planner checks
the entire layout and both 64-bit thunk tables before emitting any span.
The receiver separately checks its compiled policy and the file digest.
A file cannot choose a different profile.

For GetKey, look for these events in a successful 51-record serial log
(53 records with the selection exchange).

1. `kernel.ny_vessel.ready` tells the driver to send the complete 9,864-byte
   file over COM1. The kernel checks the header, length and trailer.
2. The planner reads a private, non-executable copy, resolves five KERNEL32
   imports by name and submits seven transfers. After retiring the planner,
   the kernel checks the transfers against policy and hashes the original.
   `kernel.ny_vessel.image.accepted` reports the matching digest. Only then
   does the driver send the key.
3. `kernel.ny_vessel.image.prepared` accounts for 384 copied bytes and
   five bindings. The peer has its own checked image. The planner and
   original receive buffer have both been released.
   `kernel.ny_vessel.image.sections` confirms a read-only executable code
   page and a read-only, non-executable import page in the peer's page tables.
4. The original instructions call the [five user-mode bindings](getkey.S).
   `kernel.ny_vessel.peer.committed` records the input and echo. The next
   record gives the process exit code for the `peering` run.

GetKey's one-byte console calls use separate byte and DWORD locations in
the caller's live stack. A write may also read from the initialized data
after the five bound import addresses. [ADR 0264](https://github.com/exec-software/exec-anomalous/blob/b8b46642ecf5033b035f9fffcc633a88ac5d7e9f/docs/adr/0264-separate-windows-code-and-imports.md)
describes the range checks and the runtime placement on the code page.

The two user tasks reuse virtual addresses. Check `plan/visits.txt` for
the planner and `visits.txt` for application visits after its submission.
The driver retains the QEMU traces. Framing failures leave the traced
user address range empty.

| Change in the refusal test | Expected guest result | GetKey entries |
| --- | --- | ---: |
| Unknown frame version | `ny_plan_frame_invalid` | 0 |
| Length off by one | `ny_plan_length_invalid` | 0 |
| Stop after 200 file bytes | `ny_plan_transfer_failed` | 0 |
| Wrong trailer | `ny_plan_trailer_invalid` | 0 |
| Unknown import name | `ny_plan_declined` before any transfer | 0 |
| `.rdata` moved onto the code RVA | `ny_plan_declined` before any transfer | 0 |
| High bit set in both first thunks | `ny_plan_declined` before any transfer | 0 |
| ReadFile and WriteFile swapped in both tables | Seven transfers, then `ny_plan_policy_mismatch` | 0 |
| First code byte changed | Seven transfers, then `ny_plan_digest_mismatch` | 0 |

[ADR 0256](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/docs/adr/0256-plan-a-windows-image-in-a-ny-user-task.md)
covers planning. [ADR 0257](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/docs/adr/0257-deliver-a-windows-image-after-boot.md)
covers delivery and identity. The [measurements](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/notebook/Development/2026-12-27%20GetKey%20external%20image.md)
compare the separate file with the previous guest and Wine.

The guest accepts one pinned release per boot. It cannot open arbitrary
files, load DLLs or run GUI or 32-bit programs.

## Windows console handles

The [console client](client.c) calls `KERNEL32.dll!GetStdHandle` and
`WriteFile`. It writes `ny saw the rite succeed` with no newline and
returns the byte count, 23. The same PE32+ file supplies the successful
path for a Wine comparison on Linux and a user-mode test in Anomalous.

The guest runs the client's compiled section inside the supervised Ny
vessel. The build binds two or four imports before boot. **Anomalous cannot
launch arbitrary Windows executables.** This experiment supplies no DLL
loader, process environment, NT syscalls, CRT, TLS, exception handling,
GUI or 32-bit support.

Two additional builds import `CloseHandle` and `GetLastError`.
They use distinct stdout and stderr handles backed by the same native
console. Each closes one handle, fetches its unchanged slot value again,
checks a stale write and a second close, then writes through the surviving
handle. After closing the survivor, a final write must fail too. Both
failed writes must clear the caller's count. The first failed write and
the repeated close must report `ERROR_INVALID_HANDLE` (6).

The close flags and last-error value belong to one single-threaded task.
Closing either handle leaves the Ny console grant intact. The two
published utilities use separate bindings and do not import `CloseHandle`.

### Run the four clients

Start at the [Anomalous root](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/readme.md#boot-in-qemu) on x86-64
Linux. Install Clang, LLD and LLVM tools with their `-18` command names.
The reviewed build used Ubuntu LLVM 18.1.3. Set `NY_RUNTIME_DIR` to a
[hosted NIL SDK](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/docs/optional-runtime.md#choose-an-installed-sdk)
containing `nilcompiler`, `nilinterpreter` and `nilstd/` with the checked
binary readers and `read_regular_bytes`.

```sh
export NY_RUNTIME_DIR=/absolute/path/to/hosted/sdk
./djinn run -- windows-x64-inspect
```

The [Ny inspector](inspect.ny) checks the headers, section, directories,
lookup table, import address table (IAT) and names. It tests rejection
of malformed inputs in memory. Each successful line gives the section's
file offset, its virtual size and three section-relative offsets for the
entry point, `GetStdHandle` slot and `WriteFile` slot. The handle clients
append the `CloseHandle` and `GetLastError` offsets. The build checks
the layout and SHA-256 of each locally built program. A mismatch stops
the run. Inspect the tool versions, headers and disassembly before
considering a different compiler build.

| Client | Expected layout | Guest behavior |
| --- | --- | --- |
| `console` | `512 264 0 168 176` | One successful write |
| `refusals` | `512 504 0 400 408` | Five refused requests followed by one successful write |
| `close_stdout` | `512 504 0 384 392 368 376` | Close stdout first and write through stderr |
| `close_stderr` | `512 504 0 384 392 368 376` | Close stderr first and write through stdout |

The guest needs QEMU with TCG execution logging, the pinned Oculus
source and the [Ny vessel's exact freestanding SDK](https://github.com/exec-software/exec-anomalous/blob/0f24885b31f04b089c41bdd30cc0e3da996faab9/tools/xtask/src/ny_vessel_artifact.rs)
in `runtime/` at the repository root. Its manifest hash starts with
`5ce04b9c771b`. Keep `NY_RUNTIME_DIR` pointed at the hosted SDK.
The two SDKs serve different stages.

```sh
./setup.sh
./djinn run -- windows-x64-guest-smoke
```

For a separate host comparison, install Wine with x86-64 support and run
the following command. It creates a temporary Wine prefix under the run
directory and removes the prefix afterward. The comparison requires
a process status of 23 for the ordinary console client and both handle
clients. The surviving stream must contain the exact message and the
closed stream must remain empty. The `refusals` client tests
Anomalous-specific limits and runs only in the guest.

```sh
./djinn run -- windows-x64-wine-reference
```

### Read the evidence

Each invocation prints its new directory under `build/windows-x64/`.
The [driver](proof.sh) records tool and source identities, PE headers,
disassembly, layout and executable hashes. A guest run retains the Ny
ELF, its RX bytes, disk image, linked symbols, hashes, per-boot traces
and serial logs under each client. Wine retains `stdout.bin` under each
tested client and `stderr.bin` under both handle clients.

The [bridge](bridge.S) replaces only the IAT slots at link time. The
driver compares every other byte of the admitted section with the PE,
checks every linked address and boots each image at 96 and 320 MiB.
Each `visits.txt` row gives the memory size, symbol, address and observed
execution count. Every client must enter the PE once and return from one
native write. The refusal build must enter `WriteFile` six times.

Each handle build must enter `GetStdHandle`, `CloseHandle` and `WriteFile`
three times each and `GetLastError` twice. Expect two completed closes and
three invalid-handle returns. Only the survivor reaches the open-slot path
twice, once to write and once to close. The serial transcript alone
cannot distinguish these paths.

The supervisor checks exact console bytes, the native continuation,
denials and cleanup. Replay a retained serial log with
`cargo xtask verify-ny-vessel-transcript /absolute/path/to/serial-96M.log`.
The trace is separate evidence of which code produced the second write.

[ADR 0258](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/docs/adr/0258-exercise-windows-x64-console-imports.md)
defines the boundary. The [qualification log](https://github.com/exec-software/exec-anomalous/blob/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/notebook/Development/2026-12-27%20Windows%20x64%20Console.md)
records the tested versions and results.

## Reading TCG traces

The `execution-*.log` files preserve QEMU's original output. A translation
block can appear twice if QEMU stops before executing it and retries.
The driver accounts for one visit only when an explicit stop identifies
the same host block and guest address and the entire trace line repeats.
Unmarked repeats still count. In a paired run the driver splits the
result after the first peer and its speaking task have both exited.
It checks the two parts against the corresponding symbol tables because
the planners and programs reuse virtual addresses.
