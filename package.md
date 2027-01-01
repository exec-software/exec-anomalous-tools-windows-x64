# anomalous-tools-windows-x64

Windows x64 inspection and guest integration tools. This unit mounts at `tools/windows-x64` in
[Anomalous](https://github.com/exec-software/exec-anomalous).

## Build and test

Run `./setup.sh --components` in the Anomalous root to fetch the reviewed
revisions. The root supplies the workspace, toolchain selection and integration
targets. Follow its prerequisites for the selected target. For development,
work in a separate clone of this project. Test a candidate
revision in an assembled Anomalous checkout from this unit’s directory.

```sh
../../djinn run -- windows-x64-inspect
../../djinn run -- windows-x64-guest-smoke
../../djinn run -- windows-x64-wine-reference
../../djinn run -- windows-x64-getkey-smoke
../../djinn run -- windows-x64-rot13-smoke
../../djinn run -- windows-x64-rot13-live-smoke
../../djinn run -- windows-x64-selectable-smoke
../../djinn run -- windows-x64-pair-smoke
../../djinn run -- windows-x64-recover-smoke
../../djinn run -- windows-x64-failover-smoke
../../djinn run -- windows-x64-write-failure-smoke
../../djinn run -- windows-x64-short-write-smoke
../../djinn run -- windows-x64-short-continue-smoke
../../djinn run -- windows-x64-stream-smoke
../../djinn run -- windows-x64-stream-relaunch-smoke
```

## Package the source

Use the [Execute Starter Kit](https://github.com/exec-software/exec/blob/b1544f1ca078d34c90cca51ac9e07c5f2b9795e1/docs/projects.md)
with `KIT` set to its absolute checkout path. Inspection, checking and
source packaging work in a standalone clone. The build and test recipes
use the first two commands above. The optional Wine reference checks
all three portable clients. The twelve additional smoke tests exercise
the published programs. The final test includes
[two independent ROT13 streams](README.md#run-two-independent-rot13-streams)
and replays both input histories against a single guest transcript.

```sh
"$KIT/.execute/djinn.an" inspect --project "$PWD"
"$KIT/.execute/djinn.an" check --project "$PWD"
"$KIT/.execute/djinn.an" package --project "$PWD"
```

The initial commit preserves the exact [original source tree](https://github.com/exec-software/exec-anomalous/tree/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/tools/windows-x64).
Earlier changes remain in the [Anomalous history](https://github.com/exec-software/exec-anomalous/commits/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/tools/windows-x64).
