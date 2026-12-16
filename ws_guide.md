# WhisperForge — student guide (ws_guide)

Authorized school lab only. Everything runs on the school Windows VM or the
Linux build machine. Companion to `README.md` (which has the deep findings).

## Where things live
- **Linux build machine** — this repo: `whisperforge/` (generator + loader source)
- **Windows VM** — lab machine: the built loader `whisperloader.dll`

## The two halves
```
whisperforge.py  → builds → whisperloader.dll → runs → calc opens
(generator, Linux)           (loader, VM)
```

## Step 1 — Build the payload (Linux terminal)
```bash
cd whisperforge
./tests/build_payload.sh
```
Produces `tests/build/payload.bin` — raw machine code that launches calc.

## Step 2 — Generate + compile the DLL (Linux terminal)
```bash
python3 whisperforge.py tests/build/payload.bin
```
Encrypts the payload (AES-256-CBC), bakes it into a Windows DLL and compiles.
No flags needed: the plain build is silent (no windows, no console, no trace
file) and is the VM-verified deliverable. Copy `build/whisperloader.dll` to
the VM together with `tests/build/host.exe` (built by `./tests/build_host.sh`).

> **VM-verified:** the silent DLL opens the calculator when loaded via
> `host.exe`, under Defender with behavior monitoring live. (Earlier silent
> builds failed due to a payload-thread unload race — the loader now always
> waits for the payload thread; see README finding 9.)

`--debug` / `--debug --debug-quiet` exist for diagnostics only: they add a
stage-by-stage trace to `%USERPROFILE%\wf_trace.txt` (quiet variant: no
MessageBoxes).

## Step 3 — Run it (cmd on the Windows VM)
```bat
cd %USERPROFILE%\Downloads
..\tests\build\host.exe whisperloader.dll ServiceMain
```
- `host.exe` is the realistic launcher: it `LoadLibrary`s the DLL and calls
  the export exactly like a real sideloading host (dropper) would. Build it
  on Linux with `./tests/build_host.sh` and copy it over with the DLL.
- Calculator opening = the whole chain worked (verified in lab for the exe).
- `regsvr32 /n /i whisperloader.dll` is an alternative host (uses the
  `DllInstall` export).
- Plain `rundll32 whisperloader.dll,ServiceMain` may get killed by Defender
  process-identity detection; renaming the copy (`wtool.exe`) was shown to
  bypass that in the lab — a defense finding, not the recommended path.

## The .exe route (simpler, no host needed)
Build with the `--exe` flag — same generator, same payload, same encryption:
```bash
# Linux:
python3 whisperforge.py tests/build/payload.bin --exe

# Windows VM (just run it):
whisperloader.exe
```
| | DLL (default) | `--exe` |
|---|---|---|
| Output | `whisperloader.dll` | `whisperloader.exe` |
| How to run | host process + export name | directly |
| Extra machinery | exports, CFG thread-start behavior | plain `main()` entry |

Inside, both decrypt the payload in memory, section-map it (RW + RX views,
never RWX), and execute it from a CFG-safe entry stub. `IS_EXE 1` in the
generated `config.h` picks which entry point compiles.

## If it fails (cmd on VM)
```bat
type %USERPROFILE%\wf_trace.txt
```
Built with `--debug`, so each stage logs a line; the last one names the stage
that died (`sec:create` → `sec:map rw` → `sec:map rx` → `sec:copy` →
`cfg=...` → `sec:thread started` → `exec ok`). The trace path follows the
logged-in user (`%USERPROFILE%`), with `C:\Users\Public\wf_trace.txt` as
fallback. With `--sleep-obf` the trace legitimately ends at
`sleep-obf: entering` — Ekko never returns into the pipeline.

## Key facts (report-ready)
| Fact | Why it matters |
|---|---|
| Payload AES-encrypted in the DLL | No static signature detection — AV sees noise |
| Key travels inside the DLL | Obfuscation, not protection; static analysis recovers it |
| Memory never RWX | RW write-view + RX execute-view of one section avoids the classic pattern |
| Renamed host `wtool.exe` | Defender behavior monitoring keyed on `rundll32.exe` identity |
| CFG entry stub | Threads can't start in anonymous memory on CFG hosts |

## Payload is swappable
The loader executes whatever `.bin` you embed at build time — it must be
freestanding, position-independent machine code (see `tests/payload_calccmd.c`
and `tests/payload.ld` for the contract).

## Flags
`python3 whisperforge.py --help` lists everything. Kept (each earns its place):
`--exe` (direct-run artifact), `--key` (reproducible builds), `--debug` (file
tracing), `--amsi-patch`, `--etw-patch`, `--sleep-obf N` (x64 Ekko), `--technique`,
`--hash`, `--export`, `--no-build`, `-o`, `--name`, `--banner`.
Removed as dead weight: `--obf-strings`, `--anti-analysis`, `--ppid-spoof`,
`--blockdlls`, `--parent`, `--delay`, `--arch x86`, `--syscalls winapi`
(x64 indirect syscalls only now; the anti-analysis/self-relaunch code and
`antianalysis` template were deleted with them). Compile-verified on the build
box; amsi/etw/sleep-obf need one VM re-run to confirm runtime behavior.
