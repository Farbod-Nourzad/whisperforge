# WhisperForge — shellcode loader (school lab)

**Authorized lab environment only.** This tool was built and run exclusively on a
lab-approved Windows 11 VM for a red-team exercise. Do not use it on systems
outside your written authorization.

## What it is

A generator + loader pair:

- **Generator** (`whisperforge.py`): takes a payload (raw shellcode, e.g. the
  compiled calc-launcher in `tests/`), encrypts it (AES-256-CBC, random per-build
  key), embeds it in a generated DLL, and cross-compiles the loader with mingw.
- **Loader** (the built DLL, deliverable: `whisperloader.dll`): at run time it
  decrypts the embedded payload in memory, maps it as an executable section
  (`NtCreateSection` + RW/RX views, no RWX at any point), executes it on a
  thread, and exits. The demo payload resolves `kernel32!WinExec` by hash
  (including the `KERNELBASE` forwarder) and runs `calc`.

## Build

Prerequisites (build machine): Linux with `mingw-w64` (x86_64), `make`, `python3`:
```bash
sudo apt install mingw-w64 make python3
```
A different toolchain location works too — set `WF_MINGW_PATH=/path/to/mingw/bin`,
otherwise the compiler is looked up on `PATH`.

```
# payload (C, freestanding, no libc):
./tests/build_payload.sh            # -> tests/build/payload.bin

# DLL deliverable (silent, VM-verified; the generator compiles it itself):
python3 whisperforge.py tests/build/payload.bin         # -> build/whisperloader.dll

# exe deliverable (standalone, no host needed):
python3 whisperforge.py tests/build/payload.bin --exe -o build_exe   # -> build_exe/whisperloader.exe

# launcher for the DLL (loads it and calls the export):
./tests/build_host.sh               # -> tests/build/host.exe

# only run `make -C <dir>` by hand after editing generated sources,
# or with --no-build. Add --key <64 hex chars> for reproducible builds.
```

- `--key` fixed → reproducible builds (byte-identical artifact); omit → random
  key per build (unique hash each time).
- `--debug` adds file tracing (`%USERPROFILE%\wf_trace.txt`) and attach/result
  MessageBoxes; `--debug --debug-quiet` traces without any popups.

## Run (lab VM)

```
host.exe whisperloader.dll ServiceMain
```
(`host.exe` — built above by `tests/build_host.sh` — loads the DLL and calls the
export the way a real sideloading host does. No renaming of system binaries.
The exe deliverable needs no host: run `build_exe/whisperloader.exe` directly.)

Success = target behavior runs (demo: calculator) and the host returns.
Failure = rebuild with `--debug --debug-quiet` and read `%USERPROFILE%\wf_trace.txt`;
the last line names the failed stage.

## Findings (full bug chain fixed during development)

1. Payload PEB-read inline asm had reversed operands (wrote into the PEB).
2. Entry-jump prepend shifted all internal call targets by 5 bytes.
3. `#ifdef` against a C array (not a macro) → runtime decrypted with the
   wrong key. The loader decrypted zeros for most of development.
4. The ciphertext was never copied into the decrypt buffer.
5. String literals placed by the compiler in `.rdata` landed outside the
   mapped view — the linker script now folds `.rdata`/`.data` into the
   executable blob. Unmarked literals = unexplained crashes.
6. Debug stage-logging faulted on real thread stacks (unicorn emulation
   could not reproduce); archived in `tests/payload_calccmd_debug_ctx.c`.
7. `wf_log_append` wrote the advanced string pointer (empty lines) instead
   of the string.
8. Release builds started the execution thread directly at the mapped
   payload — CFG-enabled hosts fast-fail thread starts into anonymous
   memory. Fixed with an in-image entry stub; the payload is invoked via
   an indirect call from the non-CFG-instrumented loader module.
9. The wait for the payload thread was compiled in only under DEBUG_OUT.
   Silent (release) builds returned from the loader immediately, and the
   host's `FreeLibrary` unloaded the module under the still-running payload
   thread — payload dies silently, no error anywhere. Debug builds survived
   only because the wait happened to live inside the debug block. Fixed:
   all builds wait for the payload thread and close its handle. Found by
   bisection after every silent DLL "ran but produced nothing" on the VM.

## Defense findings

### VM-verified verdicts (Win11, Defender with behavior monitoring live)

| Technique / deliverable | Verdict |
|---|---|
| exe route (silent, GUI-subsystem) | **PASS** — calc opens, no popups |
| DLL route via custom `LoadLibrary` host | **PASS** — calc opens, silent build |
| AMSI patch (`--amsi-patch`) | **PASS** — patch applies, calc opens |
| Ekko sleep obfuscation (`--sleep-obf`) | **PASS** — payload survives the encrypted sleep |
| ETW patch (`--etw-patch`) | **FAIL — behavioral kill.** Trace: `etw:vp ok` then process death; Defender terminates on `VirtualProtect` making ntdll's code page writable, before any byte is written. ntdll modification is kernel-monitored and instant. The ETW patch should be considered non-viable under Defender; AMSI patching is tolerated. |
| `rundll32` host | killed by process-identity detection; renaming the copy (`wtool.exe`) bypassed it — detection keyed on the host name, not the DLL |

- `SetProcessValidCallTargets` was **rejected** by the VM policy — CFG
  whitelisting of section memory is not available; the entry-stub technique
  (finding 8) is the working approach.
- Renaming the host process (`rundll32.exe` → `wtool.exe`) was sufficient to
  avoid behavioral termination under Defender with Behavior Monitoring
  enabled — detection keyed partly on the host process identity.
- Folder exclusions stop file scanning but **not** behavior monitoring.
- Encrypted payload defeats static signature scanning; the loader code and
  the embedded key remain recoverable by static analysis (key travels with
  the blob — obfuscation, not cryptographic protection).

## Layout

- `whisperforge.py`, `builder.py`, `hashes.py`, `crypto.py` — generator
- `templates/` — C templates for the generated loader (section_map.c =
  section-map technique; flip.c, threadless.c = alternates)
- `tests/payload_calccmd.c` — demo payload source
- `tests/build_payload.sh`, `tests/payload.ld` — payload build
- `tests/payload_calccmd_debug_ctx.c` — archived ctx-logging payload variant
  (has the known wf_stage hex-loop write-fault bug on real stacks; kept for
  the report)
- `tests/debug_evidence.md` — evidence bundle from the debugging session
