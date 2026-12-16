"""Hash parity tests: Python implementations vs known vectors and vs the
exact C logic in HASH_C_SNIPPET (compiled with host gcc for each algorithm).
"""

import os
import re
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import hashes

SAMPLES = [
    b"hello", b"kernel32.dll", b"ntdll.dll", b"advapi32.dll", b"iphlpapi.dll",
    b"amsi.dll", b"gdi32.dll", b"user32.dll", b"sbiedll.dll", b"dbghelp.dll",
    b"vmcheck.dll", b"NtCreateSection",
]
MODULES = [b"ntdll.dll", b"kernel32.dll", b"advapi32.dll", b"iphlpapi.dll",
           b"amsi.dll", b"gdi32.dll", b"user32.dll", b"sbiedll.dll",
           b"dbghelp.dll", b"vmcheck.dll"]


def _djb2_ref(data):
    h = 5381
    for b in data:
        h = (h * 33 + b) & 0xFFFFFFFF
    return h


def _ror13_ref(data):
    h = 0
    for b in data:
        h = (((h >> 13) | (h << 19)) & 0xFFFFFFFF) + b
        h &= 0xFFFFFFFF
    return h


def test_known_vectors():
    assert hashes.crc32(b"hello") == zlib.crc32(b"hello") & 0xFFFFFFFF
    assert hashes.crc32(b"hello") == 0x3610A686
    assert hashes.fnv1a(b"hello") == 0x4F9F2CAB
    # 0x2b5d5c43 (suggested vector) does not match the contract algorithm
    # (h=5381, h=h*33+b -> 0xf923099 for b"hello"); assert against an
    # independent reimplementation of the contract algorithm instead.
    assert hashes.djb2(b"hello") == 0x0F923099
    assert hashes.djb2(b"hello") == _djb2_ref(b"hello")
    r = hashes.ror13(b"hello")
    assert isinstance(r, int) and 0 <= r <= 0xFFFFFFFF
    assert r == _ror13_ref(b"hello")
    assert hashes.ror13(b"hello") == hashes.ror13(b"hello")


def test_module_hash_utf16le_upper():
    # module hash = ASCII-hash fn over UTF-16LE bytes of UPPERCASED name
    for mod in MODULES:
        expect = hashes.HASH_FUNCS["djb2"](mod.upper().decode().encode("utf-16-le"))
        assert hashes.module_hash(mod.decode(), "djb2") == expect
        for algo in ("ror13", "crc32", "fnv1a"):
            e = hashes.HASH_FUNCS[algo](mod.upper().decode().encode("utf-16-le"))
            assert hashes.module_hash(mod.decode(), algo) == e


def _run_c(algo):
    src = "#define HASH_ALGO %d\n#define WF_HASH_TEST_MAIN 1\n%s" % (
        algo, hashes.HASH_C_SNIPPET)
    with tempfile.TemporaryDirectory() as td:
        cpath = os.path.join(td, "h.c")
        bpath = os.path.join(td, "h")
        with open(cpath, "w") as fh:
            fh.write(src)
        subprocess.run(["/usr/bin/gcc", "-O2", "-Wall", "-Wextra", "-o", bpath, cpath],
                       check=True)
        out = subprocess.run([bpath], capture_output=True, text=True, check=True).stdout
    vals = {}
    for line in out.strip().splitlines():
        m = re.match(r"^(M:)?(\S+) ([0-9a-f]{8})$", line)
        if m:
            key = ("M:" + m.group(2)) if m.group(1) else m.group(2)
            vals[key] = int(m.group(3), 16)
    return vals


def test_c_parity_all_algorithms():
    for algo_name, algo_num in hashes.ALGOS.items():
        vals = _run_c(algo_num)
        for s in SAMPLES:
            text = s.decode()
            assert vals[text] == hashes.HASH_FUNCS[algo_name](s), \
                "%s/%s: C 0x%08x != py 0x%08x" % (algo_name, text, vals[text],
                                                  hashes.HASH_FUNCS[algo_name](s))
        for m in MODULES:
            text = m.decode()
            key = "M:" + text
            expect = hashes.module_hash(text, algo_name)
            assert vals[key] == expect, \
                "%s/%s: C 0x%08x != py 0x%08x" % (algo_name, key, vals[key], expect)


def test_emit_hash_defs():
    text = hashes.emit_hash_defs("djb2")
    assert "#define HASH_NT CREATESECTION" not in text
    assert "#define HASH_NTCREATESECTION 0x%08xUL" % hashes.func_hash("NtCreateSection") in text
    assert "#define HASH_M_SBIEDLL_DLL 0x%08xUL" % hashes.module_hash("sbiedll.dll") in text
    assert "#define HASH_M_DBGHELP_DLL 0x%08xUL" % hashes.module_hash("dbghelp.dll") in text
    assert "#define HASH_M_VMCHECK_DLL 0x%08xUL" % hashes.module_hash("vmcheck.dll") in text
    for mod, funcs in hashes.REQUIRED_APIS.items():
        for f in funcs:
            assert "#define HASH_%s 0x%08xUL" % (f.upper(), hashes.func_hash(f)) in text


def test_emit_hash_defs_module_aliases_match_real_names():
    # regression: HASH_M_<MOD>_DLL must hash "<mod>.dll" (the string the
    # runtime actually matches against BaseDllName), not the bare module key.
    import sys, os, re
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    import hashes
    hdr = hashes.emit_hash_defs("djb2")
    def val(name):
        return int(re.search(r"#define HASH_M_%s 0x([0-9a-f]+)UL" % name, hdr).group(1), 16)
    assert val("KERNEL32_DLL") == hashes.module_hash("kernel32.dll") == 0x4FF6EC75
    assert val("NTDLL_DLL") == hashes.module_hash("ntdll.dll")
    for mod in ("kernel32", "ntdll", "advapi32", "amsi"):
        assert val(mod.upper()) == hashes.module_hash(mod)
    assert val("SBIEDLL_DLL") == hashes.module_hash("sbiedll.dll")
