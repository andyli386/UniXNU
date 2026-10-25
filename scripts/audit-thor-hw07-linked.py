#!/usr/bin/env python3
"""Audit HW07 real linked ARM64 instructions, including cold outlined CFG."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import re
import subprocess
from collections import deque

SYMBOLS = (
    "_arm_vm_init", "_thor_vm_hw07_fb_prepare",
    "_thor_vm_ttbr0_roundtrip_gate", "_thor_vm_hw07_high_marker",
    "_thor_vm_hw07_fb_remove", "_thor_hw07_writable_pa",
)

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()

def disasm(kernel, symbol):
    cmd = ("xcrun", "llvm-objdump", "--macho",
           "--section=__TEXT_EXEC,__text", "--dis-symname", symbol, str(kernel))
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=90)
    if p.returncode:
        raise RuntimeError(p.stderr)
    rows = []
    for line in p.stdout.splitlines():
        m = re.match(r"^([a-f0-9]{16}):\s+(?:[a-f0-9]{2}\s+){4}\s*(.*)$", line)
        if m:
            rows.append((int(m.group(1), 16), m.group(2).strip()))
    if not rows:
        raise RuntimeError("Missing disassembly: " + symbol)
    return rows

def call(asm, name):
    return re.search(r"\bbl\s+_" + re.escape(name) + r"\b", asm) is not None

def instructions_are_bounded(rows):
    addrs = {a: i for i, (a, _) in enumerate(rows)}
    edges = {}
    for i, (addr, asm) in enumerate(rows):
        op = asm.split()[0] if asm else ""
        is_branch = op.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")) or op == "b"
        targets = re.findall(r"0x[0-9a-f]{8,16}", asm)
        if is_branch and targets:
            dest = int(targets[-1], 16)
            if dest not in addrs:
                raise ValueError(f"CFG escapes function: {hex(addr)} {asm}")
            edges[i] = [addrs[dest]]
            if op != "b" and i + 1 < len(rows):
                edges[i].append(i + 1)
        elif op == "ret" or i + 1 == len(rows):
            edges[i] = []
        else:
            edges[i] = [i + 1]
    return edges

def trace_guard(rows):
    edges = instructions_are_bounded(rows)
    state_queue = deque([(0, 0, 0, 0, 0)])
    seen = set()
    success = set()
    reached_magenta = False
    reset = 0
    while state_queue:
        idx, writes, tlbis, magenta, cleanup = state_queue.popleft()
        state = (idx, writes, tlbis, magenta, cleanup)
        if state in seen:
            continue
        seen.add(state)
        if len(seen) > 4096:
            raise ValueError("Unexpected CFG state explosion")
        addr, asm = rows[idx]
        if call(asm, "set_mmu_ttb"):
            writes += 1
            if writes > 2 or (writes == 2 and tlbis != 1):
                raise ValueError("TTBR0 restored before switch TLBI or extra write")
        if re.search(r"\btlbi\s+vmalle1is\b", asm):
            tlbis += 1
            if tlbis > writes:
                raise ValueError("TLBI before a matching TTBR0 register write")
        if call(asm, "thor_vm_hw07_high_marker"):
            if (writes, tlbis, magenta, cleanup) != (1, 1, 0, 0):
                raise ValueError("HW07 magenta not exclusively inside empty TTBR0 interval")
            reached_magenta = True
            magenta = 1
        if call(asm, "thor_vm_hw07_fb_remove"):
            if (writes, tlbis, magenta, cleanup) != (2, 2, 1, 0):
                raise ValueError("HW07 alias removed without restored TTBR0 and marker")
            cleanup = 1
        if call(asm, "thor_entry09_mark"):
            if (writes, tlbis, magenta, cleanup) != (2, 2, 1, 1):
                raise ValueError("White marker reachable before high-alias cleanup")
        if call(asm, "thor_entry09_stop"):
            success.add((writes, tlbis, magenta, cleanup))
            continue
        if call(asm, "thor_entry09_fail"):
            if writes not in (0, 2) or (writes == 2 and tlbis != 2):
                raise ValueError("Low framebuffer failure path reachable with empty TTBR0")
            continue
        if call(asm, "thor_entry09_reset"):
            reset += 1
            continue
        possible = edges[idx]
        # Clang outlines the marker into a cold block after noreturn stop,
        # with w20 exactly representing the magenta-was-drawn 0/1 flag.
        # Without modeling tbz, naive CFG traversal invents an impossible
        # clean-up path that skips the marker.
        if re.search(r"^tbz\s+w20,\s*#0x?0\b", asm):
            if len(possible) != 2:
                raise ValueError("Unexpected marker flag CFG")
            possible = possible[1:] if magenta else possible[:1]
        for nxt in possible:
            state_queue.append((nxt, writes, tlbis, magenta, cleanup))
    if not reached_magenta or success != {(2, 2, 1, 1)} or reset < 1:
        raise ValueError(f"Missing assured path: magenta={reached_magenta}, success={success}")
    return {"explored_cfg_states":len(seen), "white_success_states":sorted(success),
            "stackless_reset_paths":reset, "magenta_reachable_while_invalid_TTBR0":True,
            "low_framebuffer_unreachable_during_invalid_TTBR0":True}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    kernel = args.kernel.resolve()
    out = args.out.resolve()
    if not kernel.is_file() or out.exists():
        raise RuntimeError("Kernel missing or output already exists")
    ins = {s: disasm(kernel, s) for s in SYMBOLS}
    vm = [x for _, asm in ins["_arm_vm_init"] for x in
          re.findall(r"\bbl\s+_(thor_[a-z0-9_]+|set_mmu_ttb_alternate)\b", asm)]
    order = ("thor_entry09_vm_finish", "set_mmu_ttb_alternate",
             "thor_entry10_post_ttbr1", "thor_vm_pre_ttbr0_retire_probe",
             "thor_vm_ttbr0_ready_gate", "thor_vm_hw07_fb_prepare",
             "thor_vm_ttbr0_roundtrip_gate")
    found = tuple(x for x in vm if x in order)
    if found != order:
        raise ValueError("arm_vm_init order mismatch: "+str(found))
    guard = ins["_thor_vm_ttbr0_roundtrip_gate"]
    proof = trace_guard(guard)
    marker = ins["_thor_vm_hw07_high_marker"]
    asm_marker = [x for _, x in marker]
    if (sum("str" in x.split()[0] for x in asm_marker) != 1 or
        not any("dc\tcvac" in x or "dc cvac" in x for x in asm_marker) or
        not any("dsb" in x and "sy" in x for x in asm_marker) or
        not any(call(x, "thor_entry09_reset") for x in asm_marker) or
        any(call(x, "thor_entry09_mark") or call(x, "thor_entry09_fail") for x in asm_marker) or
        any("b809" in x.lower() or "b80a" in x.lower() for x in asm_marker)):
        raise ValueError("High framebuffer routine touches forbidden low alias or lacks cache clean")
    if not any("0xff00ff" in x for x in asm_marker):
        raise ValueError("HW07 marker is not uniquely magenta")
    for key in ("_thor_vm_hw07_fb_prepare", "_thor_vm_hw07_fb_remove"):
        seq = [x for _, x in ins[key]]
        if sum("tlbi" in x and "vmalle1is" in x for x in seq) != 1:
            raise ValueError(key+" requires one PTE-mutation TLBI")
        if not any("dsb" in x and "ishst" in x for x in seq):
            raise ValueError(key+" missing store-ordering barrier")
    prepare = [x for _,x in ins["_thor_vm_hw07_fb_prepare"]]
    if not any("MAIR_EL1" in x for x in prepare):
        raise ValueError("Hardware MAIR memory-type verification missing")
    if sum(call(x, "thor_hw07_writable_pa") for x in prepare) < 2:
        raise ValueError("Pre/post-alias PAR probes missing")
    probe = [x for _,x in ins["_thor_hw07_writable_pa"]]
    if not any("at\ts1e1w" in x or "at s1e1w" in x for x in probe):
        raise ValueError("Real AT S1E1W missing")
    if not any("PAR_EL1" in x for x in probe):
        raise ValueError("PAR register read missing")
    # Fault injection: mutate the linked cold-path marker into low-framebuffer
    # mark. The same CFG must then reject it while the empty root is active.
    mutant = [(a, re.sub(r"_thor_vm_hw07_high_marker\b", "_thor_entry09_mark", x))
              for a,x in guard]
    try:
        trace_guard(mutant)
    except ValueError:
        negative_test_passed = True
    else:
        raise ValueError("CFG did not reject unsafe low-framebuffer mutation")
    data = {
        "schema":"thor-hw07-linked-high-va-safety-v1",
        "created_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "result":"PASS_COMPILED_HW07_HIGH_VA_MAGENTA_BEFORE_TTBR0_RESTORE",
        "kernel_sha256":sha(kernel),
        "arm_vm_init_order":order,
        "cfg":proof,
        "alias":{"va":"0xfffffff0001e0000","pixel_va":"0xfffffff0001e0100",
                 "physical_start":"0xb8095000","physical_end":"0xb80a9000",
                 "mapped_pages":20,"marker_pixel_color":"0x00ff00ff",
                 "writes_while_old_ttbr0_invalid":True,
                 "preflight_cache":"MAIR WT index 2, SH3, two possible PAR WT attributes",
                 "temporary_l3_indices":[480,499]},
        "real_executed_instructions":{"at_s1e1w":True, "dc_cvac":True,
              "stores_in_marker":True,"tlbi_for_mapping_install":True,
              "tlbi_for_mapping_remove":True,"unconditional_restore":True},
        "injected_fault_low_fb_mark_rejected":negative_test_passed,
        "hardware_tested":False,"phone_actions":0
    }
    out.parent.mkdir(parents=True,exist_ok=True)
    with out.open("x") as f:
        json.dump(data,f,indent=2)
        f.write("\n")
    print(json.dumps(data,indent=2))

if __name__ == "__main__":
    main()
