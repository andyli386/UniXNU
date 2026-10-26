#!/usr/bin/env python3
"""MEM03 exact linked bootstrap-to-grid framebuffer coverage gate.

Executes the limited, audited A64 bootstrap-table routine as integer/store
instructions, then walks its produced PTEs. This is not CPU or phone emulation.
Unknown instructions, stores outside the owned pool, and contract drift fail.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
START, END, PAGES = 0xb805a000, 0xb8195000, 315
PAGE, POOL, POOL_BYTES = 4096, 0xf9c00000, 65536
OWNED, KVA, OWNED_BYTES = 0xf8004000, 0xfffffff007004000, 64 << 20
PA_MASK = 0x0000fffffffff000
FB_FLAGS = 0x006000000000070b
OLD_KERNEL_SHA = "623b444dc57fc8981562277f1eade9f1ed25818badaa3bfd03ae7ff54a5333aa"

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

hw11 = load("mem03_hw11", ROOT / "scripts/audit-thor-hw11-grid-linked.py")
old = hw11.old

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

class GateError(ValueError):
    pass

class CoverageError(GateError):
    def __init__(self, page, pa, reason):
        self.page, self.pa, self.reason = page, pa, reason
        super().__init__("framebuffer page %d PA %s: %s" % (page, hex(pa), reason))

class BootstrapMachine:
    """Closed instruction subset for the actual stackless table producer."""
    def __init__(self, rows):
        self.rows = rows
        self.by_addr = {a: i for i, (a, _) in enumerate(rows)}
        self.reg = {i: 0xface000000000000 + i for i in range(31)}
        self.reg.update({0: OWNED, 1: KVA, 2: OWNED_BYTES, 3: POOL, 4: POOL_BYTES})
        self.saved = {i: self.reg[i] for i in range(19, 31)}
        self.mem = {a: 0xdeadbeefdeadbeef for a in range(POOL, POOL + POOL_BYTES, 8)}
        self.writes = []
        self.flags = (0, 0, 64)
        self.steps = 0
        self.require_zero = True

    @staticmethod
    def width(reg):
        return 32 if reg.startswith("w") else 64

    def get(self, operand):
        operand = operand.strip()
        if operand.startswith("#"):
            return int(operand[1:], 0)
        if operand in ("xzr", "wzr"):
            return 0
        if not re.fullmatch("[xw][0-9]+", operand):
            raise GateError("unsupported operand: " + operand)
        return self.reg[int(operand[1:])] & ((1 << self.width(operand)) - 1)

    def put(self, reg, value):
        if reg in ("xzr", "wzr"):
            return
        if not re.fullmatch("[xw][0-9]+", reg):
            raise GateError("unsupported destination: " + reg)
        self.reg[int(reg[1:])] = value & ((1 << self.width(reg)) - 1)

    def shifted(self, value, suffix):
        if not suffix:
            return value
        if len(suffix) != 1:
            raise GateError("unsupported shift: " + repr(suffix))
        m = re.fullmatch(r"lsl\s+#(\d+)", suffix[0])
        if not m:
            raise GateError("unsupported shift: " + repr(suffix))
        return value << int(m.group(1))

    def branch(self, target):
        if target.startswith("_"):
            raise GateError("producer rejected input: " + target)
        address = int(target, 0)
        if address not in self.by_addr:
            raise GateError("producer branch escapes function: " + target)
        return self.by_addr[address]

    def run(self):
        pc = 0
        while self.steps < 100000:
            if pc >= len(self.rows):
                raise GateError("producer fell out of function")
            _, line = self.rows[pc]
            line = line.split(";")[0].strip()
            parts = line.split(None, 1)
            op = parts[0]
            arg = [a.strip() for a in parts[1].split(",")] if len(parts) > 1 else []
            pc += 1
            self.steps += 1
            if op in ("mov", "movz", "movn"):
                value = self.shifted(self.get(arg[1]), arg[2:])
                self.put(arg[0], ~value if op == "movn" else value)
            elif op == "movk":
                shift = int(arg[2].split("#")[1]) if len(arg) == 3 else 0
                self.put(arg[0], (self.get(arg[0]) & ~(65535 << shift)) |
                         ((self.get(arg[1]) & 65535) << shift))
            elif op in ("add", "sub", "subs", "and", "orr"):
                lhs = self.get(arg[1])
                rhs = self.shifted(self.get(arg[2]), arg[3:])
                value = {"add": lambda: lhs + rhs, "sub": lambda: lhs - rhs,
                         "subs": lambda: lhs - rhs, "and": lambda: lhs & rhs,
                         "orr": lambda: lhs | rhs}[op]()
                self.put(arg[0], value)
                if op == "subs":
                    self.flags = (lhs, rhs, self.width(arg[0]))
            elif op == "ubfx":
                self.put(arg[0], (self.get(arg[1]) >> self.get(arg[2])) &
                         ((1 << self.get(arg[3])) - 1))
            elif op == "lsr":
                self.put(arg[0], self.get(arg[1]) >> self.get(arg[2]))
            elif op == "cmp":
                self.flags = (self.get(arg[0]),
                              self.shifted(self.get(arg[1]), arg[2:]),
                              self.width(arg[0]))
            elif op == "tst":
                self.flags = (self.get(arg[0]) & self.get(arg[1]), 0,
                              self.width(arg[0]))
            elif op == "str":
                match = re.fullmatch(r"([xw][0-9]+|[xw]zr),\s*\[(x[0-9]+)(?:,\s*([^\]]+))?\](?:,\s*#(0x[0-9a-f]+|\d+))?",
                                     parts[1])
                if not match:
                    raise GateError("unsupported producer store: " + line)
                source, base, offset, post = match.groups()
                address = self.get(base) + (self.get(offset) if offset else 0)
                if self.width(source) != 64 or address % 8 or address not in self.mem:
                    raise GateError("producer store outside owned table pool: " + hex(address))
                value = self.get(source)
                self.mem[address] = value
                self.writes.append((address, value))
                if post:
                    self.put(base, address + int(post, 0))
            elif op == "b":
                pc = self.branch(arg[0])
            elif op.startswith("b."):
                lhs, rhs, width = self.flags
                mask = (1 << width) - 1
                lhs, rhs = lhs & mask, rhs & mask
                conditions = {"eq": lhs == rhs, "ne": lhs != rhs,
                              "lo": lhs < rhs, "cc": lhs < rhs,
                              "hi": lhs > rhs, "hs": lhs >= rhs,
                              "cs": lhs >= rhs, "ls": lhs <= rhs}
                cond = op[2:]
                if cond not in conditions:
                    raise GateError("unsupported condition: " + op)
                if conditions[cond]:
                    pc = self.branch(arg[0])
            elif op in ("dsb", "isb"):
                pass
            elif op == "ret":
                if any(self.reg[i] != value for i, value in self.saved.items()):
                    raise GateError("stackless producer corrupts x19-x30")
                if not self.require_zero:
                    return self
                first = self.writes[:POOL_BYTES // 8]
                if len(first) != POOL_BYTES // 8 or any(v != 0 for _, v in first):
                    raise GateError("whole table pool not zeroed before installation")
                if {a for a, _ in first} != set(self.mem):
                    raise GateError("pool zero coverage incomplete")
                return self
            else:
                raise GateError("unsupported real producer instruction: " + line)
        raise GateError("producer exceeded bounded instruction budget")

def walk(machine, va, root=POOL):
    table = root
    for shift, mask in ((30, 255), (21, 511), (12, 511)):
        address = table + ((va >> shift) & mask) * 8
        if address not in machine.mem:
            raise GateError("table walk escaped owned pool")
        desc = machine.mem[address]
        if not desc & 1:
            return None
        if shift == 21 and desc & 3 == 1:
            return ((desc & 0x0000ffffffe00000) | (va & 0x1fffff), desc)
        if desc & 3 != 3:
            raise GateError("invalid table descriptor")
        if shift == 12:
            return ((desc & PA_MASK) | (va & 4095), desc)
        table = desc & PA_MASK
    raise GateError("unreachable walker state")

def validate_coverage(machine, start=START, end=END, pages=PAGES):
    if (start, end, pages) != (START, END, PAGES):
        raise GateError("requested framebuffer contract drift")
    for index in range(pages):
        pa = start + index * PAGE
        result = walk(machine, pa)
        if result is None:
            raise CoverageError(index, pa, "missing identity PTE")
        translated, descriptor = result
        if translated != pa:
            raise CoverageError(index, pa, "incorrect physical page")
        if descriptor & ~PA_MASK != FB_FLAGS:
            raise CoverageError(index, pa, "incorrect writable/cache/XN attributes")
    for va in (start - PAGE, end):
        if walk(machine, va) is not None:
            raise GateError("framebuffer range extends outside contract at " + hex(va))
    fb_table = POOL + 9 * PAGE
    valid = [i for i in range(512) if machine.mem[fb_table + i * 8] & 1]
    if valid != list(range(90, 405)):
        raise GateError("framebuffer L3 contains unexpected leaves")
    for offset in (0, OWNED_BYTES - 1):
        if walk(machine, OWNED + offset)[0] != OWNED + offset:
            raise GateError("owned RAM identity edge damaged")
        if walk(machine, KVA + offset, POOL + PAGE)[0] != OWNED + offset:
            raise GateError("owned RAM KVA edge damaged")
    return {"producer_pages": pages, "consumer_pages": pages,
            "physical_range": [hex(start), hex(end)],
            "bootstrap_L3_indices": [90, 404],
            "full_pool_zero_before_install": True,
            "all_315_identity_PTEs_and_attributes_match": True,
            "framebuffer_neighbors_unmapped": True,
            "owned_RAM_identity_and_KVA_edges_preserved": True,
            "callee_saved_registers_preserved": True,
            "executed_integer_instructions": machine.steps,
            "actual_table_stores": len(machine.writes)}

def verify_header(header):
    expected = {"THOR_MEM03_FB_START": START, "THOR_MEM03_FB_END": END,
                "THOR_MEM03_FB_PAGES": PAGES}
    for name, value in expected.items():
        hits = re.findall(r"^#define\s+" + name + r"\s+(0x[0-9a-fA-F]+|\d+)\s*$",
                          header, re.M)
        if len(hits) != 1 or int(hits[0], 0) != value:
            raise GateError("shared framebuffer header drift: " + name)
    if (((START >> 12) & 511) + PAGES > 512 or END - START != PAGES * PAGE or
            END > 0xb8000000 + 1440 * 3200 * 4):
        raise GateError("shared header geometry invalid")
    for marker in ("#error MEM03 framebuffer producer and consumer disagree",
                   "#error MEM03 framebuffer crosses the existing bootstrap L3",
                   "#error MEM03 framebuffer exceeds the proven GOP buffer"):
        if marker not in header:
            raise GateError("shared header lost build guard")
    return expected

def verify_sources(vm, arm, asm, header):
    verify_header(header)
    expanded = vm
    for suffix, value in (("START", "0xb805a000ULL"), ("END", "0xb8195000ULL"),
                          ("PAGES", "315U")):
        macro = "#define THOR_GRID_FB_" + suffix + " THOR_MEM03_FB_" + suffix
        if expanded.count(macro) != 1:
            raise GateError("C grid no longer consumes shared contract: " + suffix)
        expanded = expanded.replace(macro, "#define THOR_GRID_FB_" + suffix + " " + value)
    if '#include "thor_mem03_fb_contract.h"' not in vm or '#include "thor_mem03_fb_contract.h"' not in asm:
        raise GateError("C/assembly shared header include missing")
    if not re.search(r"mov\s+w16,\s*#THOR_MEM03_FB_PAGES", asm):
        raise GateError("bootstrap does not consume shared page count")
    if not re.search(r"MOV64\s+x9,\s*THOR_MEM03_FB_START", asm):
        raise GateError("bootstrap does not consume shared physical start")
    # Whitespace-only normalization for the retained HW11 source checker.
    expanded = expanded.replace("THOR_GRID_ALIAS+i*ARM_PGBYTES",
                                "THOR_GRID_ALIAS + i * ARM_PGBYTES")
    proof = hw11.verify_source(expanded, arm)
    for call in ("thor_mem03_probe(pa,pa,0x41U,i)",
                 "thor_mem03_probe(pa,pa,0x42U,i)",
                 "THOR_HW07_FB_START+i*ARM_PGBYTES,0x43U,i",
                 "THOR_GRID_FB_START+i*ARM_PGBYTES,0x44U,i"):
        if call not in vm:
            raise GateError("numbered pre-retirement probe missing: " + call)
    diag = vm[vm.index("static const uint8_t thor_mem03_font"):
              vm.index("thor_entry10_post_ttbr1")]
    if "56U*1440U" not in diag or "va<0xb80a8c00ULL" not in diag:
        raise GateError("diagnostic background/cache extent drift")
    if "thor_mem03_hex(340,66,pa,16)" not in diag or "thor_mem03_hex(52,94,par,16)" not in diag:
        raise GateError("diagnostic truncates PA/PAR")
    if not re.search(r'__asm__ volatile\("at s1e1w, %1\\n" "isb\\n" "mrs %0, par_el1"', diag):
        raise GateError("PAR is not sampled adjacent to the actual AT probe")
    if "thor_mem03_reject(stage,page,pa,par)" not in diag:
        raise GateError("sampled PAR is not passed to fault receipt")
    if "volatile uint32_t *const fb" not in diag:
        raise GateError("diagnostic stores lost volatile semantics")
    # All label/hex rectangles fit in rows64..119, before the timer.
    for x, y, digits in ((52, 66, 4), (196, 66, 4), (340, 66, 16), (52, 94, 16)):
        if not (x >= 0 and x + (digits - 1) * 18 + 15 <= 1440 and
                64 <= y and y + 21 <= 120):
            raise GateError("diagnostic glyph rectangle exceeds original aperture")
    proof["shared_C_assembly_contract"] = True
    proof["numbered_probe_and_raw_64bit_PAR_source"] = True
    proof["diagnostic_pixels_within_original_90_pages"] = True
    return proof

def direct_calls(rows):
    calls = []
    for _, asm in rows:
        match = re.search(r"\b(?:bl|b)\s+(_[A-Za-z0-9_]+)\b", asm)
        if match:
            calls.append(match.group(1))
        if re.search(r"\b(?:blr|br)\s+x", asm):
            raise GateError("indirect branch in bounded diagnostics")
    return calls

def verify_diagnostics(ins):
    allowed = {
        "_thor_mem03_probe": {"_thor_mem03_reject"},
        "_thor_mem03_reject": {"_thor_mem03_glyph", "_thor_mem03_hex",
                               "_thor_entry09_stop", "_thor_entry09_reset"},
        "_thor_mem03_hex": {"_thor_mem03_glyph"},
        "_thor_mem03_glyph": set(),
    }
    graph = {}
    for name, targets in allowed.items():
        calls = set(direct_calls(ins[name]))
        if not calls <= targets:
            raise GateError("diagnostic unexpected call: " + name + " " + repr(calls - targets))
        graph[name] = sorted(calls)
    if "_thor_mem03_reject" not in graph["_thor_mem03_probe"]:
        raise GateError("real probe does not call reject")
    if "_thor_entry09_stop" not in graph["_thor_mem03_reject"]:
        raise GateError("real reject lacks bounded stop")
    probe = [s for _, s in ins["_thor_mem03_probe"]]
    ats = [i for i, s in enumerate(probe) if re.search(r"\bat\s+s1e1w,", s)]
    if len(ats) != 1:
        raise GateError("probe must have exactly one actual AT S1E1W")
    at = ats[0]
    if at + 2 >= len(probe) or probe[at + 1].split()[0] != "isb" or not re.search(
            r"\bmrs\s+x\d+,\s*PAR_EL1", probe[at + 2]):
        raise GateError("raw PAR sample is not immediate after AT/ISB")
    sampled = re.search(r"\bmrs\s+(x\d+),", probe[at + 2]).group(1)
    before_reject = probe[at + 3:]
    if any(re.search(r"\b(?:at|mrs.*PAR_EL1)\b", s) for s in before_reject):
        raise GateError("probe overwrites PAR sample")
    if not any(re.search(r"\b(?:mov|orr)\s+x3,\s*" + sampled + r"\b", s)
               for s in before_reject) and sampled != "x3":
        raise GateError("raw PAR sample not forwarded in reject argument x3")
    reject = [s for _, s in ins["_thor_mem03_reject"]]
    if not any("dc" in s and "cvac" in s for s in reject) or not any("dsb" in s and "sy" in s for s in reject):
        raise GateError("fault pixels lack clean/barrier")
    if not any(re.search(r"\bstr\s+w\d+", s) for s in reject):
        raise GateError("fault background has no actual pixel store")
    return {"callgraph": graph, "actual_AT_ISB_immediate_PAR_sample": True,
            "raw_PAR_passed_to_reject_x3": True,
            "fault_pixels_cleaned_before_bounded_stop": True}


def verify_high_alias_install(rows):
    """Execute the real bounded PTE-store block, not a guessed page count."""
    tlbis = [i for i, (_, s) in enumerate(rows) if "tlbi" in s and "vmalle1is" in s]
    if len(tlbis) != 1:
        raise GateError("prepare lacks a unique high-alias TLBI")
    tlbi = tlbis[0]
    first = next((i for i, (_, s) in enumerate(rows[:tlbi])
                  if re.search(r"\bstr\s+x\d+,\s*\[x\d+,\s*#0xf00\]", s)), None)
    if first is None:
        raise GateError("retained legacy alias store not identified")
    zero_guard = max(i for i in range(first) if rows[i][1].startswith("cbnz"))
    begin = zero_guard + 1
    # Skip the separate preexisting-alias translation check, ending in cbnz.
    if begin >= first:
        raise GateError("alias installer entry not identified")
    end = tlbi - 1
    if rows[end][1] != "dsb\tishst" or rows[tlbi + 1][1] != "dsb\tish" or rows[tlbi + 2][1] != "isb":
        raise GateError("high-alias stores lost DSB/TLBI/DSB/ISB ordering")
    block = list(rows[begin:end])
    block.append((rows[end][0], "ret"))
    match = re.search(r"\[(x\d+),", rows[first][1])
    if not match:
        raise GateError("alias L3 base register unknown")
    base_reg = int(match.group(1)[1:])
    machine = BootstrapMachine(block)
    machine.require_zero = False
    machine.mem = {a: 0 for a in machine.mem}
    table = POOL + 10 * PAGE
    machine.reg[base_reg] = table
    if base_reg in machine.saved:
        machine.saved[base_reg] = table
    machine.run()
    for index in range(512):
        desc = machine.mem[table + index * 8]
        if index < PAGES:
            expected = START + index * PAGE | FB_FLAGS
        elif 480 <= index < 500:
            expected = 0xb8095000 + (index - 480) * PAGE | FB_FLAGS
        else:
            expected = 0
        if desc != expected:
            raise GateError("high alias L3 index %d got %s expected %s" %
                            (index, hex(desc), hex(expected)))
    if len(machine.writes) != 335:
        raise GateError("high alias actual store count differs from 315+20")
    return {"actual_store_block": [hex(block[0][0]), hex(block[-1][0])],
            "actual_PTE_stores": len(machine.writes),
            "grid_L3_indices": [0, 314], "legacy_L3_indices": [480, 499],
            "all_315_grid_PA_and_attributes_match": True,
            "all_20_legacy_PA_and_attributes_match": True,
            "all_other_L3_slots_remain_zero": True,
            "DSB_TLBI_DSB_ISB_order_preserved": True}

def verify_reject_entry(rows):
    pixel = next((i for i, (_, s) in enumerate(rows)
                  if re.search(r"\bstr\s+w\d+", s)), None)
    if pixel is None:
        raise GateError("reject has no pixel store")
    prefix = rows[:pixel]
    reset = [a for a, s in prefix if old.invoke(s, "thor_entry09_reset")]
    if len(reset) != 1:
        raise GateError("reject entry lacks unique reset destination")
    ttbr = [(i, re.search(r"\bmrs\s+(x\d+),\s*TTBR0_EL1", s))
            for i, (_, s) in enumerate(prefix) if "TTBR0_EL1" in s]
    if len(ttbr) != 1 or not ttbr[0][1]:
        raise GateError("reject lacks actual TTBR0 read before pixels")
    ttbr_reg = ttbr[0][1].group(1)
    kva = [i for i, (_, s) in enumerate(prefix)
           if re.search(r"\bcbnz\s+w\d+,\s*" + hex(reset[0]) + r"\b", s)]
    comparisons = [i for i, (_, s) in enumerate(prefix)
                   if re.search(r"\bcmp\s+" + ttbr_reg + r",\s*x\d+\b", s)]
    if len(kva) != 1 or len(comparisons) != 1:
        raise GateError("reject entry lost kva/TTBR0 comparison guards")
    i = comparisons[0]
    if i + 1 >= len(prefix) or not re.search(r"\bb.ne\s+" + hex(reset[0]) + r"\b", prefix[i + 1][1]):
        raise GateError("TTBR0 mismatch can reach fault pixels")
    if not (ttbr[0][0] < kva[0] < i < pixel):
        raise GateError("reject guard ordering violated")
    return {"actual_TTBR0_read_before_pixels": True,
            "kva_active_branch_to_reset_before_pixels": True,
            "TTBR0_mismatch_branch_to_reset_before_pixels": True,
            "failure_reset_address": hex(reset[0]),
            "first_fault_pixel_store": hex(rows[pixel][0])}

def verify_retirement_boundary(ins):
    arm = ins["_arm_vm_init"]
    retire = hw11.one(arm, "set_mmu_ttb")
    forbidden = {"_thor_mem03_probe", "_thor_mem03_reject", "_thor_mem03_hex",
                 "_thor_mem03_glyph", "_thor_entry09_stop", "_thor_entry09_fail",
                 "_thor_entry09_mark"}
    direct = set(direct_calls(arm[retire + 1:]))
    if direct & forbidden:
        raise GateError("low-VA diagnostic called after TTBR0 retirement")
    # Every custom helper reached from the native retired interval is audited.
    for name in ("_thor_vm_grid_stage", "_thor_vm_grid_paint",
                 "_thor_vm_hw09_post_rebind_gate", "_thor_vm_hw09_pre_pmap_gate"):
        if set(direct_calls(ins[name])) & forbidden:
            raise GateError("retired helper calls low-VA diagnostic: " + name)
    return {"no_low_diagnostics_after_native_retirement": True,
            "custom_retired_helpers_checked": 4}

def mutation_rejections(rows):
    # Mutate the real linked producer, then execute it again.
    result = {}
    counts = [i for i, (_, s) in enumerate(rows)
              if re.fullmatch(r"mov\s+w16,\s*#0x13b", s)]
    if len(counts) != 1:
        raise GateError("producer linked page count not uniquely identified")
    count_index = counts[0]
    def changed(index, line):
        value = list(rows)
        value[index] = (value[index][0], line)
        return value
    for count in (90, 314, 316, 423):
        name = "producer_page_count_" + str(count)
        try:
            validate_coverage(BootstrapMachine(changed(count_index, "mov w16, #0x%x" % count)).run())
        except GateError:
            result[name] = True
        else:
            raise GateError("unsafe producer page count accepted: " + str(count))
    step_index = next((i for i in range(count_index + 1, min(count_index + 7, len(rows)))
                       if re.fullmatch(r"add\s+x13,\s*x13,\s*#0x1,\s*lsl #12", rows[i][1])), None)
    if step_index is None:
        raise GateError("producer physical-page progression not identified")
    try:
        validate_coverage(BootstrapMachine(changed(step_index, "add x13, x13, #0x2, lsl #12")).run())
    except GateError:
        result["producer_wrong_PA_stride"] = True
    else:
        raise GateError("unsafe PA stride accepted")
    good = BootstrapMachine(rows).run()
    for name, index, xor in (("wrong_RW_attributes", 90, 0x80),
                             ("wrong_cache_attributes", 90, 4),
                             ("wrong_XN_attributes", 404, 1 << 54),
                             ("last_page_missing", 404, 1)):
        mutated = BootstrapMachine(rows).run()
        mutated.mem[POOL + 9 * PAGE + index * 8] ^= xor
        try:
            validate_coverage(mutated)
        except GateError:
            result[name] = True
        else:
            raise GateError("unsafe PTE accepted: " + name)
    validate_coverage(good)
    return result

def audit(kernel, old_kernel, dest):
    if dest.exists():
        raise GateError("immutable report already exists")
    base = ROOT / ".cache/xnu-work/osfmk/arm64"
    vm = (base / "thor_entry09_vm.inc.c").read_text()
    arm = (base / "arm_vm_init.c").read_text()
    asm = (base / "thor_entry09_early.inc.S").read_text()
    header = (base / "thor_mem03_fb_contract.h").read_text()
    source = verify_sources(vm, arm, asm, header)
    if sha(old_kernel) != OLD_KERNEL_SHA:
        raise GateError("negative baseline kernel SHA mismatch")
    old_rows = old.disasm(old_kernel, "_thor_entry09_build_tables")
    try:
        validate_coverage(BootstrapMachine(old_rows).run())
    except CoverageError as error:
        if (error.page, error.pa) != (90, 0xb80b4000):
            raise GateError("old kernel failed at unexpected page: " + str(error))
        baseline = {"kernel_sha256": OLD_KERNEL_SHA, "rejected": True,
                    "first_unmapped_page": error.page,
                    "first_unmapped_PA": hex(error.pa),
                    "reason": error.reason, "hardware_PC_sample": False}
    else:
        raise GateError("known broken MEM02 kernel unexpectedly accepted")
    names = ["_arm_vm_init", "_thor_entry09_build_tables", "_thor_vm_hw07_fb_prepare",
             "_thor_vm_grid_init", "_thor_vm_grid_paint", "_thor_vm_grid_stage",
             "_thor_vm_hw09_post_rebind_gate", "_thor_vm_hw09_pre_pmap_gate",
             "_arm_vm_auxkc_init", "_thor_mem03_probe", "_thor_mem03_reject",
             "_thor_mem03_hex", "_thor_mem03_glyph"]
    ins = {name: old.disasm(kernel, name) for name in names}
    coverage = validate_coverage(BootstrapMachine(ins["_thor_entry09_build_tables"]).run())
    order = hw11.verify_armvm(ins["_arm_vm_init"])
    helpers = hw11.verify_grid_helpers(ins)
    final = hw11.verify_final_gate_cfg(ins["_thor_vm_hw09_pre_pmap_gate"])
    auxiliary = hw11.hw09.check_auxkc(ins["_arm_vm_auxkc_init"])
    diagnostics = verify_diagnostics(ins)
    boundary = verify_retirement_boundary(ins)
    high_alias = verify_high_alias_install(ins["_thor_vm_hw07_fb_prepare"])
    reject_entry = verify_reject_entry(ins["_thor_mem03_reject"])
    mutations = mutation_rejections(ins["_thor_entry09_build_tables"])
    report = {"schema": "thor-mem03-linked-bootstrap-grid-coverage-v1",
              "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "result": "PASS_MEM03_LINKED_BOOTSTRAP_GRID_COVERAGE_DIAGNOSTICS",
              "kernel_sha256": sha(kernel), "source_checks": source,
              "source_binding": {"git_commit": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
                  "script_sha256": sha(Path(__file__)),
                  "prepared_source_sha256": {name: sha(base / name) for name in ("thor_entry09_vm.inc.c", "arm_vm_init.c", "thor_entry09_early.inc.S", "thor_mem03_fb_contract.h")}},
              "bootstrap_to_grid_contract": coverage, "known_MEM02_negative": baseline,
              "tile_geometry": hw11.tile_geometry(), "linked_native_arm_vm": order,
              "linked_grid_helpers": helpers, "linked_pre_pmap_CFG": final,
              "native_auxkc": auxiliary, "linked_diagnostics": diagnostics,
              "retirement_boundary": boundary, "high_alias_PTE_execution": high_alias,
              "reject_entry_guard": reject_entry, "fault_injection_rejected": mutations,
              "hardware_tested": False, "phone_actions": 0,
              "pmap_bootstrap_executed": False, "arm_vm_init_returned": False,
              "single_use_required": True}
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(json.dumps({"result": report["result"], "kernel_sha256": report["kernel_sha256"],
                      "producer_pages": PAGES, "old_kernel_first_missing_page": 90,
                      "mutations_rejected": len(mutations),
                      "CFG_states": final["linked_cfg_states"], "phone_actions": 0}, indent=2))
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--old-kernel", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    audit(args.kernel.resolve(), args.old_kernel.resolve(), args.out.resolve())

if __name__ == "__main__":
    main()
