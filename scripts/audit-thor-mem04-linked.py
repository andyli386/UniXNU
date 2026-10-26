#!/usr/bin/env python3
"""MEM04 linked telemetry audit: real Mach-O data, high-VA text, VM boundaries."""
import argparse
import ast
import datetime
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

m3 = load("mem04_mem03", ROOT / "scripts/audit-thor-mem03-linked.py")
old, h = m3.old, m3.hw11
GateError = m3.GateError

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def uncomment(source):
    return re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)

def array_body(source, name, dimensions):
    dimension_pattern = "".join(r"\[\s*" + str(n) + r"\s*\]" for n in dimensions)
    match = re.search(r"\b" + re.escape(name) + r"\s*" + dimension_pattern +
                      r"\s*=\s*\{(.*?)\}\s*;", uncomment(source), re.S)
    if not match:
        raise GateError("missing fixed telemetry array " + name)
    return match.group(1)

def c_strings(source, name, width):
    body = array_body(source, name, (16, width))
    tokens = re.findall(r'"(?:[^"\\]|\\.)*"', body)
    if len(tokens) != 16:
        raise GateError("telemetry string count mismatch: " + name)
    values = [ast.literal_eval(t) for t in tokens]
    if any(not isinstance(t, str) or not t.isascii() or len(t) >= width for t in values):
        raise GateError("telemetry string does not fit fixed C array: " + name)
    raw = b"".join(t.encode("ascii") + b"\0" * (width - len(t)) for t in values)
    return values, raw


def c_integer(token, source, seen=None):
    token = token.strip()
    if re.fullmatch(r"(?:0x[0-9a-fA-F]+|\d+)[uUlL]*", token):
        return int(token.rstrip("uUlL"), 0)
    if not re.fullmatch(r"[A-Za-z_]\w*", token):
        raise GateError("unsupported C integer expression: " + token)
    seen = set() if seen is None else set(seen)
    if token in seen or len(seen) >= 8:
        raise GateError("cyclic C constant: " + token)
    seen.add(token)
    values = re.findall(r"^#define\s+" + re.escape(token) + r"\s+([^\n]+)$",
                        uncomment(source), re.M)
    if len(values) != 1:
        raise GateError("C constant not uniquely defined: " + token)
    return c_integer(values[0], source, seen)

def parse_contract(header):
    body = array_body(header, "thor_mem04_palette", (16,))
    tokens = [t.strip() for t in body.split(",") if t.strip()]
    if len(tokens) != 16:
        raise GateError("palette must contain exactly 16 entries")
    try:
        palette = [c_integer(t, header) for t in tokens]
    except ValueError as error:
        raise GateError("palette must contain literal RGB values") from error
    if len(set(palette)) != 16 or any(not 0 <= x <= 0xffffff for x in palette):
        raise GateError("palette must contain 16 distinct 24-bit colors")
    if 0x202020 in palette:
        raise GateError("completed color collides with inactive WAIT gray")
    labels, labels_raw = c_strings(header, "thor_mem04_labels", 16)
    states, states_raw = c_strings(header, "thor_mem04_states", 8)
    if any(not t.strip() for t in labels):
        raise GateError("every slot needs an explicit readable label")
    if any(t not in {"WAIT", "PASS", "CALL", "RETURN"} for t in states):
        raise GateError("unknown telemetry state")
    if states[7:9] != ["CALL", "RETURN"]:
        raise GateError("AuxKC CALL and RETURN states lost")
    font_body = array_body(header, "thor_mem04_font", (36, 7))
    font_values = [int(t, 0) for t in re.findall(r"\b(?:0x[0-9a-fA-F]+|\d+)\b", font_body)]
    if len(font_values) != 252 or any(x > 31 for x in font_values):
        raise GateError("font is not a complete 36-glyph 5x7 bitmap")
    glyphs = [tuple(font_values[i * 7:(i + 1) * 7]) for i in range(36)]
    if len(set(glyphs[:16])) != 16 or any(not any(g) for g in glyphs[:16]):
        raise GateError("hex slot IDs have ambiguous/blank glyphs")
    return {"palette": palette, "labels": labels, "states": states,
            "font_values": font_values,
            "raw": {"thor_mem04_palette": struct.pack("<16I", *palette),
                    "thor_mem04_labels": labels_raw,
                    "thor_mem04_states": states_raw,
                    "thor_mem04_font": bytes(font_values)}}

class MachO:
    """Read actual symbol-backed bytes from a little-endian ARM64 Mach-O."""
    def __init__(self, data):
        self.data = data
        if len(data) < 32 or struct.unpack_from("<I", data)[0] != 0xfeedfacf:
            raise GateError("expected little-endian Mach-O64")
        cpu, = struct.unpack_from("<I", data, 4)
        if cpu != 0x0100000c:
            raise GateError("expected ARM64 Mach-O")
        ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
        if 32 + sizeofcmds > len(data):
            raise GateError("truncated Mach-O commands")
        self.segments, self.symbols = [], {}
        symtab = None
        cursor = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, cursor)
            if size < 8 or cursor + size > 32 + sizeofcmds:
                raise GateError("invalid Mach-O load command")
            if cmd == 0x19:
                if size < 72:
                    raise GateError("truncated segment")
                name = data[cursor + 8:cursor + 24].split(b"\0")[0].decode("ascii")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, cursor + 24)
                if fileoff + filesize > len(data):
                    raise GateError("segment file extent exceeds Mach-O")
                self.segments.append((name, vmaddr, vmsize, fileoff, filesize))
            elif cmd == 2:
                if size < 24:
                    raise GateError("truncated symbol table command")
                symtab = struct.unpack_from("<IIII", data, cursor + 8)
            cursor += size
        if symtab is None:
            raise GateError("Mach-O symbols required for compiled-data proof")
        symoff, nsyms, stroff, strsize = symtab
        if symoff + nsyms * 16 > len(data) or stroff + strsize > len(data):
            raise GateError("symbol/string table exceeds Mach-O")
        strings = data[stroff:stroff + strsize]
        for i in range(nsyms):
            strx, kind, _, _, value = struct.unpack_from("<IBBHQ", data, symoff + i * 16)
            if kind & 0xe0 or strx >= len(strings) or kind & 0x0e != 0x0e:
                continue
            end = strings.find(b"\0", strx)
            if end < 0:
                raise GateError("unterminated symbol name")
            name = strings[strx:end].decode("ascii", errors="strict")
            self.symbols.setdefault(name, []).append(value)

    def symbol_bytes(self, name, length):
        addresses = self.symbols.get("_" + name, [])
        if len(addresses) != 1:
            raise GateError("compiled telemetry symbol not unique: " + name)
        address = addresses[0]
        for segment, vmaddr, _, fileoff, filesize in self.segments:
            relative = address - vmaddr
            if 0 <= relative <= filesize - length:
                return self.data[fileoff + relative:fileoff + relative + length], {
                    "symbol": "_" + name, "address": hex(address),
                    "segment": segment, "file_offset": fileoff + relative,
                    "bytes": length}
        raise GateError("telemetry symbol has no complete file-backed bytes: " + name)

def verify_compiled_contract(binary, contract):
    macho = MachO(binary)
    proof = {}
    for name, expected in contract["raw"].items():
        actual, metadata = macho.symbol_bytes(name, len(expected))
        if actual != expected:
            raise GateError("compiled telemetry differs from declared contract: " + name)
        if metadata["segment"] not in {"__TEXT", "__TEXT_EXEC", "__DATA_CONST"}:
            raise GateError("telemetry constant is outside a constant/code segment")
        metadata["sha256"] = hashlib.sha256(actual).hexdigest()
        proof[name] = metadata
    return proof

def register_constants(rows, start, stop):
    """Small constant propagation window for actual stage call arguments."""
    values = {}
    for _, line in rows[start:stop]:
        line = line.split(";")[0].strip()
        match = re.fullmatch(r"mov(?:z)?\s+([xw]\d+),\s*#(-?0x[0-9a-f]+|\d+)", line)
        if match:
            reg, value = match.groups()
            values[int(reg[1:])] = int(value, 0) & ((1 << (32 if reg[0] == "w" else 64)) - 1)
            continue
        match = re.fullmatch(r"movk\s+([xw]\d+),\s*#(0x[0-9a-f]+|\d+)(?:,\s*lsl #(\d+))?", line)
        if match:
            reg, value, shift = match.groups()
            number, shift = int(reg[1:]), int(shift or 0)
            if number in values:
                values[number] = ((values[number] & ~(65535 << shift)) |
                                  (int(value, 0) << shift)) & ((1 << (32 if reg[0] == "w" else 64)) - 1)
            continue
        match = re.fullmatch(r"mov\s+([xw]\d+),\s*([xw]\d+)", line)
        if match:
            dst, source = (int(r[1:]) for r in match.groups())
            if source in values:
                values[dst] = values[source]
            else:
                values.pop(dst, None)
            continue
        if re.search(r"\b(?:bl|blr)\s", line):
            for number in range(19):
                values.pop(number, None)
            continue
        match = re.match(r"(?:\S+)\s+([xw]\d+),", line)
        if match and line.split()[0] not in {"cmp", "ccmp", "str", "stp", "tst"}:
            values.pop(int(match.group(1)[1:]), None)
    return values

def stage_events(rows, palette):
    events = []
    for i, (address, line) in enumerate(rows):
        if re.search(r"\b(?:bl|b)\s+_thor_vm_grid_stage\b", line):
            constants = register_constants(rows, max(0, i - 12), i)
            if 0 not in constants or 1 not in constants:
                raise GateError("stage call slot/color not linked immediate constants at " + hex(address))
            slot, color = constants[0], constants[1]
            if not 0 <= slot < 16 or color != palette[slot]:
                raise GateError("stage call and palette disagree at " + hex(address))
            events.append({"slot": slot, "color": "#%06X" % color,
                           "call_address": hex(address)})
    return events

def verify_renderer_calls(ins):
    allowed = {
        "_thor_mem04_grid_text": {"_thor_mem04_grid_glyph", "_thor_entry09_reset"},
        "_thor_mem04_grid_glyph": {"_thor_entry09_reset"},
    }
    graph = {}
    for name, targets in allowed.items():
        calls = set(m3.direct_calls(ins[name]))
        if not calls <= targets:
            raise GateError("text renderer calls unexpected function: " + name + repr(calls - targets))
        graph[name] = sorted(calls)
    if "_thor_mem04_grid_glyph" not in graph["_thor_mem04_grid_text"]:
        raise GateError("real text renderer does not paint glyphs")
    paint = ins["_thor_vm_grid_paint"]
    text = [i for i, (_, s) in enumerate(paint) if old.invoke(s, "thor_mem04_grid_text")]
    clean = [i for i, (_, s) in enumerate(paint) if "dc" in s and "cvac" in s]
    barrier = [i for i, (_, s) in enumerate(paint) if "dsb" in s and "sy" in s]
    if len(text) != 1 or not clean or not barrier or not text[0] < min(clean) < max(barrier):
        raise GateError("tile text is not completed before tile cache clean/barrier")
    if not any(re.search(r"\bstr\s+w\d+", s) for _, s in ins["_thor_mem04_grid_glyph"]):
        raise GateError("compiled glyph painter has no actual pixel stores")
    forbidden = re.compile(r"#0xb80[0-9a-f]*\b|#0xb81[0-9a-f]*\b")
    for name in allowed:
        if any(forbidden.search(s) for _, s in ins[name]):
            raise GateError("low framebuffer constant in high-VA text renderer")
    return {"callgraph": graph, "text_before_tile_cache_clean_and_DSB": True,
            "actual_glyph_pixel_stores": True, "no_low_framebuffer_constants": True}


def function_body(source, name):
    source = uncomment(source)
    match = re.search(r"\b" + re.escape(name) + r"\s*\([^;{}]*\)\s*\{", source, re.S)
    if not match:
        raise GateError("source function not found: " + name)
    depth, cursor = 1, match.end()
    while cursor < len(source) and depth:
        if source[cursor] == "{":
            depth += 1
        elif source[cursor] == "}":
            depth -= 1
        cursor += 1
    if depth:
        raise GateError("unterminated source function: " + name)
    return source[match.end():cursor - 1]

def relative_luminance(rgb):
    values = [(rgb >> shift & 255) / 255 for shift in (16, 8, 0)]
    linear = [v / 12.92 if v <= 0.04045 else ((v + .055) / 1.055) ** 2.4 for v in values]
    return sum(v * weight for v, weight in zip(linear, (.2126, .7152, .0722)))

def contrast_ratio(first, second):
    low, high = sorted((relative_luminance(first), relative_luminance(second)))
    return (high + .05) / (low + .05)

def verify_display_source(vm, contract):
    required = {
        "THOR_GRID_FB_START": "THOR_MEM03_FB_START",
        "THOR_GRID_FB_END": "THOR_MEM03_FB_END",
        "THOR_GRID_FB_PAGES": "THOR_MEM03_FB_PAGES",
        "THOR_GRID_L3_START": "0U",
        "THOR_GRID_TILE_WIDTH": "328U",
        "THOR_GRID_TILE_HEIGHT": "42U",
        "THOR_GRID_TILE_STEP_X": "352U",
        "THOR_GRID_TILE_STEP_Y": "54U",
        "THOR_GRID_TILE_X0": "16U",
        "THOR_GRID_TILE_Y0": "8U",
    }
    for name, value in required.items():
        if not re.search(r"^#define\s+" + name + r"\s+" + re.escape(value) + r"\s*$", vm, re.M):
            raise GateError("shared display geometry drift: " + name)
    if '#include "thor_mem04_grid_contract.h"' not in vm:
        raise GateError("display contract not included by kernel source")
    glyph = re.sub(r"\s+", "", function_body(vm, "thor_mem04_grid_glyph"))
    text = re.sub(r"\s+", "", function_body(vm, "thor_mem04_grid_text"))
    stage = re.sub(r"\s+", "", function_body(vm, "thor_vm_grid_stage"))
    paint = re.sub(r"\s+", "", function_body(vm, "thor_vm_grid_paint"))
    for token in ("(uintptr_t)THOR_GRID_ALIAS", "glyph>=36U", "x+10U>1440U",
                  "y+14U>224U", "row<7U", "col<5U", "dy<2U", "dx<2U",
                  "(y+row*2U+dy)*1440U+x+col*2U+dx"):
        if token not in glyph:
            raise GateError("glyph bounds/high alias mismatch: " + token)
    for token in ("thor_mem04_grid_glyph(x+10U,y+4U,0U,fg)",
                  "thor_mem04_grid_glyph(x+22U,y+4U,slot,fg)",
                  "i<15U", "x+46U+i*12U,y+4U",
                  "if(c>='0'&&c<='9')thor_mem04_grid_glyph(x+46U+i*12U,y+4U,c-'0',fg)",
                  "i<7U", "x+10U+i*12U,y+24U",
                  'staticconstcharwait[8]="WAIT"',
                  "rgb==0x00202020U?wait:thor_mem04_states[slot]",
                  "rgb==0x00202020U?0x00e0e0e0U:0x00101018U"):
        if token not in text:
            raise GateError("numbered text/state/contrast source mismatch: " + token)
    for label in contract["labels"]:
        if not re.fullmatch("[A-Z0-9 ]+", label):
            raise GateError("label contains character not handled by text renderer")
    if "rgb!=thor_mem04_palette[slot]" not in stage or "gThorGridMask!=((1U<<slot)-1U)" not in stage:
        raise GateError("stage sequence/slot-palette gate missing")
    if "rgb!=0x00202020U&&rgb!=thor_mem04_palette[slot]" not in paint:
        raise GateError("paint accepts non-WAIT colors outside slot palette")
    ratios = [contrast_ratio(rgb, 0x101018) for rgb in contract["palette"]]
    wait_ratio = contrast_ratio(0x202020, 0xe0e0e0)
    if min(ratios + [wait_ratio]) < 4.5:
        raise GateError("text/background contrast below 4.5")
    geometry = h.tile_geometry()
    for index, cell in enumerate(geometry["cells"]):
        x, y, width, height = cell["relative_xywh"]
        # Number 00..0F, at most15 label chars, at most7 state chars.
        rectangles = [(x + 10, y + 4, 22, 14),
                      (x + 46, y + 4, 14 * 12 + 10, 14),
                      (x + 10, y + 24, 6 * 12 + 10, 14)]
        for rx, ry, rw, rh in rectangles:
            if not (x <= rx and y <= ry and rx + rw <= x + width and ry + rh <= y + height):
                raise GateError("text can escape tile " + str(index))
        cell["color_hex"] = "#%06X" % contract["palette"][index]
        cell["id_hex"] = "%02X" % index
        cell["checkpoint"] = contract["labels"][index]
        cell["completed_state"] = contract["states"][index]
        cell["inactive_state"] = "WAIT"
    return {"geometry": geometry, "minimum_active_text_contrast": round(min(ratios), 4),
            "WAIT_text_contrast": round(wait_ratio, 4),
            "hex_IDs_00_to_0F": True,
            "labels_states_and_IDs_fit_each_328x42_tile": True,
            "glyph_store_uses_only_high_alias_source": True,
            "runtime_slot_palette_and_sequential_mask_gates": True}


def verify_native_flow(rows, palette, frontier):
    events = stage_events(rows, palette)
    by_slot = {event["slot"]: event for event in events}
    if len(by_slot) != len(events):
        raise GateError("native function repeats a stage call")
    for slot in (4, 5, 7, 8, 9):
        if slot not in by_slot:
            raise GateError("native VM checkpoint missing: " + str(slot))
    positions = {address: i for i, (address, _) in enumerate(rows)}
    slot_at = {slot: positions[int(event["call_address"], 16)] for slot, event in by_slot.items()}
    names = ("set_mmu_ttb_alternate", "thor_entry10_post_ttbr1",
             "thor_vm_pre_ttbr0_retire_probe", "thor_vm_ttbr0_ready_gate",
             "thor_vm_hw07_fb_prepare", "set_mmu_ttb")
    order = [(name, h.one(rows, name)) for name in names]
    order += [("stage4", slot_at[4]), ("stage5", slot_at[5]),
              ("post_rebind_guard", h.one(rows, "thor_vm_hw09_post_rebind_gate")),
              ("stage7", slot_at[7]), ("native_AuxKC", h.one(rows, "arm_vm_auxkc_init")),
              ("stage8", slot_at[8]), ("stage9", slot_at[9]),
              ("pre_pmap_guard", h.one(rows, "thor_vm_hw09_pre_pmap_gate"))]
    if [i for _, i in order] != sorted(i for _, i in order):
        raise GateError("native MEM04 VM/AuxKC call order violated")
    retire = order[5][1]
    critical = [s for _, s in rows[retire:slot_at[4] + 1]]
    if len(critical) < 5 or not ("tlbi" in critical[1] and "vmalle1is" in critical[1]
                                and critical[2] == "dsb\tish" and critical[3] == "isb"):
        raise GateError("native TTBR0 retirement/TLBI barrier interval changed")
    rebinding = [s for _, s in rows[slot_at[4] + 1:slot_at[5]]]
    if sum(old.invoke(s, "phystokv") for s in rebinding) != 2:
        raise GateError("native pointer rebindings missing")
    if sum(bool(re.search(r"\bstr\s+x0,\s*\[x\d+", s)) for s in rebinding) != 2:
        raise GateError("native high pointer stores missing")
    pmap = h.find_all(rows, "pmap_bootstrap")
    if frontier == "pre-pmap":
        if pmap:
            raise GateError("pre-pmap candidate calls pmap_bootstrap")
    elif len(pmap) != 1 or pmap[0] <= order[-1][1]:
        raise GateError("pmap-return candidate lacks one real ordered native pmap_bootstrap")
    if any(s.split()[0] == "ret" for _, s in rows):
        raise GateError("bounded native arm_vm_init may return into unchecked continuation")
    return {"call_order": [(name, hex(rows[i][0])) for name, i in order],
            "native_TTBR0_TLBI_DSB_ISB": True,
            "native_AuxKC_between_CALL_and_RETURN": True,
            "native_pmap_bootstrap_calls": len(pmap),
            "native_pmap_call_address": hex(rows[pmap[0]][0]) if pmap else None,
            "arm_vm_init_has_no_return_instruction": True}

def verify_retired_text_reachability(ins, code_names):
    forbidden = {"_thor_mem03_probe", "_thor_mem03_reject", "_thor_mem03_hex",
                 "_thor_mem03_glyph", "_thor_entry09_mark",
                 "_thor_entry09_stop", "_thor_entry09_fail"}
    checked = []
    for name in code_names:
        if name.startswith("_thor_mem04_") or name in {
                "_thor_vm_grid_stage", "_thor_vm_grid_paint",
                "_thor_vm_hw09_post_rebind_gate", "_thor_vm_hw09_pre_pmap_gate"}:
            calls = set(m3.direct_calls(ins[name]))
            if calls & forbidden:
                raise GateError("retired MEM04 helper calls low-VA diagnostic: " + name)
            checked.append(name)
    rows = ins["_arm_vm_init"]
    retire = h.one(rows, "set_mmu_ttb")
    if set(m3.direct_calls(rows[retire + 1:])) & forbidden:
        raise GateError("native retired interval calls low framebuffer helper")
    return {"no_low_diagnostic_calls_in_retired_native_interval": True,
            "high_text_and_guard_helpers_checked": sorted(checked)}



def verify_reset_continuation(rows, start):
    """Follow actual branch targets, including a shared earlier cold reset."""
    indices = {address: i for i, (address, _) in enumerate(rows)}
    queue, seen, reset_sites = [start], set(), set()
    while queue:
        i = queue.pop()
        if i in seen:
            continue
        if not 0 <= i < len(rows):
            raise GateError("post-guard continuation falls outside finish")
        seen.add(i)
        if len(seen) > 10000:
            raise GateError("post-guard CFG exceeds bounded audit budget")
        address, line = rows[i]
        call = re.search(r"\b(?:bl|b)\s+(_[A-Za-z0-9_]+)\b", line)
        if call:
            if call.group(1) != "_thor_entry09_reset":
                raise GateError("post-guard continuation calls non-reset helper")
            reset_sites.add(address)
            continue
        op = line.split()[0]
        if op in {"ret", "blr", "br"}:
            raise GateError("post-guard continuation returns/branches indirectly")
        if op == "b" or op.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            target = re.findall(r"0x[0-9a-f]{8,16}", line)
            if not target or int(target[-1], 16) not in indices:
                raise GateError("post-guard branch target is outside finish")
            queue.append(indices[int(target[-1], 16)])
            if op != "b":
                queue.append(i + 1)
        else:
            queue.append(i + 1)
    if not reset_sites:
        raise GateError("post-guard continuation has no reachable reset")
    return {"reachable_reset_addresses": sorted(hex(a) for a in reset_sites),
            "post_guard_CFG_instructions": len(seen),
            "no_call_except_high_only_reset": True}

def verify_bounded_pmap_return(ins, palette):
    native = ins["_arm_vm_init"]
    call = h.one(native, "pmap_bootstrap")
    finish = h.one(native, "thor_mem04_pmap_finish")
    returned = [event for event in stage_events(native, palette) if event["slot"] == 12]
    if len(returned) != 1:
        raise GateError("native pmap RETURN checkpoint is not unique")
    addresses = {a: i for i, (a, _) in enumerate(native)}
    returned_at = addresses[int(returned[0]["call_address"], 16)]
    if not call < returned_at < finish:
        raise GateError("native pmap call/RETURN/finish order violated")
    rows = ins.get("_thor_mem04_pmap_finish")
    if not rows or any(s.split()[0] == "ret" for _, s in rows):
        raise GateError("post-pmap finish can return")
    events = stage_events(rows, palette)
    if [event["slot"] for event in events] != [13]:
        raise GateError("finish lacks one actual PMAP GUARD checkpoint")
    guard_address = int(events[0]["call_address"], 16)
    guard_index = next(i for i, (address, _) in enumerate(rows) if address == guard_address)
    reset_continuation = verify_reset_continuation(rows, guard_index + 1)
    forbidden = {"_pmap_map_globals", "_arm_vm_map", "_disable_preemption",
                 "_thor_entry09_vm_allocate", "_pmap_bootstrap",
                 "_thor_entry09_stop", "_thor_entry09_fail", "_thor_mem03_reject"}
    if set(m3.direct_calls(rows)) & forbidden:
        raise GateError("finish reaches unsafe allocator/map/low-fb continuation")
    return {"native_pmap_call": hex(native[call][0]),
            "native_RETURN_checkpoint": returned[0]["call_address"],
            "noreturn_finish_call": hex(native[finish][0]),
            "finish_GUARD_checkpoint": hex(guard_address),
            "finish_has_no_ret": True,
            "guard_has_high_only_reset_continuation": True,
            "actual_reset_continuation_CFG": reset_continuation}

def checkpoint_contract_from_binary(binary, active):
    macho = MachO(binary)
    palette, _ = macho.symbol_bytes("thor_mem04_palette", 64)
    labels, _ = macho.symbol_bytes("thor_mem04_labels", 256)
    states, _ = macho.symbol_bytes("thor_mem04_states", 128)
    colors = struct.unpack("<16I", palette)
    slots = []
    for index in range(16):
        slots.append({"id": "%02X" % index, "slot": index,
                      "label": labels[index * 16:(index + 1) * 16].split(b"\0")[0].decode("ascii"),
                      "state": states[index * 8:(index + 1) * 8].split(b"\0")[0].decode("ascii"),
                      "color_hex": "#%06X" % colors[index],
                      "active_compiled_checkpoint": index in active})
    return {"compiled_stage_prefix": list(active),
            "reserved_slots": [index for index in range(16) if index not in active],
            "number_base": 16, "slots": slots,
            "slot_metadata_source": "Exact symbol-backed Mach-O bytes"}


def verify_checkpoint_guard(rows, palette, slot, reads, writes):
    """All success paths require actual translation calls before the slot."""
    index = {address: i for i, (address, _) in enumerate(rows)}
    queue, seen = [(0, 0, 0, False)], set()
    successes, resets = 0, 0
    allowed = {"_phystokv", "_thor_vm_s1e1r_ok", "_thor_hw07_writable_pa",
               "_thor_vm_grid_stage", "_thor_entry09_reset"}
    while queue:
        i, nr, nw, marked = queue.pop()
        state = (i, nr, nw, marked)
        if state in seen:
            continue
        seen.add(state)
        if len(seen) > 50000:
            raise GateError("checkpoint guard CFG state budget exceeded")
        address, line = rows[i]
        if old.invoke(line, "thor_vm_s1e1r_ok"):
            nr += 1
        if old.invoke(line, "thor_hw07_writable_pa"):
            nw += 1
        if nr > reads or nw > writes:
            raise GateError("guard translation count exceeds declared checkpoint")
        call = re.search(r"\b(bl|b)\s+(_[A-Za-z0-9_]+)\b", line)
        if call:
            op, name = call.groups()
            if name not in allowed:
                raise GateError("unreviewed guard call: " + name)
            if name == "_thor_entry09_reset":
                resets += 1
                continue
            if name == "_thor_vm_grid_stage":
                arguments = register_constants(rows, max(0, i - 12), i)
                if (arguments.get(0), arguments.get(1)) != (slot, palette[slot]):
                    raise GateError("guard emits wrong numbered/color checkpoint")
                if (nr, nw, marked) != (reads, writes, False):
                    raise GateError("checkpoint reachable before complete guard probes")
                successes += 1
                marked = True
                if op == "b":
                    continue  # Real tail call returns to this helper's caller.
        op = line.split()[0]
        if op == "ret":
            if not marked:
                raise GateError("guard returns before its checkpoint")
            continue
        if op == "b" or op.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            matches = re.findall(r"0x[0-9a-f]{8,16}", line)
            if not matches:
                raise GateError("unresolved guard branch at " + hex(address))
            target = int(matches[-1], 16)
            if target not in index:
                raise GateError("guard branch escapes function")
            queue.append((index[target], nr, nw, marked))
            if op != "b" and i + 1 < len(rows):
                queue.append((i + 1, nr, nw, marked))
        elif i + 1 < len(rows):
            queue.append((i + 1, nr, nw, marked))
        else:
            raise GateError("guard fell out without checkpoint/reset")
    if not successes or not resets:
        raise GateError("guard lacks success and explicit reset paths")
    return {"slot": slot, "actual_EL1_read_probes_before_success": reads,
            "actual_writable_PA_probes_before_success": writes,
            "linked_cfg_states": len(seen), "success_states": successes,
            "failure_reset_states": resets,
            "tail_call_or_guarded_return_verified": True}


def verify_compiled_palette_guard(rows, palette_address):
    loads = [(i, re.search(r"\bldr\s+(w\d+),\s*\[(x\d+),\s*w0,\s*uxtw #2\]", line))
             for i, (_, line) in enumerate(rows) if "uxtw #2" in line]
    loads = [(i, match) for i, match in loads if match]
    if len(loads) != 1:
        raise GateError("stage lacks one real slot-indexed palette load")
    i, match = loads[0]
    color, base = match.groups()
    if i < 2:
        raise GateError("palette address setup missing")
    page = re.search(r"\badrp\s+" + base + r",.*;\s*(0x[0-9a-f]{16})", rows[i - 2][1])
    offset = re.fullmatch(r"add\s+" + base + r",\s*" + base +
                          r",\s*#(0x[0-9a-f]+|\d+)", rows[i - 1][1])
    if not page or not offset or int(page.group(1), 16) + int(offset.group(1), 0) != palette_address:
        raise GateError("real stage palette load points at different compiled data")
    reset = [address for address, line in rows if old.invoke(line, "thor_entry09_reset")]
    if len(reset) != 1 or i + 2 >= len(rows):
        raise GateError("stage palette rejection destination missing")
    compare = rows[i + 1][1]
    if not (re.fullmatch(r"cmp\s+w1,\s*" + color, compare) or
            re.fullmatch(r"cmp\s+" + color + r",\s*w1", compare)):
        raise GateError("loaded palette color is not compared to rgb argument")
    if not re.fullmatch(r"b.ne\s+" + hex(reset[0]), rows[i + 2][1]):
        raise GateError("wrong stage color does not branch to actual reset")
    paint = h.one(rows, "thor_vm_grid_paint")
    if paint <= i + 2:
        raise GateError("palette validation occurs after painting")
    for _, line in rows[:i]:
        op = line.split()[0]
        if op == "b" or op.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
            targets = re.findall(r"0x[0-9a-f]{8,16}", line)
            if targets and int(targets[-1], 16) != reset[0]:
                raise GateError("stage can branch past palette validation")
    return {"compiled_palette_address": hex(palette_address),
            "indexed_palette_load_address": hex(rows[i][0]),
            "actual_rgb_compare_then_mismatch_reset": True,
            "validation_dominates_tile_paint": True}

def verify_grid_helpers(ins, palette, palette_address):
    init, paint, stage = (ins[name] for name in
                          ("_thor_vm_grid_init", "_thor_vm_grid_paint", "_thor_vm_grid_stage"))
    if len(h.find_all(init, "thor_vm_grid_paint")) != 16:
        raise GateError("initialization lacks sixteen actual WAIT tile calls")
    if [event["slot"] for event in stage_events(init, palette)] != [0, 1, 2, 3]:
        raise GateError("four baseline stage calls are not 00..03")
    if not any("dc" in s and "cvac" in s for _, s in init):
        raise GateError("initial high-alias clear lacks cache clean")
    if not any(re.search(r"\bstr\s+w\d+", s) for _, s in paint):
        raise GateError("tile background has no actual pixel stores")
    if len(h.find_all(stage, "thor_vm_grid_paint")) != 1:
        raise GateError("sequential stage function does not call tile painter once")
    for pattern in (r"\blsl\s+w\d+,\s*w\d+,\s*w0",
                    r"\bcmp\s+w\d+,\s*w\d+",
                    r"\borr\s+w\d+,\s*w\d+,\s*w\d+"):
        if not any(re.search(pattern, s) for _, s in stage):
            raise GateError("real sequential bitmask operation missing")
    if not any(old.invoke(s, "thor_entry09_reset") for _, s in stage):
        raise GateError("invalid slot/mask does not reset")
    return {"initial_WAIT_tile_calls": 16,
            "baseline_slot_sequence": [0, 1, 2, 3],
            "real_high_alias_background_and_text_stores": True,
            "real_sequential_mask_gate_and_reset": True,
            "compiled_palette_guard": verify_compiled_palette_guard(stage, palette_address),
            "post_rebind_checkpoint_guard": verify_checkpoint_guard(
                ins["_thor_vm_hw09_post_rebind_gate"], palette, 6, 8, 2),
            "pre_pmap_checkpoint_guard": verify_checkpoint_guard(
                ins["_thor_vm_hw09_pre_pmap_gate"], palette, 10, 7, 4)}

def audit(kernel, dest, frontier="pmap-return"):
    if not kernel.is_file() or dest.exists():
        raise GateError("kernel must exist; immutable report must not")
    base = ROOT / ".cache/xnu-work/osfmk/arm64"
    vm = (base / "thor_entry09_vm.inc.c").read_text()
    arm = (base / "arm_vm_init.c").read_text()
    asm = (base / "thor_entry09_early.inc.S").read_text()
    header = (base / "thor_mem04_grid_contract.h").read_text()
    m3.verify_header((base / "thor_mem03_fb_contract.h").read_text())
    if not re.search(r"mov\s+w16,\s*#THOR_MEM03_FB_PAGES", asm):
        raise GateError("bootstrap no longer consumes shared 315-page count")
    contract = parse_contract(header)
    display = verify_display_source(vm, contract)
    binary = kernel.read_bytes()
    constants = verify_compiled_contract(binary, contract)
    macho = MachO(binary)
    code_names = set()
    for name, addresses in macho.symbols.items():
        if (re.fullmatch(r"_thor_mem04_[A-Za-z0-9_]+", name) and
                name not in {"_" + key for key in contract["raw"]} and len(addresses) == 1):
            address = addresses[0]
            if any(segment == "__TEXT_EXEC" and vmaddr <= address < vmaddr + vmsize
                   for segment, vmaddr, vmsize, _, _ in macho.segments):
                code_names.add(name)
    names = {"_arm_vm_init", "_thor_entry09_build_tables", "_thor_vm_hw07_fb_prepare",
             "_thor_vm_grid_init", "_thor_vm_grid_paint", "_thor_vm_grid_stage",
             "_thor_vm_hw09_post_rebind_gate", "_thor_vm_hw09_pre_pmap_gate",
             "_arm_vm_auxkc_init", "_thor_mem03_probe", "_thor_mem03_reject",
             "_thor_mem03_hex", "_thor_mem03_glyph",
             "_thor_mem04_grid_text", "_thor_mem04_grid_glyph"} | code_names
    ins = {name: old.disasm(kernel, name) for name in sorted(names)}
    low = m3.validate_coverage(m3.BootstrapMachine(ins["_thor_entry09_build_tables"]).run())
    high = m3.verify_high_alias_install(ins["_thor_vm_hw07_fb_prepare"])
    diag = m3.verify_diagnostics(ins)
    entry = m3.verify_reject_entry(ins["_thor_mem03_reject"])
    render = verify_renderer_calls(ins)
    flow = verify_native_flow(ins["_arm_vm_init"], contract["palette"], frontier)
    boundary = verify_retired_text_reachability(ins, names)
    helperproof = verify_grid_helpers(ins, contract["palette"], macho.symbols["_thor_mem04_palette"][0])
    aux = h.hw09.check_auxkc(ins["_arm_vm_auxkc_init"])
    events = {}
    for name in sorted(names):
        if name not in {"_thor_vm_grid_stage", "_thor_vm_grid_paint"}:
            values = stage_events(ins[name], contract["palette"])
            if values:
                events[name] = values
    active = [event["slot"] for values in events.values() for event in values]
    expected = list(range(14 if frontier == "pmap-return" else 11))
    if sorted(active) != expected:
        raise GateError("compiled stage sites differ from bounded frontier: " + repr(active))
    for index in expected:
        if contract["states"][index] == "WAIT":
            raise GateError("active checkpoint mislabeled WAIT")
    for index in range(len(expected), 16):
        if contract["states"][index] != "WAIT":
            raise GateError("inactive checkpoint must remain WAIT")
    if frontier == "pmap-return":
        pmap_path = ROOT / "scripts/audit-thor-mem04-pmap.py"
        if not pmap_path.is_file():
            raise GateError("bounded pmap audit implementation required")
        pmap_module = load("mem04_pmap", pmap_path)
        pmap = pmap_module.audit_pmap(kernel)
        if not isinstance(pmap, dict) or pmap.get("kernel_sha256") != sha(kernel):
            raise GateError("pmap audit is not bound to this exact kernel")
        if pmap.get("bounded_after_pmap_return") is not True:
            raise GateError("pmap domain did not prove bounded return")
        return_boundary = verify_bounded_pmap_return(ins, contract["palette"])
    else:
        return_boundary = {}
        pmap = {"result": "NOT_EXECUTED_PRE_PMAP_FRONTIER",
                "kernel_sha256": sha(kernel), "pmap_bootstrap_executed": False}
    mutations = m3.mutation_rejections(ins["_thor_entry09_build_tables"])
    report = {
        "schema": "thor-mem04-grid-pmap-machinecode-v1",
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "result": "PASS_MEM04_LINKED_READABLE_GRID_BOUNDED_NATIVE_PMAP" if frontier == "pmap-return" else "PASS_MEM04_LINKED_READABLE_GRID_PRE_PMAP",
        "kernel_sha256": sha(kernel), "frontier": frontier,
        "native_pmap_bootstrap_call_compiled": flow["native_pmap_bootstrap_calls"] == 1,
        "bounded_after_pmap_return": bool(return_boundary),
        "pmap_bootstrap_executed": False,
        "checkpoint_contract": checkpoint_contract_from_binary(binary, expected),
        "source_binding": {
            "git_commit": subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True).strip(),
            "script_sha256": sha(Path(__file__)),
            "pmap_audit_script_sha256": sha(ROOT / "scripts/audit-thor-mem04-pmap.py") if frontier == "pmap-return" else None,
            "prepared_source_sha256": {name: sha(ROOT / ".cache/xnu-work" / name) for name in (
                "osfmk/arm64/thor_entry09_vm.inc.c", "osfmk/arm64/arm_vm_init.c",
                "osfmk/arm64/thor_entry09_early.inc.S", "osfmk/arm64/thor_mem03_fb_contract.h",
                "osfmk/arm64/thor_mem04_grid_contract.h", "osfmk/arm64/thor_mem04_pmap_contract.h",
                "osfmk/arm/pmap/pmap.c", "osfmk/arm/pmap/pmap_data.c", "osfmk/kern/lock_group.c")}},
        "display_source_and_geometry": display,
        "compiled_telemetry_arrays": constants,
        "compiled_stage_sites": events,
        "linked_renderer": render,
        "bootstrap_to_grid_contract": low,
        "high_alias_PTE_execution": high,
        "linked_diagnostics": diag, "reject_entry_guard": entry,
        "retirement_boundary": boundary, "linked_native_vm_flow": flow,
        "linked_grid_helpers": helperproof, "native_auxkc": aux,
        "bounded_pmap_audit": pmap, "pmap_return_boundary": return_boundary,
        "producer_fault_injection_rejected": mutations,
        "hardware_tested": False, "phone_actions": 0,
        "arm_vm_init_returned": False,
        "full_VM_initialization_proven": False,
        "single_use_required": True}
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("x") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(json.dumps({"result": report["result"], "kernel_sha256": report["kernel_sha256"],
                      "frontier": frontier, "compiled_active_slots": expected,
                      "compiled_array_symbols": len(constants),
                      "minimum_text_contrast": display["minimum_active_text_contrast"],
                      "phone_actions": 0}, indent=2))
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kernel", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--frontier", choices=("pre-pmap", "pmap-return"), default="pmap-return")
    args = parser.parse_args()
    audit(args.kernel.resolve(), args.out.resolve(), args.frontier)

if __name__ == "__main__":
    main()
