#!/usr/bin/env python3
"""Negative-first tests for MEM04 compiled telemetry contracts."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mem04", ROOT / "scripts/audit-thor-mem04-linked.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def sample_header():
    palette = [0x123400 + i * 17 for i in range(16)]
    labels = ["STAGE%02X" % i for i in range(16)]
    states = ["PASS"] * 7 + ["CALL", "RETURN", "PASS", "PASS"] + ["WAIT"] * 5
    font = [[i & 31, i >> 5, 0, 0, 0, 0, 31] for i in range(36)]
    return (
        "static const uint32_t thor_mem04_palette[16]={" + ",".join(hex(x) for x in palette) + "};\n"
        "static const char thor_mem04_labels[16][16]={" + ",".join('"%s"' % x for x in labels) + "};\n"
        "static const char thor_mem04_states[16][8]={" + ",".join('"%s"' % x for x in states) + "};\n"
        "static const uint8_t thor_mem04_font[36][7]={" +
        ",".join("{" + ",".join(str(x) for x in glyph) + "}" for glyph in font) + "};\n")

def fake_macho(contract, segment_name=b"__TEXT", duplicate=False):
    names = list(contract["raw"])
    data = bytearray(512)
    offsets = {}
    for name in names:
        offsets[name] = len(data)
        data.extend(contract["raw"][name])
    if duplicate:
        names.append(names[0])
    symoff = len(data)
    strings = bytearray(b"\0")
    for name in names:
        strx = len(strings)
        strings.extend(("_" + name).encode() + b"\0")
        data.extend(struct.pack("<IBBHQ", strx, 0x0e, 1, 0,
                                0x100000000 + offsets[name]))
    stroff = len(data)
    data.extend(strings)
    struct.pack_into("<8I", data, 0, 0xfeedfacf, 0x0100000c, 0, 2, 2, 96, 0, 0)
    struct.pack_into("<II16sQQQQIIII", data, 32, 0x19, 72, segment_name,
                     0x100000000, len(data), 0, len(data), 5, 5, 0, 0)
    struct.pack_into("<6I", data, 104, 2, 24, symoff, len(names), stroff, len(strings))
    return bytes(data), offsets

class TelemetryTests(unittest.TestCase):
    def setUp(self):
        self.header = sample_header()
        self.contract = m.parse_contract(self.header)

    def test_all_sixteen_slots_have_distinct_palette(self):
        self.assertEqual(len(set(self.contract["palette"])), 16)

    def test_compiled_palette_labels_states_and_font_match(self):
        binary, _ = fake_macho(self.contract)
        self.assertEqual(len(m.verify_compiled_contract(binary, self.contract)), 4)

    def test_repeated_color_is_rejected(self):
        header = self.header.replace("0x123411", "0x123400")
        with self.assertRaises(m.GateError):
            m.parse_contract(header)

    def test_inactive_gray_collision_is_rejected(self):
        header = self.header.replace("0x123400", "0x202020")
        with self.assertRaises(m.GateError):
            m.parse_contract(header)

    def test_auxkc_call_and_return_cannot_be_swapped(self):
        header = self.header.replace('"CALL","RETURN"', '"RETURN","CALL"')
        with self.assertRaises(m.GateError):
            m.parse_contract(header)

    def test_unknown_state_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.parse_contract(self.header.replace('"WAIT"', '"READY"', 1))

    def test_overlong_label_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.parse_contract(self.header.replace('"STAGE00"', '"THIS LABEL IS TOO LONG"'))

    def test_empty_label_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.parse_contract(self.header.replace('"STAGE00"', '""'))

    def test_incomplete_font_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.parse_contract(self.header.replace("thor_mem04_font[36][7]", "thor_mem04_font[35][7]"))

    def test_ambiguous_hex_id_font_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.parse_contract(self.header.replace("{1,0,0,0,0,0,31}", "{0,0,0,0,0,0,31}"))

    def test_compiled_palette_corruption_is_rejected(self):
        binary, positions = fake_macho(self.contract)
        corrupted = bytearray(binary)
        corrupted[positions["thor_mem04_palette"]] ^= 1
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(bytes(corrupted), self.contract)

    def test_compiled_label_corruption_is_rejected(self):
        binary, positions = fake_macho(self.contract)
        corrupted = bytearray(binary)
        corrupted[positions["thor_mem04_labels"] + 16] ^= 1
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(bytes(corrupted), self.contract)

    def test_compiled_state_corruption_is_rejected(self):
        binary, positions = fake_macho(self.contract)
        corrupted = bytearray(binary)
        corrupted[positions["thor_mem04_states"] + 7 * 8] ^= 1
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(bytes(corrupted), self.contract)

    def test_compiled_font_corruption_is_rejected(self):
        binary, positions = fake_macho(self.contract)
        corrupted = bytearray(binary)
        corrupted[positions["thor_mem04_font"] + 8] ^= 1
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(bytes(corrupted), self.contract)

    def test_nonconstant_segment_is_rejected(self):
        binary, _ = fake_macho(self.contract, segment_name=b"__DATA")
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(binary, self.contract)

    def test_duplicate_compiled_symbol_is_rejected(self):
        binary, _ = fake_macho(self.contract, duplicate=True)
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(binary, self.contract)

    def test_truncated_macho_is_rejected(self):
        binary, _ = fake_macho(self.contract)
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(binary[:-50], self.contract)

    def test_stage_call_slot_color_matches_binary_palette(self):
        color = self.contract["palette"][2]
        rows = [(0x1000, "mov w0, #0x2"), (0x1004, "mov w1, #%s" % hex(color)),
                (0x1008, "bl _thor_vm_grid_stage")]
        self.assertEqual(m.stage_events(rows, self.contract["palette"])[0]["slot"], 2)

    def test_wrong_stage_color_is_rejected(self):
        rows = [(0x1000, "mov w0, #0x2"), (0x1004, "mov w1, #0x123400"),
                (0x1008, "bl _thor_vm_grid_stage")]
        with self.assertRaises(m.GateError):
            m.stage_events(rows, self.contract["palette"])

    def test_unknown_call_argument_is_rejected(self):
        rows = [(0x1000, "mov w0, #0x2"), (0x1004, "ldr w1, [x8]"),
                (0x1008, "bl _thor_vm_grid_stage")]
        with self.assertRaises(m.GateError):
            m.stage_events(rows, self.contract["palette"])

    @staticmethod
    def renderer():
        def rows(*lines):
            return [(0x1000 + 4 * i, line) for i, line in enumerate(lines)]
        return {
            "_thor_mem04_grid_text": rows("bl _thor_mem04_grid_glyph", "ret"),
            "_thor_mem04_grid_glyph": rows("str w3, [x8]", "ret"),
            "_thor_vm_grid_paint": rows("str w1, [x8]", "bl _thor_mem04_grid_text", "dc cvac, x0", "dsb sy", "ret")}

    def test_text_is_painted_before_cache_clean(self):
        self.assertTrue(m.verify_renderer_calls(self.renderer())["text_before_tile_cache_clean_and_DSB"])

    def test_text_after_cache_clean_is_rejected(self):
        ins = self.renderer()
        ins["_thor_vm_grid_paint"][1], ins["_thor_vm_grid_paint"][2] = (
            ins["_thor_vm_grid_paint"][2], ins["_thor_vm_grid_paint"][1])
        with self.assertRaises(m.GateError):
            m.verify_renderer_calls(ins)

    def test_renderer_libc_call_is_rejected(self):
        ins = self.renderer()
        ins["_thor_mem04_grid_glyph"].insert(0, (0xff0, "bl _printf"))
        with self.assertRaises(m.GateError):
            m.verify_renderer_calls(ins)

    def test_renderer_indirect_call_is_rejected(self):
        ins = self.renderer()
        ins["_thor_mem04_grid_glyph"].insert(0, (0xff0, "blr x8"))
        with self.assertRaises(m.GateError):
            m.verify_renderer_calls(ins)

    def test_low_framebuffer_renderer_is_rejected(self):
        ins = self.renderer()
        ins["_thor_mem04_grid_glyph"].insert(0, (0xff0, "movk x8, #0xb805, lsl #16"))
        with self.assertRaises(m.GateError):
            m.verify_renderer_calls(ins)


    def test_C_palette_macro_is_resolved_without_eval(self):
        header = "#define MEM04_TEST_RGB 0x123400U\n" + self.header.replace(
            "0x123400", "MEM04_TEST_RGB", 1)
        self.assertEqual(m.parse_contract(header)["palette"][0], 0x123400)

    def test_cyclic_C_palette_macro_is_rejected(self):
        header = "#define MEM04_TEST_RGB MEM04_TEST_RGB\n" + self.header.replace(
            "0x123400", "MEM04_TEST_RGB", 1)
        with self.assertRaises(m.GateError):
            m.parse_contract(header)

    def actual_display(self):
        base = ROOT / ".cache/xnu-work/osfmk/arm64"
        return ((base / "thor_entry09_vm.inc.c").read_text(),
                m.parse_contract((base / "thor_mem04_grid_contract.h").read_text()))

    def test_actual_numbered_text_geometry_and_contrast(self):
        vm, contract = self.actual_display()
        proof = m.verify_display_source(vm, contract)
        self.assertEqual(len(proof["geometry"]["cells"]), 16)
        self.assertGreaterEqual(proof["minimum_active_text_contrast"], 4.5)

    def test_TTBR_digit_renderer_regression_is_rejected(self):
        vm, contract = self.actual_display()
        vm = vm.replace("if(c>='0' && c<='9')thor_mem04_grid_glyph(x+46U+i*12U,y+4U,c-'0',fg);", "")
        with self.assertRaises(m.GateError):
            m.verify_display_source(vm, contract)

    def test_repeated_00_id_regression_is_rejected(self):
        vm, contract = self.actual_display()
        vm = vm.replace("thor_mem04_grid_glyph(x+22U,y+4U,slot,fg)",
                        "thor_mem04_grid_glyph(x+22U,y+4U,0U,fg)")
        with self.assertRaises(m.GateError):
            m.verify_display_source(vm, contract)

    def test_wrong_slot_palette_gate_is_rejected(self):
        vm, contract = self.actual_display()
        vm = vm.replace("rgb != thor_mem04_palette[slot]", "rgb != 0U")
        with self.assertRaises(m.GateError):
            m.verify_display_source(vm, contract)

    def test_text_outside_tile_source_is_rejected(self):
        vm, contract = self.actual_display()
        vm = vm.replace("x+46U+i*12U,y+4U", "x+320U+i*12U,y+4U")
        with self.assertRaises(m.GateError):
            m.verify_display_source(vm, contract)

    def test_low_contrast_completed_background_is_rejected(self):
        vm, contract = self.actual_display()
        contract["palette"][0] = 0x101019
        with self.assertRaises(m.GateError):
            m.verify_display_source(vm, contract)

    def test_checkpoint_metadata_is_read_from_binary(self):
        binary, _ = fake_macho(self.contract)
        proof = m.checkpoint_contract_from_binary(binary, list(range(14)))
        self.assertEqual(proof["number_base"], 16)
        self.assertEqual(proof["reserved_slots"], [14, 15])
        self.assertEqual(proof["slots"][13]["id"], "0D")
        self.assertEqual(proof["slots"][7]["state"], "CALL")

    def bounded_native(self):
        def rows(*lines):
            return [(0x1000 + 4 * i, line) for i, line in enumerate(lines)]
        colors = self.contract["palette"]
        return {
            "_arm_vm_init": rows("bl _pmap_bootstrap", "mov w0, #0xc",
                "mov w1, #%s" % hex(colors[12]), "bl _thor_vm_grid_stage",
                "bl _thor_mem04_pmap_finish"),
            "_thor_mem04_pmap_finish": rows("mov w0, #0xd",
                "mov w1, #%s" % hex(colors[13]), "bl _thor_vm_grid_stage",
                "bl _thor_entry09_reset")}

    def test_real_call_RETURN_guard_stop_boundary_shape(self):
        proof = m.verify_bounded_pmap_return(self.bounded_native(), self.contract["palette"])
        self.assertTrue(proof["finish_has_no_ret"])

    def test_post_pmap_return_into_unchecked_code_is_rejected(self):
        ins = self.bounded_native()
        ins["_thor_mem04_pmap_finish"].append((0x2000, "ret"))
        with self.assertRaises(m.GateError):
            m.verify_bounded_pmap_return(ins, self.contract["palette"])

    def test_post_pmap_low_framebuffer_stop_is_rejected(self):
        ins = self.bounded_native()
        ins["_thor_mem04_pmap_finish"][-1] = (0x100c, "bl _thor_entry09_stop")
        with self.assertRaises(m.GateError):
            m.verify_bounded_pmap_return(ins, self.contract["palette"])


    def test_real_MEM03_kernel_cannot_masquerade_as_MEM04_display(self):
        base = ROOT.parents[2] / "artifacts/candidates/thor-20261026-vmdev-012/kernel.macho"
        if not base.is_file():
            self.skipTest("historical MEM03 kernel not mounted")
        _, contract = self.actual_display()
        with self.assertRaises(m.GateError):
            m.verify_compiled_contract(base.read_bytes(), contract)


    @staticmethod
    def palette_guard():
        lines = ["adrp x8, -1 ; 0x0000000100000000", "add x8, x8, #0x200",
                 "ldr w8, [x8, w0, uxtw #2]", "cmp w1, w8",
                 "b.ne 0x1020", "bl _thor_vm_grid_paint", "ret",
                 "nop", "bl _thor_entry09_reset"]
        return [(0x1000 + 4 * i, line) for i, line in enumerate(lines)]

    def test_real_palette_data_pointer_and_color_guard_shape(self):
        self.assertTrue(m.verify_compiled_palette_guard(self.palette_guard(), 0x100000200)[
            "validation_dominates_tile_paint"])

    def test_stage_palette_wrong_data_address_is_rejected(self):
        with self.assertRaises(m.GateError):
            m.verify_compiled_palette_guard(self.palette_guard(), 0x100000204)

    def test_stage_palette_wrong_index_register_is_rejected(self):
        rows = self.palette_guard()
        rows[2] = (rows[2][0], "ldr w8, [x8, w1, uxtw #2]")
        with self.assertRaises(m.GateError):
            m.verify_compiled_palette_guard(rows, 0x100000200)

    def test_stage_rgb_compared_to_itself_is_rejected(self):
        rows = self.palette_guard()
        rows[3] = (rows[3][0], "cmp w1, w1")
        with self.assertRaises(m.GateError):
            m.verify_compiled_palette_guard(rows, 0x100000200)

    def test_reversed_color_rejection_branch_is_rejected(self):
        rows = self.palette_guard()
        rows[4] = (rows[4][0], "b.eq 0x1020")
        with self.assertRaises(m.GateError):
            m.verify_compiled_palette_guard(rows, 0x100000200)

    def guarded_checkpoint(self):
        lines = ["cbz w8, 0x0"]
        lines += ["bl _thor_vm_s1e1r_ok"] * 7
        lines += ["bl _thor_hw07_writable_pa"] * 4
        lines += ["mov w0, #0xa", "mov w1, #%s" % hex(self.contract["palette"][10]),
                  "b _thor_vm_grid_stage", "bl _thor_entry09_reset"]
        lines[0] = "cbz w8, 0x%016x" % (0x1000 + 4 * (len(lines) - 1))
        return [(0x1000 + 4 * i, line) for i, line in enumerate(lines)]

    def test_guarded_stage_tail_call_is_valid_return(self):
        proof = m.verify_checkpoint_guard(self.guarded_checkpoint(),
                                         self.contract["palette"], 10, 7, 4)
        self.assertTrue(proof["tail_call_or_guarded_return_verified"])

    def test_checkpoint_skipping_translation_probe_is_rejected(self):
        rows = self.guarded_checkpoint()
        rows[1] = (rows[1][0], "nop")
        with self.assertRaises(m.GateError):
            m.verify_checkpoint_guard(rows, self.contract["palette"], 10, 7, 4)

    def test_checkpoint_return_before_success_is_rejected(self):
        rows = self.guarded_checkpoint()
        rows[1] = (rows[1][0], "ret")
        with self.assertRaises(m.GateError):
            m.verify_checkpoint_guard(rows, self.contract["palette"], 10, 7, 4)

if __name__ == "__main__":
    unittest.main()
