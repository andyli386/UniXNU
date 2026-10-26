#!/usr/bin/env python3
"""Regression tests for MEM03's independent linked-producer coverage gate."""
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mem03", ROOT / "scripts/audit-thor-mem03-linked.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
BASE = ROOT.parents[2] / "artifacts/candidates/thor-20261026-vmdev-010/kernel.macho"

class ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not BASE.is_file() or m.sha(BASE) != m.OLD_KERNEL_SHA:
            raise RuntimeError("exact immutable MEM02 kernel required for regression")
        cls.old = m.old.disasm(BASE, "_thor_entry09_build_tables")
        cls.good = [(a, "mov w16, #0x13b" if s == "mov\tw16, #0x5a" else s)
                    for a, s in cls.old]
        cls.base = ROOT / ".cache/xnu-work/osfmk/arm64"

    def machine(self):
        return m.BootstrapMachine(self.good).run()

    def source(self, vm=None, header=None):
        return m.verify_sources(vm if vm is not None else (self.base / "thor_entry09_vm.inc.c").read_text(),
                                (self.base / "arm_vm_init.c").read_text(),
                                (self.base / "thor_entry09_early.inc.S").read_text(),
                                header if header is not None else (self.base / "thor_mem03_fb_contract.h").read_text())

    def test_real_MEM02_missing_page90_is_rejected(self):
        with self.assertRaises(m.CoverageError) as caught:
            m.validate_coverage(m.BootstrapMachine(self.old).run())
        self.assertEqual((caught.exception.page, caught.exception.pa), (90, 0xb80b4000))

    def test_full315_page_walk_covers_both_edges(self):
        proof = m.validate_coverage(self.machine())
        self.assertEqual(proof["bootstrap_L3_indices"], [90, 404])
        self.assertEqual(proof["producer_pages"], 315)

    def test_framebuffer_neighbor_before_is_unmapped(self):
        self.assertIsNone(m.walk(self.machine(), m.START - m.PAGE))

    def test_framebuffer_neighbor_after_is_unmapped(self):
        self.assertIsNone(m.walk(self.machine(), m.END))

    def test_owned_RAM_and_KVA_last_byte_preserved(self):
        machine = self.machine()
        self.assertEqual(m.walk(machine, m.OWNED + m.OWNED_BYTES - 1)[0], m.OWNED + m.OWNED_BYTES - 1)
        self.assertEqual(m.walk(machine, m.KVA + m.OWNED_BYTES - 1, m.POOL + m.PAGE)[0],
                         m.OWNED + m.OWNED_BYTES - 1)

    def test_all_real_producer_and_PTE_fault_mutations_rejected(self):
        rejected = m.mutation_rejections(self.good)
        self.assertEqual(len(rejected), 9)
        self.assertTrue(all(rejected.values()))

    def test_314_page_producer_rejected_at_last_page(self):
        rows = [(a, s.replace("#0x13b", "#0x13a")) for a, s in self.good]
        with self.assertRaises(m.CoverageError) as caught:
            m.validate_coverage(m.BootstrapMachine(rows).run())
        self.assertEqual(caught.exception.page, 314)

    def test_extra_neighbor_page_is_rejected(self):
        machine = self.machine()
        machine.mem[m.POOL + 9 * m.PAGE + 405 * 8] = m.END | m.FB_FLAGS
        with self.assertRaises(m.GateError):
            m.validate_coverage(machine)

    def test_unknown_linked_instruction_fails_closed(self):
        rows = list(self.good)
        rows[0] = (rows[0][0], "nop")
        with self.assertRaises(m.GateError):
            m.BootstrapMachine(rows).run()

    def test_store_outside_pool_is_rejected(self):
        rows = list(self.good)
        index = next(i for i, (_, s) in enumerate(rows) if s.startswith("str\txzr"))
        rows[index] = (rows[index][0], "str xzr, [x0]")
        with self.assertRaises(m.GateError):
            m.BootstrapMachine(rows).run()

    def test_callee_saved_corruption_is_rejected(self):
        rows = list(self.good)
        index = next(i for i, (_, s) in enumerate(rows) if s == "dsb\tsy")
        rows[index] = (rows[index][0], "mov x19, #0x1")
        with self.assertRaises(m.GateError):
            m.BootstrapMachine(rows).run()

    def test_shared_header_and_sources_agree(self):
        self.assertTrue(self.source()["shared_C_assembly_contract"])

    def test_header_wrong_page_count_rejected(self):
        header = (self.base / "thor_mem03_fb_contract.h").read_text().replace(
            "THOR_MEM03_FB_PAGES 315", "THOR_MEM03_FB_PAGES 314")
        with self.assertRaises(m.GateError):
            self.source(header=header)

    def test_copied_C_page_count_rejected(self):
        vm = (self.base / "thor_entry09_vm.inc.c").read_text().replace(
            "#define THOR_GRID_FB_PAGES THOR_MEM03_FB_PAGES",
            "#define THOR_GRID_FB_PAGES 315U")
        with self.assertRaises(m.GateError):
            self.source(vm=vm)

    def test_truncated_PA_display_rejected(self):
        vm = (self.base / "thor_entry09_vm.inc.c").read_text().replace(
            "thor_mem03_hex(340,66,pa,16)", "thor_mem03_hex(340,66,pa,8)")
        with self.assertRaises(m.GateError):
            self.source(vm=vm)

    def test_truncated_PAR_display_rejected(self):
        vm = (self.base / "thor_entry09_vm.inc.c").read_text().replace(
            "thor_mem03_hex(52,94,par,16)", "thor_mem03_hex(52,94,par,8)")
        with self.assertRaises(m.GateError):
            self.source(vm=vm)

    def test_diagnostic_cache_extent_drift_rejected(self):
        vm = (self.base / "thor_entry09_vm.inc.c").read_text().replace(
            "va<0xb80a8c00ULL", "va<0xb8195000ULL")
        with self.assertRaises(m.GateError):
            self.source(vm=vm)

    def test_stale_PAR_source_sampling_rejected(self):
        vm = (self.base / "thor_entry09_vm.inc.c").read_text().replace(
            '"at s1e1w, %1\\n" "isb\\n" "mrs %0, par_el1"',
            '"at s1e1w, %1\\n" "isb\\n" "mrs %0, ctr_el0"')
        with self.assertRaises(m.GateError):
            self.source(vm=vm)

    @staticmethod
    def diagnostic_fixture():
        def rows(*lines):
            return [(0x1000 + 4 * i, s) for i, s in enumerate(lines)]
        return {
            "_thor_mem03_probe": rows("at s1e1w, x0", "isb", "mrs x3, PAR_EL1",
                                      "bl _thor_mem03_reject", "ret"),
            "_thor_mem03_reject": rows("str w0, [x1]", "dc cvac, x0", "dsb sy",
                                       "bl _thor_mem03_glyph", "bl _thor_mem03_hex",
                                       "bl _thor_entry09_stop"),
            "_thor_mem03_hex": rows("bl _thor_mem03_glyph", "ret"),
            "_thor_mem03_glyph": rows("ret"),
        }

    def test_diagnostic_real_call_subset_passes(self):
        self.assertTrue(m.verify_diagnostics(self.diagnostic_fixture())["actual_AT_ISB_immediate_PAR_sample"])

    def test_diagnostic_libc_call_rejected(self):
        ins = self.diagnostic_fixture()
        ins["_thor_mem03_glyph"].insert(0, (0xff0, "bl _memset"))
        with self.assertRaises(m.GateError):
            m.verify_diagnostics(ins)

    def test_diagnostic_indirect_call_rejected(self):
        ins = self.diagnostic_fixture()
        ins["_thor_mem03_glyph"].insert(0, (0xff0, "blr x8"))
        with self.assertRaises(m.GateError):
            m.verify_diagnostics(ins)

    def test_PAR_not_forwarded_to_receipt_rejected(self):
        ins = self.diagnostic_fixture()
        ins["_thor_mem03_probe"][2] = (0x1008, "mrs x7, PAR_EL1")
        with self.assertRaises(m.GateError):
            m.verify_diagnostics(ins)

    def test_second_AT_overwriting_PAR_rejected(self):
        ins = self.diagnostic_fixture()
        ins["_thor_mem03_probe"].insert(3, (0x100a, "at s1e1r, x2"))
        with self.assertRaises(m.GateError):
            m.verify_diagnostics(ins)

if __name__ == "__main__":
    unittest.main()
