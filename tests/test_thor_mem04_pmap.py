#!/usr/bin/env python3
"""Regression tests for the bounded native pmap machine-code gate."""
import importlib.util, unittest
from unittest.mock import patch
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('mem04_pmap',ROOT/'scripts/audit-thor-mem04-pmap.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
def rows(*a):return [(0x1000+4*i,s) for i,s in enumerate(a)]
class PmapGateTests(unittest.TestCase):
    def test_independent_budget_is_42_plus1_pages(self):
        a=m.compute_budget();self.assertEqual((a['ptd_per_page'],a['PTD_root_pages'],a['total_bytes']),(51,2,176128))
    def test_16k_page_budget_rejected(self):
        with self.assertRaises(m.GateError):m.compute_budget(page_shift=14)
    def test_wrong_cacheline_budget_rejected(self):
        with self.assertRaises(m.GateError):m.compute_budget(line_shift=7)
    def test_wrong_descriptor_ABI_rejected(self):
        with self.assertRaises(m.GateError):m.compute_budget(descriptor=56)
    def test_ADT_asid_override_budget_rejected(self):
        with self.assertRaises(m.GateError):m.compute_budget(asids=4096)
    def test_metadata_guard_dominates_zero(self):
        a=rows('mov w2, #0x1','bl _thor_mem04_pmap_write_guard','bl _phystokv','bl _bzero','ret')
        self.assertTrue(m.verify_guarded_zero(a,1)['guard_dominates_dynamic_zero'])
    def test_asid_guard_dominates_zero(self):
        a=rows('mov w2, #0x2','bl _thor_mem04_pmap_write_guard','bl _phystokv','bl _bzero','ret')
        self.assertEqual(m.verify_guarded_zero(a,2)['phase'],2)
    def test_missing_metadata_guard_rejected(self):
        with self.assertRaises(m.GateError):m.verify_guarded_zero(rows('mov w2, #1','nop','bl _bzero','ret'),1)
    def test_wrong_write_phase_rejected(self):
        a=rows('mov w2, #0x2','bl _thor_mem04_pmap_write_guard','bl _bzero','ret')
        with self.assertRaises(m.GateError):m.verify_guarded_zero(a,1)
    def test_branch_skipping_metadata_guard_rejected(self):
        a=rows('mov w2, #0x1','cbz w3, 0x0000000000001010','bl _thor_mem04_pmap_write_guard','nop','bl _bzero','ret')
        with self.assertRaises(m.GateError):m.verify_guarded_zero(a,1)
    def test_dynamic_write_before_guard_rejected(self):
        a=rows('bl _bzero','mov w2, #0x1','bl _thor_mem04_pmap_write_guard','ret')
        with self.assertRaises(m.GateError):m.verify_guarded_zero(a,1)
    def test_duplicate_dynamic_clear_rejected(self):
        a=rows('mov w2, #0x1','bl _thor_mem04_pmap_write_guard','bl _bzero','bl _memset','ret')
        with self.assertRaises(m.GateError):m.verify_guarded_zero(a,1)
    def test_indirect_branch_fails_closed(self):
        with self.assertRaises(m.GateError):m.successors(rows('blr x8'))
    def test_CFG_escape_fails_closed(self):
        with self.assertRaises(m.GateError):m.successors(rows('b 0x0000000000009000'))
    @staticmethod
    def native():return rows('bl _thor_mem04_pmap_enter','bl _pmap_bootstrap','mov w0, #0xc','bl _thor_vm_grid_stage','bl _thor_mem04_pmap_finish')
    def test_actual_native_frontier_shape(self):
        self.assertTrue(m.verify_native_frontier(self.native())['no_disable_preemption_or_alloc_ptpage_after_return'])
    def test_missing_native_call_rejected(self):
        a=self.native();a[1]=(a[1][0],'nop')
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_native_call_before_enter_rejected(self):
        a=self.native();a[0]=(a[0][0],'bl _pmap_bootstrap');a[1]=(a[1][0],'bl _thor_mem04_pmap_enter')
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_wrong_return_checkpoint_rejected(self):
        a=self.native();a[2]=(a[2][0],'mov w0, #0xb')
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_tail_allocator_rejected(self):
        a=self.native()+[(0x1014,'bl _alloc_ptpage')]
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_tail_preemption_rejected(self):
        a=self.native()+[(0x1014,'bl _disable_preemption')]
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_tail_lowglobals_conflict_rejected(self):
        a=self.native()+[(0x1014,'bl _pmap_map_globals')]
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_native_return_allowed_rejected(self):
        a=self.native()+[(0x1014,'ret')]
        with self.assertRaises(m.GateError):m.verify_native_frontier(a)
    def test_CPU_AT_preserves_callee_saved_original_VA(self):
        a=rows('adrp x20, 0 ; 0x0000000010000000','add x20, x20, #0xae0','bl _thor_mem04_protected_before','at s1e1w, x20')
        self.assertEqual(m.constant_register_at(a,3,'x20'),0x10000ae0)
    def test_CPU_AT_caller_clobbered_alias_is_rejected(self):
        a=rows('adrp x0, 0 ; 0x0000000010000000','add x0, x0, #0xae0','bl _thor_mem04_protected_before','at s1e1w, x0')
        with self.assertRaises(m.GateError):m.constant_register_at(a,3,'x0')
    @staticmethod
    def CPU_fixture():
        return rows('adrp x20, 0 ; 0x0000000010000000','add x20, x20, #0xae0','at s1e1w, x20','isb','mrs x8, PAR_EL1','mov w0, #0xb','bl _thor_vm_grid_stage','ret')
    def test_CPU_exact_VA_and_native_STRW_match(self):
        native=rows('bl _current_thread','str w19, [x8, #0x280]','ret')
        with patch.object(m.subprocess,'check_output',return_value='0000000010000860 S _percpu_slot_cpu_data\n'):
            proof=m.verify_exact_CPU_write(Path('fixture'),self.CPU_fixture(),native)
        self.assertTrue(proof['current_CPUData_exact_VA_write_probe_before_CALL11'])
    def test_CPU_wrong_short_field_probe_is_rejected(self):
        native=rows('bl _current_thread','str w19, [x8, #0x280]','ret');enter=self.CPU_fixture();enter[1]=(enter[1][0],'add x20, x20, #0x860')
        with patch.object(m.subprocess,'check_output',return_value='0000000010000860 S _percpu_slot_cpu_data\n'):
            with self.assertRaises(m.GateError):m.verify_exact_CPU_write(Path('fixture'),enter,native)
    def test_CPU_wrong_native_store_offset_rejected(self):
        native=rows('bl _current_thread','str w19, [x8, #0x284]','ret')
        with patch.object(m.subprocess,'check_output',return_value='0000000010000860 S _percpu_slot_cpu_data\n'):
            with self.assertRaises(m.GateError):m.verify_exact_CPU_write(Path('fixture'),self.CPU_fixture(),native)
    def test_real_MEM03_PTD_prefix_computes51(self):
        p=ROOT.parents[2]/'artifacts/candidates/thor-20261026-vmdev-012/kernel.macho'
        self.assertEqual(m.sha(p),'ed3981deb17e10f0d99dacf23bb5ccc5b1d380b50ab946689522be7213ad40d0')
        out=m.execute_ptd_prefix(m.old.disasm(p,'_pmap_data_bootstrap'))
        self.assertEqual(out['actual_ptd_per_page'],51)
    def test_unknown_PTD_prefix_instruction_rejected(self):
        with self.assertRaises(m.GateError):m.execute_ptd_prefix(rows('nop'))
if __name__=='__main__':unittest.main()
