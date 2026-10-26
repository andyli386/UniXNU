#!/usr/bin/env python3
"""Exercise the production one-use low-global PTE policy, including bit faults."""
from pathlib import Path
import ctypes,subprocess,tempfile,unittest
R=Path(__file__).resolve().parents[1]
class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.addClassCleanup(cls.tmp.cleanup);p=Path(cls.tmp.name)
        (p/'policy.c').write_text('#include <stdint.h>\n#include "thor_mem06_contract.h"\nint run(uint32_t p,uint64_t s,uint64_t o,uint64_t e,uint64_t v,uint64_t x){return thor_mem06_global_policy(p,s,o,e,v,x);}\nunsigned first(void){return THOR_MEM06_GRID_FIRST;}\nunsigned global_slot(void){return THOR_MEM06_GLOBAL_SLOT;}\n')
        subprocess.run(['xcrun','clang','-dynamiclib','-O2','-I',str(R/'scripts'),str(p/'policy.c'),'-o',str(p/'policy.dylib')],check=True,capture_output=True,text=True)
        cls.lib=ctypes.CDLL(str(p/'policy.dylib'));cls.lib.run.argtypes=[ctypes.c_uint32]+[ctypes.c_uint64]*5;cls.lib.run.restype=ctypes.c_int
    def valid(self,**change):
        fields=dict(phase=1,slot=0xfffffff008100010,owned=0xfffffff008100010,previous=0,proposed=0x0060000081234683,expected=0x0060000081234683);fields.update(change)
        return self.lib.run(*fields.values())
    def test_one_initial_guard_is_allowed(self):self.assertEqual(self.valid(),1)
    def test_reentry_and_completed_phases_are_rejected(self):
        for phase in [0,2,3,4,0xffffffff]:self.assertEqual(self.valid(phase=phase),0)
    def test_neighbor_and_unrelated_slot_are_rejected(self):
        for delta in [-4096,-8,8,4096,0x10000]:self.assertEqual(self.valid(slot=0xfffffff008100010+delta),0)
    def test_nonempty_slot_is_rejected(self):
        for old in [1,3,0x0060000081234683,0xffffffffffffffff]:self.assertEqual(self.valid(previous=old),0)
    def test_every_single_bit_PTE_fault_is_rejected(self):
        for bit in range(64):self.assertEqual(self.valid(proposed=0x0060000081234683^(1<<bit)),0)
    def test_readonly_and_execute_never_flags_are_required(self):
        for bit in [7,53,54]:
            value=0x0060000081234683&~(1<<bit);self.assertEqual(self.valid(proposed=value,expected=value),0)
    def test_native_global_slot_is_outside_both_diagnostic_aliases(self):
        self.assertEqual(self.lib.first(),16);self.assertEqual(self.lib.global_slot(),2)
        indices=set(range(self.lib.first(),self.lib.first()+315))|set(range(480,500))
        self.assertEqual(len(indices),335);self.assertNotIn(self.lib.global_slot(),indices)
if __name__=='__main__':unittest.main()
