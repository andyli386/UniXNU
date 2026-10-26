#!/usr/bin/env python3
"""Exercise noreturn outline recognition without trusting its symbol name."""
from pathlib import Path
import importlib.util
import struct
import unittest
R=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('mem05_cfg',R/'scripts/audit-thor-mem05-linked.py')
m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
BASE=0x100000000
RET=0xd65f03c0
NOP=0xd503201f
def bl(source,target):return 0x94000000|(((target-source)//4)&0x3ffffff)
class Binary:
    def __init__(self,cold,panic):
        self.data=struct.pack('<12I',bl(BASE,BASE+16),RET,NOP,NOP,*cold,*panic)
        self.segments=[('__TEXT_EXEC',BASE,len(self.data),0,len(self.data))]
        self.symbols={'_main':[BASE],'_test.cold.1':[BASE+16],'_panic':[BASE+32]}
class CFGTests(unittest.TestCase):
    def check(self,cold,panic):
        b=Binary(cold,panic)
        return m.install_validated_terminal_CFG(b,{'_main':[(BASE,'bl\t_test.cold.1')]})
    def test_outlined_panic_makes_following_RET_unreachable(self):
        proof=self.check([bl(BASE+16,BASE+32),RET,NOP,NOP],[0x14000000,NOP,NOP,NOP])
        self.assertEqual(len(proof),2)
        self.assertTrue(all(x['no_reachable_RET_or_indirect_tail'] for x in proof))
    def test_returning_panic_name_does_not_prove_noreturn(self):
        with self.assertRaises(m.GateError):
            self.check([bl(BASE+16,BASE+32),RET,NOP,NOP],[RET,NOP,NOP,NOP])
    def test_conditional_bypass_to_RET_rejected(self):
        with self.assertRaises(m.GateError):
            self.check([0x34000040,bl(BASE+20,BASE+32),RET,NOP],[0x14000000,NOP,NOP,NOP])
    def test_indirect_tail_rejected(self):
        with self.assertRaises(m.GateError):
            self.check([0xd61f03c0,NOP,NOP,NOP],[0x14000000,NOP,NOP,NOP])
    def test_reviewed_synchronous_BRK_stops_before_RET(self):
        self.assertTrue(self.check([0xd43fe000,RET,NOP,NOP],[RET,NOP,NOP,NOP]))
    def test_unreviewed_BRK_cannot_hide_RET(self):
        with self.assertRaises(m.GateError):
            self.check([0xd4200020,RET,NOP,NOP],[RET,NOP,NOP,NOP])
    def test_unconditional_recursive_call_has_no_returning_base_case(self):
        self.assertTrue(self.check([bl(BASE+16,BASE+16),RET,NOP,NOP],[RET,NOP,NOP,NOP]))
    def test_recursive_callee_with_returning_base_case_rejected(self):
        with self.assertRaises(m.GateError):
            self.check([bl(BASE+16,BASE+32),RET,NOP,NOP],
                [0x34000040,bl(BASE+36,BASE+16),RET,NOP])
if __name__=='__main__':unittest.main()
