#!/usr/bin/env python3
"""Apply the minimal MEM03 overlay to the isolated prepared HW11 source."""
from pathlib import Path
import difflib
ROOT=Path(__file__).resolve().parents[1]
SRC=ROOT/'.cache/xnu-work'
files=['osfmk/arm64/thor_entry09_early.inc.S','osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/thor_mem03_fb_contract.h']
old={name:(SRC/name).read_text() if (SRC/name).exists() else '' for name in files}
assert 'THOR_MEM03_FB_PAGES' not in old[files[0]]
head='''/* Shared physical framebuffer contract, consumed by bootstrap assembly and C.
 * No RAM ownership change. All pages stay inside the existing GOP buffer. */
#ifndef THOR_MEM03_FB_CONTRACT_H
#define THOR_MEM03_FB_CONTRACT_H
#define THOR_MEM03_FB_START 0xb805a000
#define THOR_MEM03_FB_END 0xb8195000
#define THOR_MEM03_FB_PAGES 315
#if (THOR_MEM03_FB_START & 4095) || (THOR_MEM03_FB_END & 4095)
#error MEM03 framebuffer must be page aligned
#endif
#if THOR_MEM03_FB_END - THOR_MEM03_FB_START != THOR_MEM03_FB_PAGES * 4096
#error MEM03 framebuffer producer and consumer disagree
#endif
#if ((THOR_MEM03_FB_START >> 12) & 511) + THOR_MEM03_FB_PAGES > 512
#error MEM03 framebuffer crosses the existing bootstrap L3
#endif
#if THOR_MEM03_FB_START < 0xb8000000 || THOR_MEM03_FB_END > 0xb8000000 + 1440 * 3200 * 4
#error MEM03 framebuffer exceeds the proven GOP buffer
#endif
#endif
'''
s=old[files[0]]
s='#include "thor_mem03_fb_contract.h"\n'+s
s=s.replace('        movz    x9, #0xa000\n        movk    x9, #0xb805, lsl #16','        MOV64   x9, THOR_MEM03_FB_START',1)
s=s.replace('        mov     w16, #90','        mov     w16, #THOR_MEM03_FB_PAGES',1)
s=s.replace('proved framebuffer rows64..127 are addressed.','proved framebuffer rows64..287 are mapped; legacy diagnostics use64..127.')
v=old[files[1]]
v='#include "thor_mem03_fb_contract.h"\n'+v
v=v.replace('#define THOR_GRID_FB_START 0xb805a000ULL','#define THOR_GRID_FB_START THOR_MEM03_FB_START')
v=v.replace('#define THOR_GRID_FB_END 0xb8195000ULL','#define THOR_GRID_FB_END THOR_MEM03_FB_END')
v=v.replace('#define THOR_GRID_FB_PAGES 315U','#define THOR_GRID_FB_PAGES THOR_MEM03_FB_PAGES')
diag='''/* MEM03 pre-retirement fault receipt. Only the ORIGINAL 90 identity pages
 * are touched. It cannot be reached from a post-retirement guard. S=stage,
 * P=hex page index (FFFF=no page), A=64-bit VA/PA, R=raw PAR_EL1.
 * Failure replaces y64..119 with two hex rows, retaining y120..127 timer. */
static const uint8_t thor_mem03_font[19][7] = {
 {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,2,4,8,31},
 {30,1,1,14,1,1,30},{2,6,10,18,31,2,2},{31,16,16,30,1,1,30},
 {14,16,16,30,17,17,14},{31,1,2,4,8,8,8},{14,17,17,14,17,17,14},
 {14,17,17,15,1,1,14},{14,17,17,31,17,17,17},{30,17,17,30,17,17,30},
 {14,17,16,16,16,17,14},{30,17,17,17,17,17,30},{31,16,16,30,16,16,31},
 {31,16,16,30,16,16,16},{15,16,16,14,1,1,30}, /* S */
 {30,17,17,30,16,16,16}, /* P */ {30,17,17,30,20,18,17} /* R */
};
static void __attribute__((noinline))
thor_mem03_glyph(uint32_t x, uint32_t y, uint32_t glyph)
{
    volatile uint32_t *const fb=(volatile uint32_t *)(uintptr_t)0xb8000000ULL;
    /* Scale 3: 15x21 glyph; all calls are compile-time bounded below. */
    for (uint32_t row=0;row<7;row++)
        for (uint32_t col=0;col<5;col++)
            if (thor_mem03_font[glyph][row] & (1U << (4U-col)))
                for (uint32_t dy=0;dy<3;dy++)
                    for (uint32_t dx=0;dx<3;dx++)
                        fb[(y+row*3+dy)*1440+x+col*3+dx]=0x00ffffffU;
}
static void __attribute__((noinline))
thor_mem03_hex(uint32_t x,uint32_t y,uint64_t value,uint32_t digits)
{
    for(uint32_t i=0;i<digits;i++)
        thor_mem03_glyph(x+i*18,y,(uint32_t)((value>>((digits-1U-i)*4U))&15U));
}
static void __attribute__((noinline,noreturn))
thor_mem03_reject(uint32_t stage,uint32_t page,uint64_t pa,uint64_t par)
{
    volatile uint32_t *const fb=(volatile uint32_t *)(uintptr_t)0xb805a000ULL;
    uint64_t ctr,step,ttbr0;
    __asm__ volatile("mrs %0, ttbr0_el1":"=r"(ttbr0));
    /* A failed root guard cannot authorize low framebuffer stores. */
    if (kva_active || ttbr0 != gThorEntry10OldTTBR0) thor_entry09_reset();
    __asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
    if (((ctr>>16)&15ULL)>10ULL) thor_entry09_reset();
    step=4ULL<<((ctr>>16)&15ULL);
    for(uint32_t i=0;i<56U*1440U;i++) fb[i]=0x00400000U;
    thor_mem03_glyph(16,66,16); thor_mem03_hex(52,66,stage,4);
    thor_mem03_glyph(160,66,17); thor_mem03_hex(196,66,page,4);
    thor_mem03_glyph(304,66,10); thor_mem03_hex(340,66,pa,16);
    thor_mem03_glyph(16,94,18); thor_mem03_hex(52,94,par,16);
    for(uint64_t va=0xb805a000ULL;va<0xb80a8c00ULL;va+=step)
        __asm__ volatile("dc cvac, %0"::"r"(va):"memory");
    __asm__ volatile("dsb sy":::"memory");
    thor_entry09_stop();
}
static void __attribute__((noinline))
thor_mem03_probe(uint64_t va,uint64_t pa,uint32_t stage,uint32_t page)
{
    uint64_t par;
    __asm__ volatile("at s1e1w, %1\\n" "isb\\n" "mrs %0, par_el1"
        :"=r"(par):"r"(va):"memory");
    if ((par&1ULL) || (par&0x000ffffffffff000ULL)!=(pa&~0xfffULL) ||
        (par&0x180ULL)!=0x180ULL || ((par>>56)!=0xbbULL && (par>>56)!=0xbaULL))
        thor_mem03_reject(stage,page,pa,par);
}

'''
# Make renderer visible before the first audited pre-retirement guard.
needle='static void __attribute__((noinline))\nthor_entry10_post_ttbr1'
assert v.count(needle)==1
v=v.replace(needle,diag+needle)
# Distinguish existing guard families; preserve all guard expressions.
functions=[('thor_entry10_post_ttbr1',1),('thor_vm_pre_ttbr0_retire_probe',2),('thor_vm_ttbr0_ready_gate',3),('thor_vm_hw07_fb_prepare',4)]
for name,stage in functions:
 start=v.index(name+'(boot_args *args)')
 end=v.index('\n}\n',start)+3
 block=v[start:end]
 block=block.replace('thor_entry09_fail();',f'thor_mem03_reject({stage}U,0xffffU,0ULL,0ULL);')
 if name=='thor_vm_hw07_fb_prepare':
  block=block.replace('if (!thor_hw07_writable_pa(pa,pa)) thor_mem03_reject(4U,0xffffU,0ULL,0ULL);','thor_mem03_probe(pa,pa,0x41U,i);')
  block=block.replace('if (!thor_hw07_writable_pa(pa, pa)) thor_mem03_reject(4U,0xffffU,0ULL,0ULL);','thor_mem03_probe(pa,pa,0x42U,i);')
  block=block.replace('if (!thor_hw07_writable_pa(\n                THOR_HW07_ALIAS + i * ARM_PGBYTES,\n                THOR_HW07_FB_START + i * ARM_PGBYTES))\n            thor_mem03_reject(4U,0xffffU,0ULL,0ULL);','thor_mem03_probe(THOR_HW07_ALIAS+i*ARM_PGBYTES,\n            THOR_HW07_FB_START+i*ARM_PGBYTES,0x43U,i);')
  block=block.replace('if (!thor_hw07_writable_pa(\n                THOR_GRID_ALIAS + i * ARM_PGBYTES,\n                THOR_GRID_FB_START + i * ARM_PGBYTES))\n            thor_mem03_reject(4U,0xffffU,0ULL,0ULL);','thor_mem03_probe(THOR_GRID_ALIAS+i*ARM_PGBYTES,\n            THOR_GRID_FB_START+i*ARM_PGBYTES,0x44U,i);')
 v=v[:start]+block+v[end:]
new={files[0]:s,files[1]:v,files[2]:head}
patch=''
for name in files:
 (SRC/name).write_text(new[name])
 patch+=''.join(difflib.unified_diff(old[name].splitlines(True),new[name].splitlines(True),fromfile='a/'+name if old[name] else '/dev/null',tofile='b/'+name))
(ROOT/'patches/xnu/zzzzzzzzzzzzzzzzzzzzz-thor-vm-mem03-fb-coverage-diagnostics.patch').write_text(patch)
print('MEM03_OVERLAY_APPLIED',len(patch))
