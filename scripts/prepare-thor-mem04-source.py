#!/usr/bin/env python3
"""Apply the MEM04 readable high-VA telemetry overlay to isolated MEM03."""
from pathlib import Path
import difflib,re
ROOT=Path(__file__).resolve().parents[1];SRC=ROOT/'.cache/xnu-work';BASE=ROOT/'.cache/mem04-baseline'
paths=['osfmk/arm64/thor_entry09_vm.inc.c','osfmk/arm64/arm_vm_init.c','osfmk/arm/pmap/pmap.c','osfmk/arm/pmap/pmap_data.c']
for name in paths:
 p=BASE/name;assert not p.exists();p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes((SRC/name).read_bytes())
colors=[0x65D46E,0x48C8E8,0xFF8A65,0xB39DDB,0xEC70CF,0xE3BD45,0xF79A38,0x5C91F5,0x54BDA2,0xA566A8,0xD6DEE8,0xD7656B,0xA8AD52,0x469DAD,0xBA9970,0xD19BBB]
labels=['PREVM','TTBR1','VBAR ROOT','FB ALIAS','TTBR0 OFF','KVA PTRS','REBIND OK','AUX CALL','AUX RETURN','METADATA','PRE PMAP','PMAP CALL','PMAP RETURN','PMAP GUARD','RESERVED','RESERVED']
states=['PASS','PASS','PASS','PASS','PASS','PASS','PASS','CALL','RETURN','PASS','PASS','CALL','RETURN','PASS','WAIT','WAIT']
font=[
[14,17,19,21,25,17,14],[4,12,4,4,4,4,14],[14,17,1,2,4,8,31],
[30,1,1,14,1,1,30],[2,6,10,18,31,2,2],[31,16,16,30,1,1,30],
[14,16,16,30,17,17,14],[31,1,2,4,8,8,8],[14,17,17,14,17,17,14],
[14,17,17,15,1,1,14],[14,17,17,31,17,17,17],[30,17,17,30,17,17,30],
[14,17,16,16,16,17,14],[30,17,17,17,17,17,30],[31,16,16,30,16,16,31],
[31,16,16,30,16,16,16],[14,17,16,23,17,17,15],[17,17,17,31,17,17,17],
[14,4,4,4,4,4,14],[7,2,2,2,18,18,12],[17,18,20,24,20,18,17],
[16,16,16,16,16,16,31],[17,27,21,21,17,17,17],[17,25,25,21,19,19,17],
[14,17,17,17,17,17,14],[30,17,17,30,16,16,16],[14,17,17,17,21,18,13],
[30,17,17,30,20,18,17],[15,16,16,14,1,1,30],[31,4,4,4,4,4,4],
[17,17,17,17,17,17,14],[17,17,17,17,17,10,4],[17,17,17,21,21,27,17],
[17,17,10,4,10,17,17],[17,17,10,4,4,4,4],[31,1,2,4,8,16,31]]
head='''/* MEM04 display contract. IDs, labels and states carry meaning; color is auxiliary.
 * Compile-time fixed rows/columns remain inside the audited 315-page high alias. */
#ifndef THOR_MEM04_GRID_CONTRACT_H
#define THOR_MEM04_GRID_CONTRACT_H
'''
for i,c in enumerate(colors):head+=f'#define THOR_MEM04_COLOR_{i:02X} 0x00{c:06x}U\n'
head+='static const uint32_t thor_mem04_palette[16] = {\n '+', '.join(f'THOR_MEM04_COLOR_{i:02X}' for i in range(16))+'\n};\n'
head+='static const char thor_mem04_labels[16][16] = {\n '+', '.join('"'+x+'"' for x in labels)+'\n};\n'
head+='static const char thor_mem04_states[16][8] = {\n '+', '.join('"'+x+'"' for x in states)+'\n};\n'
head+='static const uint8_t thor_mem04_font[36][7] = {\n'+''.join(' {'+','.join(map(str,row))+'},\n' for row in font)+'};\n#endif\n'
(SRC/'osfmk/arm64/thor_mem04_grid_contract.h').write_text(head)
v=(SRC/paths[0]).read_text();v='#include "thor_mem04_grid_contract.h"\n'+v
text='''/* MEM04 text always writes through TTBR1's audited high framebuffer alias.
 * 5x7 glyphs at scale 2 fit two rows in each 328x42 tile. */
static void __attribute__((noinline))
thor_mem04_grid_glyph(uint32_t x,uint32_t y,uint32_t glyph,uint32_t fg)
{
    volatile uint32_t *const fb=(volatile uint32_t *)(uintptr_t)THOR_GRID_ALIAS;
    if(glyph>=36U || x+10U>1440U || y+14U>224U) thor_entry09_reset();
    for(uint32_t row=0;row<7U;row++)
        for(uint32_t col=0;col<5U;col++)
            if(thor_mem04_font[glyph][row]&(1U<<(4U-col)))
                for(uint32_t dy=0;dy<2U;dy++)
                    for(uint32_t dx=0;dx<2U;dx++)
                        fb[(y+row*2U+dy)*1440U+x+col*2U+dx]=fg;
}
static void __attribute__((noinline))
thor_mem04_grid_text(uint32_t slot,uint32_t rgb)
{
    uint32_t x=THOR_GRID_TILE_X0+(slot&3U)*THOR_GRID_TILE_STEP_X;
    uint32_t y=THOR_GRID_TILE_Y0+(slot>>2)*THOR_GRID_TILE_STEP_Y;
    uint32_t fg=rgb==0x00202020U?0x00e0e0e0U:0x00101018U;
    static const char wait[8]="WAIT";
    const char *label=thor_mem04_labels[slot];
    const char *state=rgb==0x00202020U?wait:thor_mem04_states[slot];
    thor_mem04_grid_glyph(x+10U,y+4U,0U,fg);
    thor_mem04_grid_glyph(x+22U,y+4U,slot,fg); /* 00..0F, hexadecimal */
    for(uint32_t i=0;i<15U;i++) {
        uint32_t c=(uint8_t)label[i];
        if(c==0U)break;
        if(c>='A' && c<='Z')thor_mem04_grid_glyph(x+46U+i*12U,y+4U,c-'A'+10U,fg);
    }
    for(uint32_t i=0;i<7U;i++) {
        uint32_t c=(uint8_t)state[i];
        if(c==0U)break;
        if(c>='A' && c<='Z')thor_mem04_grid_glyph(x+10U+i*12U,y+24U,c-'A'+10U,fg);
    }
}

'''
needle='static void __attribute__((noinline))\nthor_vm_grid_paint';assert v.count(needle)==1;v=v.replace(needle,text+needle)
start=v.index('static void __attribute__((noinline))\nthor_vm_grid_paint');end=v.index('\nstatic void __attribute__((noinline))\nthor_vm_grid_stage',start)
paint='''static void __attribute__((noinline))
thor_vm_grid_paint(uint32_t slot,uint32_t rgb)
{
    volatile uint32_t *const base=(volatile uint32_t *)(uintptr_t)THOR_GRID_ALIAS;
    uint32_t x,y;
    uint64_t ctr,step;
    if(slot>=16U || !gThorGridReady ||
        (rgb!=0x00202020U && rgb!=thor_mem04_palette[slot]))thor_entry09_reset();
    x=THOR_GRID_TILE_X0+(slot&3U)*THOR_GRID_TILE_STEP_X;
    y=THOR_GRID_TILE_Y0+(slot>>2)*THOR_GRID_TILE_STEP_Y;
    if(x+THOR_GRID_TILE_WIDTH>1440U || y+THOR_GRID_TILE_HEIGHT>224U)thor_entry09_reset();
    __asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
    if(((ctr>>16)&15ULL)>10ULL)thor_entry09_reset();
    step=4ULL<<((ctr>>16)&15ULL);
    for(uint32_t dy=0;dy<THOR_GRID_TILE_HEIGHT;dy++) {
        volatile uint32_t *p=base+(uint64_t)(y+dy)*1440ULL+x;
        for(uint32_t dx=0;dx<THOR_GRID_TILE_WIDTH;dx++)p[dx]=rgb;
    }
    thor_mem04_grid_text(slot,rgb);
    /* Flush after BOTH background and glyph stores, never before the text. */
    for(uint32_t dy=0;dy<THOR_GRID_TILE_HEIGHT;dy++) {
        uint64_t va=THOR_GRID_ALIAS+((uint64_t)(y+dy)*1440ULL+x)*4ULL;
        uint64_t first=va&~(step-1ULL),end=va+THOR_GRID_TILE_WIDTH*4ULL;
        for(uint64_t clean=first;clean<end;clean+=step)
            __asm__ volatile("dc cvac, %0"::"r"(clean):"memory");
    }
    __asm__ volatile("dsb sy":::"memory");
}
'''
v=v[:start]+paint+v[end:]
v=v.replace('if (!gThorGridReady || slot >= 16U ||\n        gThorGridMask', 'if (!gThorGridReady || slot >= 16U ||\n        rgb != thor_mem04_palette[slot] ||\n        gThorGridMask')
for name,source in [(paths[0],v),(paths[1],(SRC/paths[1]).read_text())]:
 source=re.sub(r'thor_vm_grid_stage\((\d+)U, 0x[0-9a-fA-F]+U\)',lambda m:f'thor_vm_grid_stage({m[1]}U, THOR_MEM04_COLOR_{int(m[1]):02X})',source)
 (SRC/name).write_text(source)
print('MEM04_READABLE_GRID_OVERLAY_APPLIED')
