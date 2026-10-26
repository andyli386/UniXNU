/* MEM07 observes the natural arm_init continuation; no memory grant. */
#ifndef THOR_MEM07_CONTRACT_H
#define THOR_MEM07_CONTRACT_H
#define THOR_MEM07_VIEW_COUNT 10U
static uint32_t gThorMem07View;
static const char thor_mem07_view_labels[10][16] = {
    "BOOT LOG", "VM RETURN", "SERIAL CALL", "SERIAL RETURN",
    "KPRINTF CALL", "NAT KPRINTF", "RESET NEXT",
    "BOOT LOG", "BOOT LOG", "BOOT LOG"
};
static const char thor_mem07_view_states[10][8] = {
    "WAIT", "PASS", "CALL", "RETURN", "CALL", "PASS", "PASS",
    "CALL", "RETURN", "PASS"
};
static int
thor_mem07_phase_policy(uint32_t phase, uint32_t expected,
    uint64_t avail, uint64_t before, uint64_t slot2, uint32_t mask)
{
    return phase == expected && avail == before && slot2 == 0ULL &&
        mask == (expected == 4U ? 0xffffU : 0x7fffU);
}
#endif
