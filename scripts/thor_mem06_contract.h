/* Shared production/host MEM06 contracts. No memory grant is introduced. */
#ifndef THOR_MEM06_CONTRACT_H
#define THOR_MEM06_CONTRACT_H
#define THOR_MEM06_GRID_BG 0x00080c12U
#define THOR_MEM06_GRID_FG 0x00ffffffU
#define THOR_MEM06_GRID_FIRST 16U
#define THOR_MEM06_GLOBAL_SLOT 2U
static uint32_t
thor_mem06_grid_background(uint32_t x, uint32_t y, uint32_t color)
{
    return (x < 6U || y >= 39U) ? color : THOR_MEM06_GRID_BG;
}
static int
thor_mem06_global_policy(uint32_t phase, uint64_t slot, uint64_t owned_slot,
    uint64_t previous, uint64_t proposed, uint64_t expected)
{
    return phase == 1U && slot == owned_slot && previous == 0ULL &&
        proposed == expected && (expected & 3ULL) == 3ULL &&
        (expected & 0x0060000000000080ULL) == 0x0060000000000080ULL;
}
#endif
