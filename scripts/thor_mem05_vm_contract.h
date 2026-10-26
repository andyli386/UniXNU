/* Shared production/host arithmetic. The includer supplies uint64_t/uint32_t. */
#ifndef THOR_MEM05_VM_CONTRACT_H
#define THOR_MEM05_VM_CONTRACT_H
#define THOR_MEM05_PAGE 4096ULL
#define THOR_MEM05_TWIG (2ULL << 20)
#define THOR_MEM05_MAX_TABLES 20U
#define THOR_MEM05_INITIAL_PTDS 102U
struct thor_mem05_plan {
    uint64_t heap_start, heap_end, window_start, window_end;
    uint32_t heap_pages, window_pages, total_pages;
};
static int
thor_mem05_make_plan(uint64_t start, uint64_t memory_bytes,
    uint64_t video_bytes, uint64_t debug_bytes, uint64_t maximum,
    struct thor_mem05_plan *p)
{
    uint64_t extra, end, window;
    if (p == 0 || memory_bytes != (64ULL << 20) ||
        maximum != 0xfffffffbffffffffULL ||
        (start >> 48) != 0xffffULL || (start & (THOR_MEM05_TWIG - 1ULL)) ||
        video_bytes != 1440ULL * 3200ULL * 4ULL ||
        !debug_bytes || debug_bytes > THOR_MEM05_TWIG ||
        (debug_bytes & (THOR_MEM05_PAGE - 1ULL))) return 0;
    extra = (12ULL << 20) + video_bytes;
    if (start > ~0ULL - extra - ((8ULL << 20) - 1ULL)) return 0;
    end = (start + extra + ((8ULL << 20) - 1ULL)) & ~((8ULL << 20) - 1ULL);
    window = (maximum & 0xffffffffffe00000ULL) - debug_bytes;
    if (end <= start || end >= window ||
        (start < 0xfffffff000200000ULL && end > 0xfffffff000000000ULL)) return 0;
    p->heap_start = start; p->heap_end = end;
    p->window_start = window; p->window_end = maximum;
    p->heap_pages = (uint32_t)((end - start) / THOR_MEM05_TWIG);
    p->window_pages = (uint32_t)((maximum - window + THOR_MEM05_TWIG - 1ULL) / THOR_MEM05_TWIG);
    p->total_pages = p->heap_pages + p->window_pages;
    return p->heap_pages > 0U && p->heap_pages <= 18U &&
        p->window_pages == 2U && p->total_pages <= THOR_MEM05_MAX_TABLES;
}
static int
thor_mem05_allocation_allowed(const struct thor_mem05_plan *p, uint64_t first,
    uint64_t limit, uint64_t available, uint32_t count)
{
    return p != 0 && p->total_pages > 0U && p->total_pages <= THOR_MEM05_MAX_TABLES &&
        count < p->total_pages && (first & (THOR_MEM05_PAGE - 1ULL)) == 0 &&
        first <= limit && limit - first >= p->total_pages * THOR_MEM05_PAGE &&
        available == first + count * THOR_MEM05_PAGE;
}
#endif
