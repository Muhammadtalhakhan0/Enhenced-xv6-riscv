// Kernel Memory Tagging and Temporal Safety (KMTS).
// Software metadata for physical pages plus generation-checked user handles.
//
// This detects stale KMTS handles through the KMTS API. It does not instrument
// arbitrary C pointer dereferences; xv6's RISC-V/QEMU target has no MTE support.

#include "types.h"
#include "param.h"
#include "memlayout.h"
#include "spinlock.h"
#include "riscv.h"
#include "defs.h"

#define KMTS_PAGE_COUNT ((PHYSTOP - KERNBASE) / PGSIZE)
#define KMTS_HANDLE_COUNT 32
#define KMTS_SLOT_BITS 8
#define KMTS_SLOT_MASK ((1U << KMTS_SLOT_BITS) - 1)
#define KMTS_GEN_MASK 0x7fffffU

struct kmts_page_meta {
  uint generation;
  int allocated;
};

struct kmts_handle_entry {
  void *page;
  uint page_tag;
  uint generation;
  int active;
};

static struct kmts_page_meta page_meta[KMTS_PAGE_COUNT];
static struct kmts_handle_entry handles[KMTS_HANDLE_COUNT];
static struct spinlock page_lock;
static struct spinlock handle_lock;

static int
page_index(void *pa, uint *index)
{
  uint64 address = (uint64)pa;

  if (address < KERNBASE || address >= PHYSTOP ||
      (address % PGSIZE) != 0)
    return -1;

  *index = (address - KERNBASE) / PGSIZE;
  return 0;
}

void
kmts_init(void)
{
  uint i;

  initlock(&page_lock, "kmts_pages");
  initlock(&handle_lock, "kmts_handles");

  // Treat physical pages as reserved until kinit() releases them to freelist.
  for (i = 0; i < KMTS_PAGE_COUNT; i++) {
    page_meta[i].generation = 1;
    page_meta[i].allocated = 1;
  }

  for (i = 0; i < KMTS_HANDLE_COUNT; i++) {
    handles[i].page = 0;
    handles[i].page_tag = 0;
    handles[i].generation = 0;
    handles[i].active = 0;
  }
}

// Called by kalloc() after removing a page from the free list.
void
kmts_page_alloc(void *pa)
{
  uint index;

  if (page_index(pa, &index) < 0)
    panic("kmts alloc range");

  acquire(&page_lock);
  page_meta[index].generation++;
  if (page_meta[index].generation == 0)
    page_meta[index].generation = 1;
  page_meta[index].allocated = 1;
  release(&page_lock);
}

// Called by kfree() before a page is returned to the free list.
int
kmts_page_free(void *pa)
{
  uint index;

  if (page_index(pa, &index) < 0)
    return -1;

  acquire(&page_lock);
  if (!page_meta[index].allocated) {
    release(&page_lock);
    return -1;
  }
  page_meta[index].allocated = 0;
  page_meta[index].generation++;
  if (page_meta[index].generation == 0)
    page_meta[index].generation = 1;
  release(&page_lock);
  return 0;
}

uint
kmts_page_tag(void *pa)
{
  uint index;
  uint tag;

  if (page_index(pa, &index) < 0)
    return 0;

  acquire(&page_lock);
  tag = page_meta[index].allocated ? page_meta[index].generation : 0;
  release(&page_lock);
  return tag;
}

// A tag is valid only while the same physical page allocation is alive.
int
kmts_page_validate(void *pa, uint tag)
{
  uint index;
  int valid;

  if (tag == 0 || page_index(pa, &index) < 0)
    return 0;

  acquire(&page_lock);
  valid = page_meta[index].allocated &&
          page_meta[index].generation == tag;
  release(&page_lock);
  return valid;
}

static int
decode_handle(int handle, uint *slot, uint *generation)
{
  uint value;

  if (handle <= 0)
    return -1;

  value = (uint)handle;
  *slot = (value & KMTS_SLOT_MASK);
  *generation = value >> KMTS_SLOT_BITS;

  if (*slot == 0 || *slot > KMTS_HANDLE_COUNT || *generation == 0)
    return -1;

  (*slot)--;
  return 0;
}

// Allocate a page and return an opaque generation-checked handle.
int
kmts_alloc_handle(void)
{
  void *page;
  uint tag;
  uint i;
  uint generation;
  int handle = -1;

  page = kalloc();
  if (page == 0)
    return -1;

  tag = kmts_page_tag(page);
  if (tag == 0) {
    kfree(page);
    return -1;
  }

  acquire(&handle_lock);
  for (i = 0; i < KMTS_HANDLE_COUNT; i++) {
    if (!handles[i].active) {
      generation = (handles[i].generation + 1) & KMTS_GEN_MASK;
      if (generation == 0)
        generation = 1;

      handles[i].generation = generation;
      handles[i].page = page;
      handles[i].page_tag = tag;
      handles[i].active = 1;
      handle = (int)((generation << KMTS_SLOT_BITS) | (i + 1));
      break;
    }
  }
  release(&handle_lock);

  if (handle < 0)
    kfree(page);

  return handle;
}

// Free only a currently active handle. Old handles cannot free a reused slot.
int
kmts_free_handle(int handle)
{
  uint slot;
  uint generation;
  void *page;

  if (decode_handle(handle, &slot, &generation) < 0)
    return -1;

  acquire(&handle_lock);
  if (!handles[slot].active ||
      handles[slot].generation != generation) {
    release(&handle_lock);
    return -1;
  }

  page = handles[slot].page;
  handles[slot].active = 0;
  handles[slot].page = 0;
  handles[slot].page_tag = 0;
  release(&handle_lock);

  kfree(page);
  return 0;
}

// Return 1 for a live handle and 0 for stale, freed, or malformed handles.
int
kmts_check_handle(int handle)
{
  uint slot;
  uint generation;
  int valid;

  if (decode_handle(handle, &slot, &generation) < 0)
    return 0;

  acquire(&handle_lock);
  valid = handles[slot].active &&
          handles[slot].generation == generation &&
          kmts_page_validate(handles[slot].page,
                             handles[slot].page_tag);
  release(&handle_lock);

  return valid;
}
