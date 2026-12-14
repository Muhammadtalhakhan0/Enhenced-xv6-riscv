#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"

int
main(void)
{
  int first;
  int second;

  printf("KMTS: allocating a tracked page...\n");
  first = kmts_alloc();
  if (first < 0) {
    printf("KMTS FAIL: allocation failed\n");
    exit(1);
  }

  if (kmts_check(first) != 1) {
    printf("KMTS FAIL: fresh handle was not valid\n");
    kmts_free(first);
    exit(1);
  }
  printf("PASS: fresh allocation is valid\n");

  if (kmts_free(first) != 0) {
    printf("KMTS FAIL: free failed\n");
    exit(1);
  }
  printf("PASS: page released\n");

  if (kmts_check(first) != 0) {
    printf("KMTS FAIL: freed handle was still valid\n");
    exit(1);
  }
  printf("PASS: use-after-free handle detected\n");

  if (kmts_free(first) == 0) {
    printf("KMTS FAIL: stale handle freed a page twice\n");
    exit(1);
  }
  printf("PASS: stale handle cannot free memory twice\n");

  second = kmts_alloc();
  if (second < 0 || kmts_check(second) != 1) {
    printf("KMTS FAIL: second allocation failed\n");
    if (second >= 0)
      kmts_free(second);
    exit(1);
  }

  if (kmts_check(first) != 0) {
    printf("KMTS FAIL: old handle became valid again\n");
    kmts_free(second);
    exit(1);
  }
  printf("PASS: old generation remains invalid after reuse\n");

  if (kmts_free(second) != 0) {
    printf("KMTS FAIL: final free failed\n");
    exit(1);
  }

  printf("KMTS: all tests passed\n");
  exit(0);
}
