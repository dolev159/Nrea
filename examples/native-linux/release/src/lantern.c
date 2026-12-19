#include <stdio.h>
#include <string.h>
static int quote(int lanterns) { return lanterns * 250; }
int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "--self-test") == 0) {
    if (quote(4) != 1000) return 1;
    puts("PASS");
    return 0;
  }
  printf("lantern-linux quote=%d\n", quote(4));
  return 0;
}
