#include <cstdio>
#include <cstring>

static int fill_level(int liters, int capacity) {
  if (capacity <= 0) {
    return 0;
  }
  if (liters < 0) {
    liters = 0;
  }
  if (liters > capacity) {
    liters = capacity;
  }
  return (liters * 100) / capacity;
}

static int cask_score(int liters, int capacity) {
  return fill_level(liters, capacity) + (liters >= capacity ? 7 : 0);
}

int main(int argc, char **argv) {
  const int score = cask_score(40, 50);
  if (argc > 1 && std::strcmp(argv[1], "--self-test") == 0) {
    if (score != 80) {
      std::fprintf(stderr, "CASK_METER_FAIL score=%d\n", score);
      return 1;
    }
    std::puts("CASK_METER_PASS score=80");
    return 0;
  }
  std::printf("cask-meter score=%d\n", score);
  return 0;
}
