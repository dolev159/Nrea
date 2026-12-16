/* Synthetic source file shipped by mistake in the generic release fixture. */
#include <stdio.h>

#define DEMO_VERSION "1.0.0"

static int level_score(int level) {
    return level * 100;
}

int main(void) {
    printf("demo-app %s score=%d\n", DEMO_VERSION, level_score(1));
    return 0;
}
