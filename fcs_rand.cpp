#include <stdio.h>
#include <stdlib.h>

struct fcs_rand {
    long long int seed;
    fcs_rand() {
        #ifdef __linux__
        FILE *file = fopen("/proc/stat", "r");
        if (!file) {
            return;
        }
        char buf[128 + 1];
        int rod = fread(buf, 1, 128, file);
        buf[rod] = 0;
        seed += atoll(buf);
        fclose(file);
        #endif
        printf("Seed is %d\n", seed);
    }
    long long int get() {
        seed = ((seed * ((long long)0x01 << sizeof(seed) * 4)) ^ seed) + 0x13CF;
        seed += seed << sizeof(seed)/3;
        //seed += (seed & (seed << sizeof(seed)*2)) + seed;
        return seed;
    }
};
