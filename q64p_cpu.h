/*
 * q64p_cpu.h — Top-Down, OS-Safe CPU Pinning Helper (Linux)
 *
 * Rule (bare-metal systems hygiene):
 *   Never hijack CPU 0 or CPU 1 when >= 4 logical CPUs exist.
 *   CPU 0 / CPU 1 handle OS housekeeping, timer IRQs, workqueues, and desktop/GPU
 *   compositor scheduling. Pinning busy bare-metal loops onto CPU 0 causes
 *   UI/display jitter and extra kernel context switches (push/pop).
 *
 * Strategy:
 *   1. Reserve CPUs [0 .. os_reserved-1] for the OS (2 CPUs when ncpu >= 4,
 *      1 CPU when ncpu == 3, 0 only if forced on 1-2 CPU hosts).
 *   2. Scan from the TOP down (ncpu - 1 down to os_reserved).
 *   3. First pass picks CPUs with distinct L2 cache IDs (via sysfs) so full-duplex
 *      TX/RX workers sit on separate physical cores / L2 caches whenever available.
 *   4. Second pass fills any remaining requested slots top-down from [ncpu - 1 .. os_reserved]
 *      without ever touching CPU 0 or CPU 1.
 */

#ifndef Q64P_CPU_H
#define Q64P_CPU_H

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <unistd.h>

static inline int q64p_online_cpus(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (int)n : 1;
}

static inline int q64p_os_reserved_cpus(int ncpu) {
    if (ncpu >= 4) return 2; /* Keep CPU 0 and CPU 1 untouched for OS/IRQ/UI (max workers = N - 2) */
    if (ncpu == 3) return 1; /* Keep CPU 0 untouched */
    return 0;
}

static inline int q64p_max_worker_cpus(void) {
    int ncpu = q64p_online_cpus();
    int avail = ncpu - q64p_os_reserved_cpus(ncpu);
    return (avail > 0) ? avail : 1;
}

static inline int q64p_read_l2_id(int cpu) {
#ifdef __linux__
    char path[128];
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/cache/index2/id", cpu);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int id = -1;
    if (fscanf(f, "%d", &id) != 1) id = -1;
    fclose(f);
    return id;
#else
    (void)cpu;
    return -1;
#endif
}

static inline void q64p_pick_top_down_cpus(int *out_cpus, int count) {
    int ncpu = q64p_online_cpus();
    int min_cpu = q64p_os_reserved_cpus(ncpu);
    int picked = 0;
    int used_l2[64];
    int used_l2_n = 0;

    if (count <= 0) return;
    if (ncpu <= 1) {
        for (int i = 0; i < count; ++i) out_cpus[i] = 0;
        return;
    }

    /* Pass 1: Top-down, preferring distinct L2 cache IDs, strictly >= min_cpu */
    for (int cpu = ncpu - 1; cpu >= min_cpu && picked < count; --cpu) {
        int l2 = q64p_read_l2_id(cpu);
        int dup_l2 = 0;
        if (l2 >= 0) {
            for (int k = 0; k < used_l2_n; ++k) {
                if (used_l2[k] == l2) {
                    dup_l2 = 1;
                    break;
                }
            }
        }
        if (!dup_l2) {
            out_cpus[picked++] = cpu;
            if (l2 >= 0 && used_l2_n < 64) used_l2[used_l2_n++] = l2;
        }
    }

    /* Pass 2: Fill remaining slots top-down from [ncpu - 1 .. min_cpu] (still never 0/1) */
    for (int cpu = ncpu - 1; cpu >= min_cpu && picked < count; --cpu) {
        int already = 0;
        for (int k = 0; k < picked; ++k) {
            if (out_cpus[k] == cpu) {
                already = 1;
                break;
            }
        }
        if (!already) out_cpus[picked++] = cpu;
    }

    /* Pass 3: If count > available non-OS CPUs, wrap cleanly inside [ncpu - 1 .. min_cpu] */
    int pool = ncpu - min_cpu;
    if (pool < 1) pool = 1;
    while (picked < count) {
        out_cpus[picked] = (ncpu - 1) - (picked % pool);
        ++picked;
    }
}

static inline void q64p_pin_thread(int cpu_id) {
#ifdef __linux__
    int ncpu = q64p_online_cpus();
    if (ncpu <= 1 || cpu_id < 0) return;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu_id % ncpu, &set);
    (void)pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
#else
    (void)cpu_id;
#endif
}

#endif /* Q64P_CPU_H */
