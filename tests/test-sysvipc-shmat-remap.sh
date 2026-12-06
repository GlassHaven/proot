#!/bin/sh
# Verify --sysvipc shmat() honours shmaddr + SHM_REMAP / SHM_RND / SHM_RDONLY
# (required by qemu-user's target_shmat, which reserves a PROT_NONE region and
# asserts shmat(shmid, want, shmflg | SHM_REMAP) == want; GlassHaven/Haven#840).

set -eu

if [ -z "${PROOT:-}" ]; then
    echo "PROOT env var must point to proot binary" >&2
    exit 1
fi

CC_BIN="${CC:-gcc}"
command -v "$CC_BIN" >/dev/null 2>&1 || exit 125

TMPDIR_TEST="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_TEST"' EXIT

cat > "$TMPDIR_TEST/shmat_remap.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <unistd.h>

int main(void) {
    size_t pg = (size_t) sysconf(_SC_PAGESIZE);
    int shmid = shmget(IPC_PRIVATE, pg * 2, IPC_CREAT | 0600);
    if (shmid < 0) {
        perror("shmget");
        return 1;
    }

    /* 1. Default shmat(shmid, NULL, 0) write + detach */
    char *p0 = shmat(shmid, NULL, 0);
    if (p0 == (char *) -1) {
        perror("shmat NULL");
        return 2;
    }
    memcpy(p0, "HAVEN_SHMAT_OK", 15);
    if (shmdt(p0) != 0) {
        perror("shmdt p0");
        return 3;
    }

    /* 2. Exact qemu-user target_shmat pattern: reserve PROT_NONE, attach with SHM_REMAP */
    void *want = mmap(NULL, pg * 2, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (want == MAP_FAILED) {
        perror("mmap want");
        return 4;
    }
    void *got = shmat(shmid, want, SHM_REMAP);
    if (got != want) {
        fprintf(stderr, "SHM_REMAP mismatch: want=%p got=%p errno=%d\n", want, got, errno);
        return 5;
    }
    if (strcmp((const char *) got, "HAVEN_SHMAT_OK") != 0) {
        fprintf(stderr, "SHM_REMAP content mismatch: %s\n", (const char *) got);
        return 6;
    }
    ((char *) got)[pg] = 'Z';
    if (shmdt(got) != 0) {
        perror("shmdt got");
        return 7;
    }

    /* 3. SHM_RND + SHM_REMAP rounds unaligned address down to page boundary */
    void *want2 = mmap(NULL, pg * 2, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (want2 == MAP_FAILED) {
        perror("mmap want2");
        return 8;
    }
    void *got2 = shmat(shmid, (char *) want2 + 37, SHM_RND | SHM_REMAP | SHM_RDONLY);
    if (got2 != want2) {
        fprintf(stderr, "SHM_RND mismatch: want2=%p got2=%p errno=%d\n", want2, got2, errno);
        return 9;
    }
    if (((const char *) got2)[pg] != 'Z') {
        fprintf(stderr, "SHM_RDONLY content mismatch\n");
        return 10;
    }
    if (shmdt(got2) != 0) {
        perror("shmdt got2");
        return 11;
    }

    /* 4. Unaligned address without SHM_RND must fail with EINVAL */
    errno = 0;
    if (shmat(shmid, (char *) pg + 13, 0) != (void *) -1 || errno != EINVAL) {
        fprintf(stderr, "expected EINVAL on unaligned shmat, got errno=%d\n", errno);
        return 12;
    }

    /* 5. SHM_REMAP with NULL shmaddr must fail with EINVAL */
    errno = 0;
    if (shmat(shmid, NULL, SHM_REMAP) != (void *) -1 || errno != EINVAL) {
        fprintf(stderr, "expected EINVAL on NULL SHM_REMAP, got errno=%d\n", errno);
        return 13;
    }

    if (shmctl(shmid, IPC_RMID, NULL) != 0) {
        perror("shmctl IPC_RMID");
        return 14;
    }

    puts("SYSVIPC_SHMAT_REMAP_OK");
    return 0;
}
EOF

"$CC_BIN" -O2 -Wall -Wextra "$TMPDIR_TEST/shmat_remap.c" -o "$TMPDIR_TEST/shmat_remap"
OUT="$("$PROOT" --sysvipc -r / -w "$TMPDIR_TEST" "$TMPDIR_TEST/shmat_remap")"
echo "$OUT"
[ "$OUT" = "SYSVIPC_SHMAT_REMAP_OK" ]
