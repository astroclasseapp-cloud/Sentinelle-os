/* sentinelle-sum : empreintes de fichiers (CRC-32C, FNV-1a 64) calculées par le code assembleur de sentinelle_hash.S.
 *
 *   sentinelle-sum FICHIER...        affiche « crc32c fnv1a taille nom »
 *   sentinelle-sum --bench           mesure le débit (cycles/octet) sur 64 Mo
 *   sentinelle-sum --check A B       compare deux fichiers (0 = identiques)
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

uint32_t sn_crc32c(const void *buf, size_t len, uint32_t crc);
uint64_t sn_fnv1a(const void *buf, size_t len);
int sn_memeq(const void *a, const void *b, size_t len);
uint64_t sn_rdtsc(void);
int sn_has_sse42(void);

static int map_file(const char *path, void **data, size_t *size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    if (fd < 0) return -1;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) { close(fd); errno = EINVAL; return -1; }
    *size = (size_t)st.st_size;
    *data = NULL;
    if (*size) {
        *data = mmap(NULL, *size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (*data == MAP_FAILED) { close(fd); return -1; }
    }
    close(fd);
    return 0;
}

static int sum_one(const char *path)
{
    void *data; size_t size;
    if (map_file(path, &data, &size) < 0) { fprintf(stderr, "sentinelle-sum: %s: %s\n", path, strerror(errno)); return 1; }
    printf("%08" PRIx32 " %016" PRIx64 " %zu %s\n", sn_crc32c(data, size, 0), sn_fnv1a(data, size), size, path);
    if (data) munmap(data, size);
    return 0;
}

static int bench(void)
{
    size_t size = 64u << 20;
    unsigned char *buf = malloc(size);
    if (!buf) return 1;
    for (size_t i = 0; i < size; i++) buf[i] = (unsigned char)(i * 31 + 7);
    uint64_t t0 = sn_rdtsc();
    uint32_t c = sn_crc32c(buf, size, 0);
    uint64_t t1 = sn_rdtsc();
    uint64_t f = sn_fnv1a(buf, size);
    uint64_t t2 = sn_rdtsc();
    printf("crc32c  %08" PRIx32 "  %.3f cycles/octet\n", c, (double)(t1 - t0) / (double)size);
    printf("fnv1a   %016" PRIx64 "  %.3f cycles/octet\n", f, (double)(t2 - t1) / (double)size);
    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    if (!sn_has_sse42()) { fputs("sentinelle-sum: ce processeur n'a pas SSE4.2\n", stderr); return 2; }
    if (argc >= 2 && !strcmp(argv[1], "--bench")) return bench();
    if (argc == 4 && !strcmp(argv[1], "--check")) {
        void *a, *b; size_t sa, sb;
        if (map_file(argv[2], &a, &sa) < 0 || map_file(argv[3], &b, &sb) < 0) { perror("sentinelle-sum"); return 2; }
        int same = sa == sb && (sa == 0 || sn_memeq(a, b, sa));
        puts(same ? "identiques" : "différents");
        return same ? 0 : 1;
    }
    if (argc < 2) { fputs("usage: sentinelle-sum FICHIER... | --bench | --check A B\n", stderr); return 2; }
    int rc = 0;
    for (int i = 1; i < argc; i++) rc |= sum_one(argv[i]);
    return rc;
}
