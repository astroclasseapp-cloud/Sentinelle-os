/* Primitives de hachage en assembleur x86-64 (syntaxe GAS, ABI System V), sans dépendance à la libc.
 *
 *   uint32_t sn_crc32c(const void *buf, size_t len, uint32_t crc)   CRC-32C (Castagnoli) via l'instruction SSE4.2 `crc32`
 *   int      sn_memeq (const void *a, const void *b, size_t len)    1 si égaux, 0 sinon (comparaison 8 octets à la fois)
 *   uint64_t sn_rdtsc (void)                                        compteur de cycles du processeur
 *   uint64_t sn_fnv1a (const void *buf, size_t len)                 FNV-1a 64 bits
 *   int      sn_has_sse42 (void)                                    1 si CPUID signale SSE4.2
 */
        .text

        .globl  sn_has_sse42
        .type   sn_has_sse42, @function
sn_has_sse42:
        pushq   %rbx
        movl    $1, %eax
        cpuid
        xorl    %eax, %eax
        btl     $20, %ecx
        setc    %al
        popq    %rbx
        ret
        .size   sn_has_sse42, .-sn_has_sse42

        .globl  sn_crc32c
        .type   sn_crc32c, @function
sn_crc32c:                      /* rdi=buf rsi=len edx=crc */
        movl    %edx, %eax
        notl    %eax            /* état initial = ~seed */
        movq    %rsi, %rcx
        shrq    $3, %rcx        /* nombre de blocs de 8 octets */
        jz      2f
1:      crc32q  (%rdi), %rax
        addq    $8, %rdi
        decq    %rcx
        jnz     1b
2:      andq    $7, %rsi        /* octets restants */
        jz      4f
3:      crc32b  (%rdi), %eax
        incq    %rdi
        decq    %rsi
        jnz     3b
4:      notl    %eax
        ret
        .size   sn_crc32c, .-sn_crc32c

        .globl  sn_memeq
        .type   sn_memeq, @function
sn_memeq:                       /* rdi=a rsi=b rdx=len */
        movq    %rdx, %rcx
        shrq    $3, %rcx
        jz      2f
1:      movq    (%rdi), %rax
        cmpq    (%rsi), %rax
        jne     9f
        addq    $8, %rdi
        addq    $8, %rsi
        decq    %rcx
        jnz     1b
2:      andq    $7, %rdx
        jz      8f
3:      movb    (%rdi), %al
        cmpb    (%rsi), %al
        jne     9f
        incq    %rdi
        incq    %rsi
        decq    %rdx
        jnz     3b
8:      movl    $1, %eax
        ret
9:      xorl    %eax, %eax
        ret
        .size   sn_memeq, .-sn_memeq

        .globl  sn_rdtsc
        .type   sn_rdtsc, @function
sn_rdtsc:
        rdtsc
        shlq    $32, %rdx
        orq     %rdx, %rax
        ret
        .size   sn_rdtsc, .-sn_rdtsc

        .globl  sn_fnv1a
        .type   sn_fnv1a, @function
sn_fnv1a:                       /* rdi=buf rsi=len */
        movabsq $0xcbf29ce484222325, %rax
        movabsq $0x100000001b3, %rcx
        testq   %rsi, %rsi
        jz      2f
1:      movzbl  (%rdi), %edx
        xorq    %rdx, %rax
        imulq   %rcx, %rax
        incq    %rdi
        decq    %rsi
        jnz     1b
2:      ret
        .size   sn_fnv1a, .-sn_fnv1a

        .section .note.GNU-stack,"",@progbits
