# sentinelle-cpuinfo : affiche le fabricant, le nom commercial et les fonctions du processeur.
# Assembleur x86-64 (syntaxe AT&T/GAS), SANS libc : uniquement l'instruction CPUID et des appels système Linux.
#
#   gcc -nostdlib -static -o sentinelle-cpuinfo cpuinfo.S
#
# Sortie (une valeur par ligne) :  vendor=... / brand=... / features=sse2 avx2 aes ...
# Le shell Python (Paramètres > À propos) l'exécute pour afficher le processeur.

        .set SYS_write, 1
        .set SYS_exit, 60

        .section .rodata
lbl_vendor:   .ascii "vendor="
lbl_brand:    .ascii "brand="
lbl_feat:     .ascii "features="
nl:           .ascii "\n"
sp:           .ascii " "

# table des fonctions : (registre cpuid, bit, nom)  -- 0=ecx de la feuille 1, 1=edx de la feuille 1, 2=ebx de la feuille 7
feat_table:
        .byte 1, 25; .asciz "sse"
        .byte 1, 26; .asciz "sse2"
        .byte 0, 0;  .asciz "sse3"
        .byte 0, 9;  .asciz "ssse3"
        .byte 0, 19; .asciz "sse4_1"
        .byte 0, 20; .asciz "sse4_2"
        .byte 0, 25; .asciz "aes"
        .byte 0, 28; .asciz "avx"
        .byte 0, 5;  .asciz "vmx"
        .byte 0, 30; .asciz "rdrand"
        .byte 0, 31; .asciz "hypervisor"
        .byte 2, 5;  .asciz "avx2"
        .byte 2, 3;  .asciz "bmi1"
        .byte 2, 8;  .asciz "bmi2"
        .byte 2, 18; .asciz "rdseed"
        .byte 2, 29; .asciz "sha_ni"
        .byte 255, 0

        .bss
        .lcomm buf, 64
        .lcomm regs, 16           # eax, ebx, ecx, edx de la feuille 1 puis feuille 7 stockées ci-dessous
        .lcomm leaf1_ecx, 4
        .lcomm leaf1_edx, 4
        .lcomm leaf7_ebx, 4

        .text
        .globl _start

# write_buf : écrit rsi (pointeur), rdx (longueur) sur la sortie standard
write_out:
        movl $SYS_write, %eax
        movl $1, %edi
        syscall
        ret

# write_cstr : écrit la chaîne terminée par 0 pointée par rsi
write_cstr:
        movq %rsi, %rdi
        xorl %edx, %edx
1:      cmpb $0, (%rdi,%rdx)
        je 2f
        incq %rdx
        jmp 1b
2:      jmp write_out

_start:
        # --- feuille 0 : fabricant (ebx, edx, ecx) -----------------------------------------------------
        xorl %eax, %eax
        cpuid
        movl %ebx, buf
        movl %edx, buf+4
        movl %ecx, buf+8
        movb $0, buf+12
        leaq lbl_vendor(%rip), %rsi
        movl $7, %edx
        call write_out
        leaq buf(%rip), %rsi
        call write_cstr
        leaq nl(%rip), %rsi
        movl $1, %edx
        call write_out

        # --- feuilles 0x80000002..4 : nom commercial (48 octets) ---------------------------------------
        movl $0x80000000, %eax
        cpuid
        cmpl $0x80000004, %eax
        jb .Lno_brand
        leaq buf(%rip), %r8
        movl $0x80000002, %r9d
.Lbrand_loop:
        movl %r9d, %eax
        cpuid
        movl %eax, (%r8)
        movl %ebx, 4(%r8)
        movl %ecx, 8(%r8)
        movl %edx, 12(%r8)
        addq $16, %r8
        incl %r9d
        cmpl $0x80000004, %r9d
        jbe .Lbrand_loop
        movb $0, (%r8)
        leaq lbl_brand(%rip), %rsi
        movl $6, %edx
        call write_out
        leaq buf(%rip), %rsi
        # ignorer les espaces de tête
.Lskip:
        cmpb $' ', (%rsi)
        jne .Lprint_brand
        incq %rsi
        jmp .Lskip
.Lprint_brand:
        call write_cstr
        leaq nl(%rip), %rsi
        movl $1, %edx
        call write_out
.Lno_brand:

        # --- feuille 1 et 7 : fonctions -------------------------------------------------------------------
        movl $1, %eax
        cpuid
        movl %ecx, leaf1_ecx(%rip)
        movl %edx, leaf1_edx(%rip)
        xorl %ebx, %ebx
        xorl %eax, %eax
        cpuid                       # feuille maximale dans eax
        cmpl $7, %eax
        jb .Lno_leaf7
        movl $7, %eax
        xorl %ecx, %ecx
        cpuid
        movl %ebx, leaf7_ebx(%rip)
.Lno_leaf7:
        leaq lbl_feat(%rip), %rsi
        movl $9, %edx
        call write_out

        leaq feat_table(%rip), %r12
.Lfeat_loop:
        movzbl (%r12), %eax          # numéro de registre
        cmpb $255, %al
        je .Lfeat_done
        movzbl 1(%r12), %ecx         # numéro de bit
        leaq 2(%r12), %r13           # nom
        cmpb $0, %al
        je .Luse_ecx
        cmpb $1, %al
        je .Luse_edx
        movl leaf7_ebx(%rip), %edx
        jmp .Ltest
.Luse_ecx:
        movl leaf1_ecx(%rip), %edx
        jmp .Ltest
.Luse_edx:
        movl leaf1_edx(%rip), %edx
.Ltest:
        btl %ecx, %edx
        jnc .Lnext
        movq %r13, %rsi
        call write_cstr
        leaq sp(%rip), %rsi
        movl $1, %edx
        call write_out
.Lnext:
        movq %r13, %rdi              # avancer après le nom terminé par 0
.Lscan:
        cmpb $0, (%rdi)
        je .Lscan_done
        incq %rdi
        jmp .Lscan
.Lscan_done:
        leaq 1(%rdi), %r12
        jmp .Lfeat_loop
.Lfeat_done:
        leaq nl(%rip), %rsi
        movl $1, %edx
        call write_out
        movl $SYS_exit, %eax
        xorl %edi, %edi
        syscall

        .section .note.GNU-stack,"",@progbits
