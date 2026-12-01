# asm-sha256/sha256.inc — FIPS 180-4 SHA-256 in pure x86_64 GAS assembly (zero libc)
# Namespace prefix: asm_sha256_

.ifndef ASM_SHA256_INC
.equ ASM_SHA256_INC, 1

.section .rodata.asm_sha256_k,"aG",@progbits,asm_sha256_k,comdat
.align 4
asm_sha256_k:
    .long 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5
    .long 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5
    .long 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3
    .long 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174
    .long 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc
    .long 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da
    .long 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7
    .long 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967
    .long 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13
    .long 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85
    .long 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3
    .long 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070
    .long 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5
    .long 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3
    .long 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208
    .long 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2

asm_sha256_iv:
    .long 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .long 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

.Lasm_sha256_hextab:
    .ascii "0123456789abcdef"

# Internal: compress one 64-byte block
# rdi = uint32_t state[8], rsi = const uint8_t block[64]
.section .text.asm_sha256_compress,"axG",@progbits,asm_sha256_compress,comdat
.globl asm_sha256_compress
asm_sha256_compress:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq  $288, %rsp       # [rsp..rsp+255] = W[64], [rsp+256] = state ptr

    movq  %rdi, 256(%rsp)

    # Load W[0..15] big-endian
    xorq  %rcx, %rcx
1:
    movl  (%rsi,%rcx,4), %eax
    bswapl %eax
    movl  %eax, (%rsp,%rcx,4)
    incq  %rcx
    cmpq  $16, %rcx
    jl    1b

    # Expand W[16..63]
2:
    # s0 = ror(W[i-15],7) ^ ror(W[i-15],18) ^ (W[i-15]>>3)
    movl  -60(%rsp,%rcx,4), %eax
    movl  %eax, %edx
    movl  %eax, %r8d
    rorl  $7, %eax
    rorl  $18, %edx
    shrl  $3, %r8d
    xorl  %edx, %eax
    xorl  %r8d, %eax
    # s1 = ror(W[i-2],17) ^ ror(W[i-2],19) ^ (W[i-2]>>10)
    movl  -8(%rsp,%rcx,4), %edx
    movl  %edx, %r8d
    movl  %edx, %r9d
    rorl  $17, %edx
    rorl  $19, %r8d
    shrl  $10, %r9d
    xorl  %r8d, %edx
    xorl  %r9d, %edx
    # W[i] = W[i-16] + s0 + W[i-7] + s1
    addl  -64(%rsp,%rcx,4), %eax
    addl  -28(%rsp,%rcx,4), %eax
    addl  %edx, %eax
    movl  %eax, (%rsp,%rcx,4)
    incq  %rcx
    cmpq  $64, %rcx
    jl    2b

    # Working vars: a=r8d, b=r9d, c=r10d, d=r11d, e=r12d, f=r13d, g=r14d, h=r15d
    movl  0(%rdi),  %r8d
    movl  4(%rdi),  %r9d
    movl  8(%rdi),  %r10d
    movl  12(%rdi), %r11d
    movl  16(%rdi), %r12d
    movl  20(%rdi), %r13d
    movl  24(%rdi), %r14d
    movl  28(%rdi), %r15d

    leaq  asm_sha256_k(%rip), %rbp
    xorq  %rcx, %rcx
3:
    # S1 = ror(e,6) ^ ror(e,11) ^ ror(e,25)
    movl  %r12d, %eax
    movl  %r12d, %edx
    movl  %r12d, %ebx
    rorl  $6, %eax
    rorl  $11, %edx
    rorl  $25, %ebx
    xorl  %edx, %eax
    xorl  %ebx, %eax
    # ch = (e & f) ^ (~e & g)
    movl  %r12d, %edx
    andl  %r13d, %edx
    movl  %r12d, %ebx
    notl  %ebx
    andl  %r14d, %ebx
    xorl  %ebx, %edx
    # temp1 = h + S1 + ch + K[i] + W[i] -> stored in %eax
    addl  %r15d, %eax
    addl  %edx, %eax
    addl  (%rbp,%rcx,4), %eax
    addl  (%rsp,%rcx,4), %eax
    movl  %eax, 264(%rsp)    # save temp1

    # S0 = ror(a,2) ^ ror(a,13) ^ ror(a,22)
    movl  %r8d, %eax
    movl  %r8d, %edx
    movl  %r8d, %ebx
    rorl  $2, %eax
    rorl  $13, %edx
    rorl  $22, %ebx
    xorl  %edx, %eax
    xorl  %ebx, %eax
    # maj = (a & b) ^ (a & c) ^ (b & c)
    movl  %r8d, %edx
    andl  %r9d, %edx
    movl  %r8d, %ebx
    andl  %r10d, %ebx
    xorl  %ebx, %edx
    movl  %r9d, %ebx
    andl  %r10d, %ebx
    xorl  %ebx, %edx
    # temp2 = S0 + maj -> %eax
    addl  %edx, %eax

    movl  264(%rsp), %edx    # temp1
    # shift registers
    movl  %r14d, %r15d       # h = g
    movl  %r13d, %r14d       # g = f
    movl  %r12d, %r13d       # f = e
    movl  %r11d, %r12d       # e = d + temp1
    addl  %edx,  %r12d
    movl  %r10d, %r11d       # d = c
    movl  %r9d,  %r10d       # c = b
    movl  %r8d,  %r9d        # b = a
    movl  %edx,  %r8d        # a = temp1 + temp2
    addl  %eax,  %r8d

    incq  %rcx
    cmpq  $64, %rcx
    jl    3b

    movq  256(%rsp), %rdi
    addl  %r8d,  0(%rdi)
    addl  %r9d,  4(%rdi)
    addl  %r10d, 8(%rdi)
    addl  %r11d, 12(%rdi)
    addl  %r12d, 16(%rdi)
    addl  %r13d, 20(%rdi)
    addl  %r14d, 24(%rdi)
    addl  %r15d, 28(%rdi)

    addq  $288, %rsp
    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    popq  %rbx
    popq  %rbp
    ret

# rdi = const uint8_t *data, rsi = size_t len, rdx = uint8_t out32[32]
.section .text.asm_sha256_hash,"axG",@progbits,asm_sha256_hash,comdat
.globl asm_sha256_hash
asm_sha256_hash:
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq  $128, %rsp         # [rsp..31] = state[8], [rsp+32..95] = pad block[64]

    movq  %rdi, %r12         # data ptr
    movq  %rsi, %r13         # remaining len
    movq  %rsi, %r14         # original total len
    movq  %rdx, %r15         # out32 ptr

    # Init state
    leaq  asm_sha256_iv(%rip), %rsi
    movq  %rsp, %rdi
    movq  $8, %rcx
    rep   movsl

    # Full 64-byte blocks
1:
    cmpq  $64, %r13
    jl    2f
    movq  %rsp, %rdi
    movq  %r12, %rsi
    call  asm_sha256_compress
    addq  $64, %r12
    subq  $64, %r13
    jmp   1b

    # Final padded block(s)
2:
    leaq  32(%rsp), %rdi
    xorl  %eax, %eax
    movq  $64, %rcx
    rep   stosb

    # Copy remaining bytes
    leaq  32(%rsp), %rdi
    movq  %r12, %rsi
    movq  %r13, %rcx
    rep   movsb
    movb  $0x80, 32(%rsp,%r13,1)

    cmpq  $56, %r13
    jl    3f
    # Need an extra block
    movq  %rsp, %rdi
    leaq  32(%rsp), %rsi
    call  asm_sha256_compress
    leaq  32(%rsp), %rdi
    xorl  %eax, %eax
    movq  $64, %rcx
    rep   stosb
3:
    # Append 64-bit big-endian bit length at offset 56 of block (rsp+88)
    movq  %r14, %rax
    shlq  $3, %rax
    bswapq %rax
    movq  %rax, 88(%rsp)

    movq  %rsp, %rdi
    leaq  32(%rsp), %rsi
    call  asm_sha256_compress

    # Write 32-byte big-endian digest to out32
    xorq  %rcx, %rcx
4:
    movl  (%rsp,%rcx,4), %eax
    bswapl %eax
    movl  %eax, (%r15,%rcx,4)
    incq  %rcx
    cmpq  $8, %rcx
    jl    4b

    addq  $128, %rsp
    popq  %r15
    popq  %r14
    popq  %r13
    popq  %r12
    ret

# rdi = const uint8_t *data, rsi = size_t len, rdx = char out_hex[65] (NUL-terminated)
.section .text.asm_sha256_hex,"axG",@progbits,asm_sha256_hex,comdat
.globl asm_sha256_hex
asm_sha256_hex:
    pushq %r12
    subq  $40, %rsp
    movq  %rdx, %r12
    movq  %rsp, %rdx
    call  asm_sha256_hash

    leaq  .Lasm_sha256_hextab(%rip), %r8
    xorq  %rcx, %rcx
1:
    movzbl (%rsp,%rcx,1), %eax
    movl  %eax, %edx
    shrl  $4, %edx
    andl  $0xf, %eax
    movb  (%r8,%rdx,1), %dl
    movb  (%r8,%rax,1), %al
    movb  %dl, (%r12,%rcx,2)
    movb  %al, 1(%r12,%rcx,2)
    incq  %rcx
    cmpq  $32, %rcx
    jl    1b
    movb  $0, 64(%r12)

    addq  $40, %rsp
    popq  %r12
    ret

.text
.endif
