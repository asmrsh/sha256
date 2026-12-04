# sha256/sha256.inc — FIPS 180-4 SHA-256 in pure x86_64 GAS assembly (zero libc)
# Namespace prefix: sha256_

.ifndef SHA256_INC
.equ SHA256_INC, 1
.include "gas-macros/stack.inc"

.include "gas-macros/elf.inc"
.include "std/hex.inc"

# SHA-256 big sigma (three rotations). Result in %eax, scratch %edx/%ebx.
.macro sha256_sigma src, a, b, c
    movl  \src, %eax
    movl  \src, %edx
    movl  \src, %ebx
    rorl  $\a, %eax
    rorl  $\b, %edx
    rorl  $\c, %ebx
    xorl  %edx, %eax
    xorl  %ebx, %eax
.endm

.section .rodata.sha256_k,"aG",@progbits,sha256_compress,comdat
.align 4
sha256_k:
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

.section .rodata.sha256_iv,"aG",@progbits,sha256_hash,comdat
.align 4
sha256_iv:
    .long 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    .long 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

.section .rodata.sha256_hextab,"aG",@progbits,sha256_hex,comdat
    std_hex_digits .Lsha256_hextab

# Message schedule sigma: two rotations and a logical right shift.
.macro sha256_schedule_sigma offset, dst, tmp1, tmp2, a, b, c
    movl  \offset(%rsp,%rcx,4), \dst
    movl  \dst, \tmp1
    movl  \dst, \tmp2
    rorl  $\a, \dst
    rorl  $\b, \tmp1
    shrl  $\c, \tmp2
    xorl  \tmp1, \dst
    xorl  \tmp2, \dst
.endm

# Swap byte order as each 32-bit word is copied.
.macro sha256_swap_copy src, dst, count
    xorq  %rcx, %rcx
1:
    movl  (\src,%rcx,4), %eax
    bswapl %eax
    movl  %eax, (\dst,%rcx,4)
    incq  %rcx
    cmpq  $\count, %rcx
    jl    1b
.endm

# Internal: compress one 64-byte block
# rdi = uint32_t state[8], rsi = const uint8_t block[64]
.gas_comdat sha256_compress
.globl sha256_compress
sha256_compress: # asmr-api: in: rdi, rsi | clobber: rax, rcx, rdx, rdi, r8, r9, r10, r11 | ret: rax
    gas_push rbp, rbx, r12, r13, r14, r15
    subq  $288, %rsp       # [rsp..rsp+255] = W[64], [rsp+256] = state ptr

    movq  %rdi, 256(%rsp)

    # Load W[0..15] big-endian
    sha256_swap_copy %rsi, %rsp, 16

    # Expand W[16..63]
2:
    # s0 = ror(W[i-15],7) ^ ror(W[i-15],18) ^ (W[i-15]>>3)
    sha256_schedule_sigma -60, %eax, %edx, %r8d, 7, 18, 3
    # s1 = ror(W[i-2],17) ^ ror(W[i-2],19) ^ (W[i-2]>>10)
    sha256_schedule_sigma -8, %edx, %r8d, %r9d, 17, 19, 10
    # W[i] = W[i-16] + s0 + W[i-7] + s1
    addl  -64(%rsp,%rcx,4), %eax
    addl  -28(%rsp,%rcx,4), %eax
    addl  %edx, %eax
    movl  %eax, (%rsp,%rcx,4)
    incq  %rcx
    cmpq  $64, %rcx
    jl    2b

    # Working vars: a=r8d, b=r9d, c=r10d, d=r11d, e=r12d, f=r13d, g=r14d, h=r15d
    .set .Lsha256_offset, 0
    .irp reg, %r8d, %r9d, %r10d, %r11d, %r12d, %r13d, %r14d, %r15d
        movl  .Lsha256_offset(%rdi), \reg
        .set .Lsha256_offset, .Lsha256_offset + 4
    .endr

    leaq  sha256_k(%rip), %rbp
    xorq  %rcx, %rcx
3:
    # S1 = ror(e,6) ^ ror(e,11) ^ ror(e,25)
    sha256_sigma %r12d, 6, 11, 25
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
    sha256_sigma %r8d, 2, 13, 22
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
    .set .Lsha256_offset, 0
    .irp reg, %r8d, %r9d, %r10d, %r11d, %r12d, %r13d, %r14d, %r15d
        addl  \reg, .Lsha256_offset(%rdi)
        .set .Lsha256_offset, .Lsha256_offset + 4
    .endr

    addq  $288, %rsp
    gas_pop r15, r14, r13, r12, rbx, rbp
    ret

.purgem sha256_schedule_sigma

.macro sha256_clear_pad
    leaq  32(%rsp), %rdi
    xorl  %eax, %eax
    movq  $64, %rcx
    rep   stosb
.endm

.macro sha256_compress_pad
    movq  %rsp, %rdi
    leaq  32(%rsp), %rsi
    call  sha256_compress
.endm

# rdi = const uint8_t *data, rsi = size_t len, rdx = uint8_t out32[32]
.gas_comdat sha256_hash
.globl sha256_hash
sha256_hash:
    gas_push r12, r13, r14, r15
    subq  $128, %rsp         # [rsp..31] = state[8], [rsp+32..95] = pad block[64]

    movq  %rdi, %r12         # data ptr
    movq  %rsi, %r13         # remaining len
    movq  %rsi, %r14         # original total len
    movq  %rdx, %r15         # out32 ptr

    # Init state
    leaq  sha256_iv(%rip), %rsi
    movq  %rsp, %rdi
    movq  $8, %rcx
    rep   movsl

    # Full 64-byte blocks
1:
    cmpq  $64, %r13
    jl    2f
    movq  %rsp, %rdi
    movq  %r12, %rsi
    call  sha256_compress
    addq  $64, %r12
    subq  $64, %r13
    jmp   1b

    # Final padded block(s)
2:
    sha256_clear_pad

    # Copy remaining bytes
    leaq  32(%rsp), %rdi
    movq  %r12, %rsi
    movq  %r13, %rcx
    rep   movsb
    movb  $0x80, 32(%rsp,%r13,1)

    cmpq  $56, %r13
    jl    3f
    # Need an extra block
    sha256_compress_pad
    sha256_clear_pad
3:
    # Append 64-bit big-endian bit length at offset 56 of block (rsp+88)
    movq  %r14, %rax
    shlq  $3, %rax
    bswapq %rax
    movq  %rax, 88(%rsp)

    sha256_compress_pad

    # Write 32-byte big-endian digest to out32
    sha256_swap_copy %rsp, %r15, 8

    addq  $128, %rsp
    gas_pop r15, r14, r13, r12
    ret

.purgem sha256_clear_pad
.purgem sha256_compress_pad
.purgem sha256_swap_copy

# rdi = const uint8_t *data, rsi = size_t len, rdx = char out_hex[65] (NUL-terminated)
.gas_comdat sha256_hex
.globl sha256_hex
sha256_hex:
    pushq %r12
    subq  $40, %rsp
    movq  %rdx, %r12
    movq  %rsp, %rdx
    call  sha256_hash

    movq  %rsp, %rdi
    movl  $32, %esi
    movq  %r12, %rdx
    std_hex_encode_body .Lsha256_hextab
    movb  $0, (%rdx)

    addq  $40, %rsp
    popq  %r12
    ret

.text
.endif
