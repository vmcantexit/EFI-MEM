    DEFAULT REL
    SECTION .text

global SwitchCr3AndCopy
SwitchCr3AndCopy:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r10, [rsp + 68h]
    mov     r12, rcx
    mov     r13, rdx
    mov     r14, r8
    mov     r15, r9
    cli
    mov     rax, cr3
    mov     rbx, rax
    mov     rbp, rsp
    mov     rsp, r10
    mov     cr3, r12
    mov     rdi, r13
    mov     rsi, r14
    mov     rcx, r15
    test    rcx, rcx
    jz      .copy_done
    cld
    rep movsb
.copy_done:
    mov     cr3, rbx
    mov     rsp, rbp
    sti
    xor     rax, rax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret

global ReadCr3Value
ReadCr3Value:
    mov     rax, cr3
    ret

global WriteCr3Value
WriteCr3Value:
    mov     cr3, rcx
    ret

global InvalidatePage
InvalidatePage:
    invlpg  [rcx]
    ret

global ReadCpuidPage1G
ReadCpuidPage1G:
    push    rbx
    mov     eax, 0x80000000
    cpuid
    cmp     eax, 0x80000001
    jb      .no_1gb
    mov     eax, 0x80000001
    cpuid
    bt      edx, 26
    jnc     .no_1gb
    mov     rax, 1
    pop     rbx
    ret
.no_1gb:
    xor     rax, rax
    pop     rbx
    ret
