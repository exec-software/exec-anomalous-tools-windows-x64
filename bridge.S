# Private binding for the Ny vessel proof. The assembler sees this file after
# the native binding and the checked section offsets. No guest loader,
# writable executable mappings, dynamic symbol lookup or Windows DLLs.
.section .text.windows_x64,"ax",@progbits
.p2align 4
.global anomalous_rite_console_write
.type anomalous_rite_console_write, @function
anomalous_rite_console_write:
    # Keep the two arena writes on the native path. Only the confirmation
    # belongs to the PE. Both strings are bounded and terminated.
    pushq %rdi
    leaq windows_message(%rip), %rsi
    callq anomalous_vessel_text_equal
    popq %rdi
    testl %eax, %eax
    jz windows_native_write
    # SysV entry has RSP % 16 == 8. Supply 32 bytes of Windows home space
    # and eight bytes of alignment. The PE returns an unsigned DWORD.
    subq $40, %rsp
    callq windows_entry
    addq $40, %rsp
    movl %eax, %eax
    retq
.size anomalous_rite_console_write, . - anomalous_rite_console_write

# GetStdHandle copies a slot value even after CloseHandle. Only the
# selector is a DWORD. The two private values are never native grants.
.set windows_stdout, 0x000000010000000b
.ifdef pe_close
.set windows_stderr, 0x000000010000000c
.set windows_error_invalid_handle, 6
.endif
.type windows_get_std_handle, @function
windows_get_std_handle:
    movq $-1, %rax
    leaq 8(%rsp), %r10
    testq $15, %r10
    jnz .Lhandle_done
    .ifdef pe_close
    cmpl $-12, %ecx
    jne .Ltry_stdout
    movabsq $windows_stderr, %rax
    retq
.Ltry_stdout:
    .endif
    cmpl $-11, %ecx
    jne .Lhandle_done
    movabsq $windows_stdout, %rax
.Lhandle_done:
    retq
.size windows_get_std_handle, . - windows_get_std_handle

.ifdef pe_close
# The vessel's zero-filled state belongs to one single-threaded task.
# Its selector values never change. Closing a slot only retires its use.
.pushsection .bss.ny_vessel_state,"aw",@nobits
.p2align 2
windows_last_error:
    .zero 4
windows_stdout_closed:
    .zero 1
windows_stderr_closed:
    .zero 1
.popsection

# Local helper. Return the address of the open slot in R10, or zero.
# Preserve every argument so WriteFile still sees the reviewed frame.
.Lopen_slot:
    movabsq $windows_stdout, %r10
    cmpq %r10, %rcx
    jne .Lcheck_stderr
    cmpb $0, windows_stdout_closed(%rip)
    jne .Lno_slot
windows_stdout_open:
    leaq windows_stdout_closed(%rip), %r10
    retq
.Lcheck_stderr:
    movabsq $windows_stderr, %r10
    cmpq %r10, %rcx
    jne .Lno_slot
    cmpb $0, windows_stderr_closed(%rip)
    jne .Lno_slot
windows_stderr_open:
    leaq windows_stderr_closed(%rip), %r10
    retq
.Lno_slot:
    xorl %r10d, %r10d
    retq

.type windows_close_handle, @function
windows_close_handle:
    leaq 8(%rsp), %r10
    testq $15, %r10
    jnz windows_invalid_handle
    callq .Lopen_slot
    testq %r10, %r10
    jz windows_invalid_handle
windows_close_committed:
    movb $1, (%r10)
    movl $1, %eax
    retq
.size windows_close_handle, . - windows_close_handle

# Both consumers report the same Win32 error for an unknown or stale token.
windows_invalid_handle:
    movl $windows_error_invalid_handle, windows_last_error(%rip)
    xorl %eax, %eax
    retq

.type windows_get_last_error, @function
windows_get_last_error:
    movl windows_last_error(%rip), %eax
    retq
.size windows_get_last_error, . - windows_get_last_error
.endif

.type windows_write_file, @function
windows_write_file:
    # All reviewed Clang builds use an integer-only frame.
    # The count is at caller RSP+44, below the saved registers. Refuse all other
    # pointers before touching memory. The fifth argument follows return
    # address + four home slots. This bridge never accepts async I/O.
    xorl %eax, %eax
    leaq 8(%rsp), %r10
    testq $15, %r10
    jnz .Lwrite_done
    leaq 52(%rsp), %r10
    cmpq %r10, %r9
    jne .Lwrite_done
    movl $0, (%r9)
    .ifdef pe_close
    callq .Lopen_slot
    testq %r10, %r10
    jz windows_invalid_handle
    .else
    movabsq $windows_stdout, %r10
    cmpq %r10, %rcx
    jne .Lwrite_done
    .endif
    cmpq $0, 40(%rsp)
    jne .Lwrite_done
    cmpl $windows_message_size, %r8d
    jne .Lwrite_done
    leaq windows_message(%rip), %r10
    cmpq %r10, %rdx
    jne .Lwrite_done
    # Windows preserves RDI and RSI across calls. The native stub already
    # preserves the other nonvolatile GPRs. Neither side uses vector state.
    # Three saves leave the SysV call site aligned and retain the out pointer.
    pushq %rdi
    pushq %rsi
    pushq %r9
    movq %rdx, %rdi
    callq windows_native_write
windows_write_committed:
    popq %r9
    popq %rsi
    popq %rdi
    movl %eax, (%r9)
    movl $1, %eax
.Lwrite_done:
    retq
.size windows_write_file, . - windows_write_file

# Keep every byte at its section-relative offset. The only substitutions
# are the unbound IAT slots. The reviewed code uses RIP-relative calls
# and data references, so its absolute preferred image base is never used.
.p2align 4
windows_section:
.ifdef pe_close
.if pe_error != pe_close + 8 || pe_handles != pe_error + 8
.error "Windows handle imports are not adjacent"
.endif
.incbin "client.exe", pe_raw, pe_close
.quad windows_close_handle
.quad windows_get_last_error
.else
.incbin "client.exe", pe_raw, pe_handles
.endif
.quad windows_get_std_handle
.quad windows_write_file
.incbin "client.exe", pe_raw + pe_writes + 8, pe_size - pe_writes - 8
windows_end:
.set windows_entry, windows_section + pe_entry
.set windows_message_size, 23
.set windows_message, windows_end - windows_message_size - 1
.if windows_end - windows_section != pe_size
.error "Windows section changed size"
.endif
