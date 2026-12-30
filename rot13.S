# The pinned x64 filter normally receives one or two chunks before EOF.
# A live stream decides whether to continue after each successful write.
# A supervisor may fail the second read or write, or commit a nonempty
# prefix and then offer EOF or a third chunk within that smaller count.
.section .text.ny_vessel_rite,"ax",@progbits
.p2align 4
.set rot13_stack_top, anomalous_ny_vessel_entry + 0x8000
.set rot13_stdin,  0x000000010000000a
.set rot13_stdout, 0x000000010000000b
.set rot13_capacity, 8192
.set rot13_limit, 16
.set rot13_read_failure_mode, 4
.set rot13_stream_more_mode, 5
.set rot13_stream_eof_mode, 6
.set rot13_short_mode, 0x100
.set rot13_continue_mode, 0x200
.global anomalous_ny_vessel_serial_peer_entry
.type anomalous_ny_vessel_serial_peer_entry, @function
anomalous_ny_vessel_serial_peer_entry:
    cld
    leaq rot13_stack_top(%rip), %rax
    cmpq %rax, %rsp
    jne .Lvessel_invalid
    subq $32, %rsp
    callq rot13_entry
    ud2
.size anomalous_ny_vessel_serial_peer_entry, . - anomalous_ny_vessel_serial_peer_entry

rot13_get_std_handle:
    movabsq $rot13_stdin, %rax
    cmpl $-10, %ecx
    je .Lhandle_done
    incq %rax
    cmpl $-11, %ecx
    je .Lhandle_done
    orq $-1, %rax
.Lhandle_done:
    retq

# Only Sleep(0) is admitted. The native task is parked for the duration
# of this call, so there is no other runnable user task to yield to.
rot13_sleep:
    testl %ecx, %ecx
    jnz .Lvessel_invalid
    retq

# Keep invalid arguments close to the checks so the short branches
# leave room in the fixed two-page carrier for the failed read.
.Largument_failed:
    xorl %eax, %eax
    retq

rot13_read_file:
    xorl %eax, %eax
    jmp .Lcheck_io
rot13_write_file:
    movl $1, %eax
.Lcheck_io:
    # Leave 256 bytes for native saves and calls in the guarded stack
    # page. Exclude our return address, home area and fifth argument.
    leaq rot13_stack_top(%rip), %r11
    movq %r11, %r10
    subq %rsp, %r10
    cmpq $(4096 - 256), %r10
    ja .Largument_failed
    subq $4, %r11
    cmpq %r11, %r9
    ja .Largument_failed
    leaq 8(%rsp), %r10
    testb $15, %r10b
    jnz .Largument_failed
    addq $40, %r10
    cmpq %r10, %r9
    jb .Largument_failed
    movl $0, (%r9)
    cmpq $0, 40(%rsp)
    jne .Largument_failed
    # The only admitted buffer is the entire PE .data range below the
    # mailbox. It cannot overlap a DWORD on the caller's stack.
    leaq rot13_data(%rip), %r10
    cmpq %r10, %rdx
    jne .Largument_failed
    leal -1(%r8), %r11d
    cmpl $(rot13_capacity - 1), %r11d
    ja .Largument_failed
    movq %r9, 8(%rsp)
    testl %eax, %eax
    jnz .Lwrite

    movabsq $rot13_stdin, %rax
    cmpq %rax, %rcx
    jne .Lio_failed
    cmpb $0, rot13_pending(%rip)
    jne .Lio_failed
    # The supervisor can signal a failed second read only after the
    # first write commits. The caller's output DWORD is already zero.
    movzbl rot13_completed(%rip), %eax
    movq anomalous_ny_vessel_mode(%rip), %r11
    cmpq $rot13_read_failure_mode, %r11
    ja .Lextended_read
    jne .Lread_count
    cmpl $1, %eax
    jne .Lread_invalid
rot13_read_failed:
    # Return FALSE. The unmodified filter chooses its own exit status.
    xorl %eax, %eax
    retq

.Lread_count:
    # A full 16-byte read can be the last. The ordinary modes count
    # deliveries so even a full final read is followed by EOF.
    cmpq %r11, %rax
    jne .Lread_delivery
    cmpl $3, %eax
    je .Llast_capacity
    jmp rot13_eof
.Lread_delivery:
    # Retries request the previous write count, which may be short.
    # Save the DWORD capacity in the caller's Win64 home area.
    movl %r8d, 16(%rsp)
    # The native stubs preserve the other Win64 nonvolatile registers.
    # Three pushes align each System V call site.
    pushq %rdi
    pushq %rsi
    pushq %rdx
    callq anomalous_rite_input_read
rot13_read_returned:
    popq %r10
    popq %rsi
    popq %rdi
    movq %rax, %rdx
    movq anomalous_ny_vessel_line_length(%rip), %r8
    leaq -1(%r8), %rax
    cmpq $(rot13_limit - 1), %rax
    ja .Lio_failed
    # The checked delivery length minus one must be below capacity.
    cmpl 16(%rsp), %eax
    jae .Lio_failed
    xorl %eax, %eax
    jmp .Lcopy

.Lio_failed:
    xorl %eax, %eax
    retq

.Lextended_read:
    # Modes 5 and 6 describe the next action, independent of how many
    # writes have completed. Higher values require a valid short tag.
    cmpq $rot13_stream_eof_mode, %r11
    jbe rot13_stream_read
    # ROT13 reuses the returned DWORD as its next ReadFile capacity.
    # Require the same positive count in the call, the committed length
    # and the tagged mode before deciding whether to return EOF.
    cmpl $2, %eax
    jne .Lread_invalid
    movl %r8d, %eax
    cmpl $rot13_limit, %eax
    jae .Lread_invalid
    cmpq %rax, anomalous_ny_vessel_length(%rip)
    jne .Lread_invalid
    subq %rax, %r11
    cmpq $rot13_short_mode, %r11
    je rot13_eof
    cmpq $rot13_continue_mode, %r11
    jne .Lread_invalid
rot13_read_after_short:
    jmp .Lread_delivery
.Lread_invalid:
    jmp .Lvessel_invalid

rot13_eof:
    # The validated output count is already zero. No further native read.
    movl $1, %eax
    retq

.Lwrite:
    movabsq $rot13_stdout, %r11
    cmpq %r11, %rcx
    jne .Lio_failed
    cmpl $rot13_limit, %r8d
    ja .Lio_failed
    cmpb rot13_pending(%rip), %r8b
    jne .Lio_failed
    leaq rot13_output(%rip), %r10
.Lcopy:
    # EAX selects the direction. Copy exactly the counted printable
    # bytes, from the native line on read or the PE buffer on write.
    xorl %ecx, %ecx
.Lbyte:
    movb (%rdx,%rcx), %r11b
    cmpb $32, %r11b
    jb .Lio_failed
    cmpb $126, %r11b
    ja .Lio_failed
    movb %r11b, (%r10,%rcx)
    incl %ecx
    cmpl %r8d, %ecx
    jb .Lbyte
    testl %eax, %eax
    jnz .Lconsole
    movb %cl, rot13_pending(%rip)
    jmp .Lcount

.Lconsole:
    # A private terminator adapts WriteFile to the native text rite.
    movb $0, (%r10,%rcx)
    pushq %rdi
    pushq %rsi
    pushq %rcx
    movq %r10, %rdi
    callq anomalous_rite_console_write
rot13_write_returned:
    popq %rcx
    popq %rsi
    popq %rdi
    cmpq %rcx, %rax
    je .Lwritten
    ja .Lvessel_invalid
    testq %rax, %rax
    jnz rot13_write_short
rot13_write_failed:
    # Leave the validated DWORD at zero and the write uncommitted.
    # The original program handles FALSE and selects its own exit code.
    xorl %eax, %eax
    retq

rot13_write_short:
    # The private acknowledgment already checked the strict prefix.
    movl %eax, %ecx
.Lwritten:
    movb $0, rot13_pending(%rip)
    # Only fixed-length modes consult this byte. Stream decisions come
    # from the mode cell, including when this counter wraps.
    incb rot13_completed(%rip)
.Lcount:
    movq 8(%rsp), %r9
    movl %ecx, (%r9)
    movl $1, %eax
    retq

rot13_exit_process:
    movl %ecx, %eax
    movq %rax, anomalous_ny_vessel_status(%rip)
    leaq rot13_stack_top(%rip), %rsp
    jmp .Lvessel_exit

# The kernel publishes the tagged count only on the second commit.
# Keep this adapter on the executable page after the PE. The native-only
# section extends onto the peer's read-only import page.
.section .text.ny_peer_ack,"ax",@progbits
.set rite_status_interrupted, 6
.Lrot13_console_ack:
    cmpq $rot13_stream_eof_mode, anomalous_ny_vessel_mode(%rip)
    ja .Lshort_ack
    cmpw $rite_status_interrupted, rite_reply_status(%r15)
    jne .Lvessel_ack
    cmpq $2, anomalous_ny_vessel_mode(%rip)
    jne .Lvessel_invalid
    callq .Lvessel_envelope
    callq .Lvessel_empty
    xorl %edx, %edx
    jmp .Lsecond_ack
.Lshort_ack:
    callq .Lvessel_ack
    # Both tags carry the committed count in the low byte.
    movq anomalous_ny_vessel_mode(%rip), %rax
    movzbl %al, %edx
    testl %edx, %edx
    jz .Lack_invalid
    subq %rdx, %rax
    cmpq $rot13_short_mode, %rax
    je .Lsecond_ack
    cmpq $rot13_continue_mode, %rax
    jne .Lack_invalid
.Lsecond_ack:
    cmpq $4, rite_reply_sequence(%r15)
    jne .Lack_invalid
    cmpb $1, rot13_completed(%rip)
    jne .Lack_invalid
    movzbl rot13_pending(%rip), %ecx
    cmpl $rot13_limit, %ecx
    ja .Lack_invalid
    cmpq %rcx, anomalous_ny_vessel_length(%rip)
    jne .Lack_invalid
    cmpq %rcx, %rdx
    jae .Lack_invalid
    # The native stub returns this cell. Zero denotes interruption.
    movq %rdx, anomalous_ny_vessel_length(%rip)
    retq
.Lack_invalid:
    jmp .Lvessel_invalid

# The stream and the third write after a short acknowledgment may
# shrink the next read again. Require the actual returned DWORD even
# at EOF. The common argument checks already excluded a zero capacity.
rot13_stream_read:
    cmpl $rot13_limit, %r8d
    ja .Lack_invalid
.Llast_capacity:
    movl %r8d, %eax
    cmpq %rax, anomalous_ny_vessel_length(%rip)
    jne .Lack_invalid
    cmpq $rot13_stream_more_mode, %r11
    je .Lread_delivery
    jmp rot13_eof

.section .bss.ny_vessel_state,"aw",@nobits
# Match each read to exactly one successful write before reading again.
rot13_completed: .zero 1
rot13_pending: .zero 1
rot13_output: .zero rot13_limit + 1

.section .rot13_code,"ax",@progbits
.global rot13_entry
rot13_entry:
.zero 288
rot13_code_end:
.set rot13_data, rot13_entry + 8192
.section .rot13_imports,"a",@progbits
.global rot13_imports
rot13_imports:
.zero 236
rot13_imports_end:

# Approved addresses sorted by import name, then the seven transfers.
# The zero-initialized buffer has no source bytes in the file.
.section .ny_peer_policy,"a",@progbits
.p2align 3
.global rot13_policy
rot13_policy:
.quad rot13_entry, rot13_imports
.quad rot13_exit_process, rot13_get_std_handle, rot13_read_file
.quad rot13_sleep, rot13_write_file
.long 0, 1024,    0, 288
.long 1,   32, 4096,   8
.long 1,   24, 4104,   8
.long 1,   16, 4112,   8
.long 1,    8, 4120,   8
.long 1,    0, 4128,   8
.long 0, 1576, 4136, 196
rot13_policy_end:
