# The reviewed LTR Data ROT13 x64 image.
module anomalous.windows_x64.plan

fn check_unwind(raw: i64) -> i64
    # Version 1, nine unwind slots for RDI, RSI, RBP, RBX and 72 stack bytes.
    if qword(raw + 48) != 0x000d741d00091d01 then return 0 end if
    if qword(raw + 56) != 0x000b540e000c6418 then return 0 end if
    if qword(raw + 64) != 0x00008204000a3409 then return 0 end if
    return 1
end fn

fn main() -> i64
    # Code and read-only sizes, writable zero-fill, import descriptor
    # offset in .rdata and the profile-specific fourth binding.
    return plan(288, 236, 8192, 72, "Sleep")
end fn
