# The reviewed LTR Data GetKey x64 image.
module anomalous.windows_x64.plan

fn check_unwind(raw: i64) -> i64
    if qword(raw + 48) != 0x3002520600020601 then return 0 end if
    return 1
end fn

fn main() -> i64
    # Code and read-only sizes, writable zero-fill, import descriptor
    # offset in .rdata and the profile-specific fourth binding.
    return plan(154, 230, 0, 56, "SetConsoleMode")
end fn
