# The ring-3 planner emits only file spans and binding indices.
# Build with exactly one profile in the same Ny module.
module anomalous.windows_x64.plan

@interop("host")
fn planner_dword(at: i64) -> i64
end fn

@interop("host")
fn planner_equal(at: i64, limit: i64, literal: text) -> i64
end fn

@interop("host")
fn planner_span(index: i64, source: i64, offset: i64, destination: i64, length: i64) -> i64
end fn

# Both fields are read through the existing bounded DWORD primitive.
# Check a full PE32+ address or null entry without losing its high half.
fn qword(at: i64) -> i64
    return planner_dword(at) | (planner_dword(at + 4) << 32)
end fn

# Each initialized section has a 512-byte file block. Only ROT13 adds
# a writable .data section with no file bytes.
fn check_section(at: i64, name: text, raw: i64, length: i64, rva: i64, flags: i64) -> i64
    if planner_equal(at, at + 8, name) != 1 then return 0 end if
    if (planner_dword(at + 4) >> 16) != 0 then return 0 end if
    if planner_dword(at + 8) != length then return 0 end if
    if planner_dword(at + 12) != rva then return 0 end if
    let mut file_bytes: i64 = 512
    if raw == 0 then file_bytes = 0 end if
    if planner_dword(at + 16) != file_bytes then return 0 end if
    if planner_dword(at + 20) != raw then return 0 end if
    if qword(at + 24) != 0 then return 0 end if
    if planner_dword(at + 32) != 0 then return 0 end if
    if planner_dword(at + 36) != flags then return 0 end if
    return 1
end fn

# The certificate table uses a file offset. It is never a mapped section.
fn check_directories(dirs: i64, rdata: i64, pdata: i64, descriptor: i64) -> i64
    let mut i: i64 = 0
    while i < 16
        let mut start: i64 = 0
        let mut length: i64 = 0
        if i == 1 then
            start = rdata + descriptor
            length = 40
        end if
        if i == 3 then
            start = pdata
            length = 12
        end if
        if i == 4 then
            start = 2560
            length = 7304
        end if
        if i == 12 then
            start = rdata
            length = 48
        end if
        if planner_dword(dirs + i * 8) != start then return 0 end if
        if planner_dword(dirs + i * 8 + 4) != length then return 0 end if
        i = i + 1
    end while
    if planner_dword(2560) != 7304 then return 0 end if
    if planner_dword(2564) != 0x20200 then return 0 end if
    return 1
end fn

# Binding indices are alphabetical. The PE's lookup order and its hints
# are independent of the binding table maintained by the receiver.
fn binding(at: i64, limit: i64, fourth_name: text) -> i64
    if planner_equal(at, limit, "ExitProcess") == 1 then return 0 end if
    if planner_equal(at, limit, "GetStdHandle") == 1 then return 1 end if
    if planner_equal(at, limit, "ReadFile") == 1 then return 2 end if
    if planner_equal(at, limit, fourth_name) == 1 then return 3 end if
    if planner_equal(at, limit, "WriteFile") == 1 then return 4 end if
    return -1
end fn

# Return five packed 3-bit binding indices. Keep the plan private until
# both full-width thunk tables and every name have passed validation.
fn imports(raw: i64, size: i64, rva: i64, desc: i64, fourth_name: text) -> i64
    let lookup = planner_dword(desc) - rva
    let dll = planner_dword(desc + 12) - rva
    # The lookup table follows two descriptors. Both read-only sections
    # end with a 13-byte DLL name and one alignment byte.
    if lookup != desc - raw + 40 then return -1 end if
    if dll != size - 14 then return -1 end if
    if qword(desc + 4) != 0 then return -1 end if
    if planner_dword(desc + 16) != rva then return -1 end if
    if planner_equal(raw + dll, raw + size, "KERNEL32.dll") != 1 then return -1 end if
    let mut i: i64 = 0
    let mut seen: i64 = 0
    let mut slots: i64 = 0
    while i < 5
        # The descriptor following KERNEL32 must be entirely empty.
        if planner_dword(desc + 20 + i * 4) != 0 then return -1 end if
        let src = raw + lookup + i * 8
        let dst = raw + i * 8
        let name = qword(src)
        if (name >> 32) != 0 then return -1 end if
        if qword(dst) != name then return -1 end if
        # Skip the two-byte hint only within the .rdata name area. A
        # bound or ordinal import cannot pass the paired high-word checks.
        let offset = name - rva
        if (offset & 1) != 0 then return -1 end if
        if offset < lookup + 48 then return -1 end if
        if offset + 2 >= dll then return -1 end if
        let id = binding(raw + offset + 2, raw + dll, fourth_name)
        if id < 0 then return -1 end if
        let flag = (1 as i64) << id
        if (seen & flag) != 0 then return -1 end if
        seen = seen | flag
        slots = (slots << 3) | id
        i = i + 1
    end while
    if qword(raw + lookup + 40) != 0 then return -1 end if
    if qword(raw + 40) != 0 then return -1 end if
    return slots
end fn

# All parameters come from the one linked profile. The file can neither
# choose the profile nor supply an address to the binding table.
fn plan(code_bytes: i64, read_bytes: i64, zero_bytes: i64, descriptor: i64, fourth_name: text) -> i64
    # Only the admitted AMD64 PE32+ console profile fits the task.
    if (planner_dword(0) & 65535) != 0x5a4d then return 1 end if
    let pe = planner_dword(60)
    if pe != 208 then return 1 end if
    if planner_dword(pe) != 0x4550 then return 1 end if
    let mut machine: i64 = 0x38664
    if zero_bytes != 0 then machine = 0x48664 end if
    # Paired COFF words hold AMD64 and the section count, then the 240-byte
    # optional header size and fixed large-address-aware executable flags.
    if planner_dword(pe + 4) != machine then return 1 end if
    if qword(pe + 12) != 0 then return 1 end if
    if planner_dword(pe + 20) != 0x2300f0 then return 1 end if
    let opt = pe + 24
    if (planner_dword(opt) & 65535) != 0x20b then return 2 end if
    if planner_dword(opt + 4) != 512 then return 2 end if
    # The high DWORD is SizeOfUninitializedData, zero on both files.
    if qword(opt + 8) != 1024 + zero_bytes then return 2 end if
    if planner_dword(opt + 20) != 4096 then return 2 end if
    if qword(opt + 24) != 0x400000 then return 2 end if
    if planner_dword(opt + 32) != 4096 then return 2 end if
    if planner_dword(opt + 36) != 512 then return 2 end if
    if planner_dword(opt + 52) != 0 then return 2 end if
    if planner_dword(opt + 56) != 16384 + zero_bytes then return 2 end if
    if planner_dword(opt + 60) != 1024 then return 2 end if
    if planner_dword(opt + 68) != 0x80000003 then return 2 end if
    if planner_dword(opt + 104) != 0 then return 2 end if
    if planner_dword(opt + 108) != 16 then return 2 end if

    # Check the shared file offsets and one-page IAT distance before
    # offering any of these bytes to the receiving task.
    let code_raw: i64 = 1024
    let raw: i64 = 1536
    let rva: i64 = 8192
    let code = opt + 240
    let data = code + 40
    let mut pdata = data + 40
    if check_section(code, ".text", code_raw, code_bytes, 4096, 0x60000020) != 1 then return 3 end if
    if check_section(data, ".rdata", raw, read_bytes, rva, 0x40000040) != 1 then return 3 end if
    if zero_bytes != 0 then
        if check_section(pdata, ".data", 0, zero_bytes, 12288, 0xc0000040) != 1 then return 3 end if
        pdata = pdata + 40
    end if
    let pdata_rva = 12288 + zero_bytes
    if check_section(pdata, ".pdata", 2048, 12, pdata_rva, 0x40000040) != 1 then return 3 end if
    let entry = planner_dword(opt + 16)
    if entry != 4096 then return 3 end if
    let dirs = opt + 112
    if check_directories(dirs, rva, pdata_rva, descriptor) != 1 then return 4 end if
    # Check the sole runtime-function extent without installing an unwinder.
    if planner_dword(2048) != entry then return 4 end if
    if planner_dword(2052) != entry + code_bytes then return 4 end if
    if planner_dword(2056) != rva + 48 then return 4 end if
    if check_unwind(raw) != 1 then return 4 end if
    let mut slots = imports(raw, read_bytes, rva, raw + descriptor, fourth_name)
    if slots < 0 then return 5 end if

    # Source 0 is the file. Source 1 is an array of five binding words.
    # All offsets are in bytes and destinations are relative to the entry.
    if planner_span(0, 0, code_raw, 0, code_bytes) != 1 then return 6 end if
    let mut index: i64 = 5
    while index > 0
        let dst = rva - entry + (index - 1) * 8
        if planner_span(index, 1, (slots & 7) * 8, dst, 8) != 1 then return 6 end if
        slots = slots >> 3
        index = index - 1
    end while
    if planner_span(6, 0, raw + 40, rva - entry + 40, read_bytes - 40) != 1 then return 6 end if
    return 0
end fn
