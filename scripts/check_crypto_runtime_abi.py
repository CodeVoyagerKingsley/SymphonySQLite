#!/usr/bin/env python3
"""Runtime dependency and ABI gate for SymphonyCrypto (CR-P0-04).

Checks the prebuilt runtime artifacts without external tools:

- Windows PE DLL: imported DLL allowlist (system DLLs only; `msvcrt.dll` is
  the Windows system CRT used by the MinGW build, dynamic VC/UCRT or OpenSSL
  DLLs are rejected), exported sym_* count, required sym_crypto_version
  export.
- Linux ELF64 .so: DT_NEEDED allowlist (libc.so.6 / ld-linux-x86-64.so.2),
  DT_SONAME, exported sym_* count, required sym_crypto_version export.
- Bundled runtime directory: SymphonyCrypto.so, SymphonyCrypto.so.2 and
  SymphonyCrypto.so.<version> all exist, are byte-identical and no stale
  SymphonyCrypto.so.<other> files remain.

Examples:
  python scripts/check_runtime_abi.py \\
      --windows-dll 3rdparty/SymphonyCrypto/windows/SymphonyCrypto.dll \\
      --linux-so 3rdparty/SymphonyCrypto/linux/SymphonyCrypto.so \\
      --linux-dir 3rdparty/SymphonyCrypto/linux
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_EXPORTS = 61
REQUIRED_EXPORT = "sym_crypto_version"
EXPECTED_SONAME = "SymphonyCrypto.so.2"
ALLOWED_PE_IMPORTS = {
    "advapi32.dll",
    "bcrypt.dll",
    "crypt32.dll",
    "kernel32.dll",
    "msvcrt.dll",  # MinGW static runtime imports the Windows system CRT
    "user32.dll",
    "ws2_32.dll",
}
ALLOWED_ELF_NEEDED = {
    "libc.so.6",
    "ld-linux-x86-64.so.2",
}


class GateError(Exception):
    pass


def project_version() -> str:
    version_file = REPO_ROOT / "3rdparty" / "SymphonyCrypto" / "VERSION"
    if version_file.exists():
        version = version_file.read_text(encoding="utf-8").strip()
        if not version:
            raise GateError(f"Empty runtime version manifest: {version_file}")
        return version
    cmake = REPO_ROOT / "CMakeLists.txt"
    if not cmake.exists():
        raise GateError("Unable to determine runtime version (pass --expected-version)")
    text = cmake.read_text(encoding="utf-8")
    match = re.search(r"project\s*\(\s*SymphonyCrypto\s+VERSION\s+([0-9.]+)", text)
    if not match:
        raise GateError("Unable to parse SymphonyCrypto version from CMakeLists.txt")
    return match.group(1)


def cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        raise GateError(f"String offset out of range: {offset}")
    end = data.find(b"\0", offset)
    if end < 0:
        raise GateError(f"Unterminated string at offset {offset}")
    return data[offset:end].decode("ascii", errors="replace")


def parse_pe(path: Path) -> tuple[list[str], list[str]]:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise GateError(f"{path}: not a PE file (missing MZ header)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        raise GateError(f"{path}: invalid PE signature")
    coff = pe_off + 4
    number_of_sections = struct.unpack_from("<H", data, coff + 2)[0]
    size_of_optional_header = struct.unpack_from("<H", data, coff + 16)[0]
    opt = coff + 20
    if opt + 2 > len(data):
        raise GateError(f"{path}: truncated optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:  # PE32+
        data_dir_off = opt + 112
    elif magic == 0x10B:  # PE32
        data_dir_off = opt + 96
    else:
        raise GateError(f"{path}: unknown PE optional header magic 0x{magic:x}")
    if data_dir_off + 2 * 8 > opt + size_of_optional_header:
        raise GateError(f"{path}: PE data directories truncated")
    import_rva, _import_size = struct.unpack_from("<II", data, data_dir_off + 8)
    export_rva, export_size = struct.unpack_from("<II", data, data_dir_off)

    sections = []
    sec_off = opt + size_of_optional_header
    for idx in range(number_of_sections):
        off = sec_off + idx * 40
        if off + 40 > len(data):
            raise GateError(f"{path}: truncated section table")
        vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sections.append((vaddr, max(vsize, raw_size), raw_ptr, raw_size))

    def rva_to_offset(rva: int) -> int:
        for vaddr, span, raw_ptr, raw_size in sections:
            if vaddr <= rva < vaddr + span:
                delta = rva - vaddr
                if delta >= raw_size:
                    raise GateError(f"{path}: RVA 0x{rva:x} points into virtual-only data")
                return raw_ptr + delta
        raise GateError(f"{path}: RVA 0x{rva:x} not mapped by any section")

    imports = []
    if import_rva:
        off = rva_to_offset(import_rva)
        while True:
            if off + 20 > len(data):
                raise GateError(f"{path}: truncated import directory")
            fields = struct.unpack_from("<IIIII", data, off)
            if not any(fields):
                break
            name_rva = fields[3]
            if name_rva:
                imports.append(cstr(data, rva_to_offset(name_rva)))
            off += 20
            if len(imports) > 4096:
                raise GateError(f"{path}: import directory loop")

    exports = []
    if export_rva and export_size:
        off = rva_to_offset(export_rva)
        if off + 40 > len(data):
            raise GateError(f"{path}: truncated export directory")
        (
            _chars,
            _stamp,
            _major,
            _minor,
            _name_rva,
            _base,
            _num_functions,
            num_names,
            _addr_functions,
            addr_names,
            _addr_ordinals,
        ) = struct.unpack_from("<IIHHIIIIIII", data, off)
        names_off = rva_to_offset(addr_names)
        for idx in range(num_names):
            if names_off + idx * 4 + 4 > len(data):
                raise GateError(f"{path}: truncated export name table")
            name_rva = struct.unpack_from("<I", data, names_off + idx * 4)[0]
            exports.append(cstr(data, rva_to_offset(name_rva)))
    return imports, exports


def parse_elf(path: Path) -> tuple[list[str], str | None, list[str]]:
    data = path.read_bytes()
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise GateError(f"{path}: not an ELF file")
    if data[4] != 2 or data[5] != 1:
        raise GateError(f"{path}: expected ELF64 little-endian")
    machine = struct.unpack_from("<H", data, 18)[0]
    if machine != 62:
        raise GateError(f"{path}: expected x86_64 ELF (machine={machine})")
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
        "<HHHHH", data, 54
    )
    loads = []
    dynamic_off = None
    dynamic_size = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if off + 56 > len(data):
            raise GateError(f"{path}: truncated program header")
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz, p_memsz = struct.unpack_from(
            "<IIQQQQQ", data, off
        )
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dynamic_off = p_offset
            dynamic_size = p_filesz
    if dynamic_off is None:
        raise GateError(f"{path}: no PT_DYNAMIC segment")

    def vaddr_to_offset(vaddr: int) -> int:
        for seg_vaddr, seg_off, seg_size in loads:
            if seg_vaddr <= vaddr < seg_vaddr + seg_size:
                return seg_off + (vaddr - seg_vaddr)
        raise GateError(f"{path}: virtual address 0x{vaddr:x} not mapped")

    needed_offsets: list[int] = []
    strtab_vaddr = None
    soname_offset = None
    pos = dynamic_off
    end = dynamic_off + dynamic_size
    while pos + 16 <= end and pos + 16 <= len(data):
        tag, val = struct.unpack_from("<qQ", data, pos)
        pos += 16
        if tag == 0:
            break
        if tag == 1:  # DT_NEEDED
            needed_offsets.append(val)
        elif tag == 5:  # DT_STRTAB
            strtab_vaddr = val
        elif tag == 14:  # DT_SONAME
            soname_offset = val
    if strtab_vaddr is None:
        raise GateError(f"{path}: missing DT_STRTAB")
    strtab = vaddr_to_offset(strtab_vaddr)
    needed = [cstr(data, strtab + off) for off in needed_offsets]
    soname = cstr(data, strtab + soname_offset) if soname_offset is not None else None

    # Exported dynamic symbols from .dynsym/.dynstr section headers.
    if e_shoff == 0 or e_shnum == 0:
        raise GateError(f"{path}: section headers missing; cannot inspect exports")
    section_names = []
    shstr_off = e_shoff + e_shstrndx * e_shentsize
    if shstr_off + 64 > len(data):
        raise GateError(f"{path}: truncated section header string table entry")
    shstr_file = struct.unpack_from("<Q", data, shstr_off + 24)[0]
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        if off + 64 > len(data):
            raise GateError(f"{path}: truncated section header")
        name_off = struct.unpack_from("<I", data, off)[0]
        section_names.append(cstr(data, shstr_file + name_off))

    dynsym = None
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        sh_name, sh_type, _flags, _addr, sh_offset, sh_size = struct.unpack_from(
            "<IIQQQQ", data, off
        )
        if section_names[idx] == ".dynsym" or sh_type == 11:
            sh_entsize = struct.unpack_from("<Q", data, off + 56)[0]
            dynsym = (sh_offset, sh_size, sh_entsize or 24)
            break
    if dynsym is None:
        raise GateError(f"{path}: .dynsym section not found")
    dynstr = None
    for idx in range(e_shnum):
        if section_names[idx] == ".dynstr":
            off = e_shoff + idx * e_shentsize
            dynstr = struct.unpack_from("<Q", data, off + 24)[0]
            break
    if dynstr is None:
        raise GateError(f"{path}: .dynstr section not found")

    exports = []
    sym_off, sym_size, sym_entsize = dynsym
    for off in range(sym_off, sym_off + sym_size, sym_entsize):
        if off + 24 > len(data):
            break
        st_name, st_info, st_other, st_shndx = struct.unpack_from("<IBBH", data, off)
        bind = st_info >> 4
        visibility = st_other & 0x3
        if st_shndx != 0 and bind in (1, 2) and visibility in (0, 3):
            name = cstr(data, dynstr + st_name)
            if name:
                exports.append(name)
    return needed, soname, exports


def check_exports(label: str, exports: list[str], errors: list[str]) -> None:
    sym_exports = sorted(name for name in exports if name.startswith("sym_"))
    if len(sym_exports) != EXPECTED_EXPORTS:
        errors.append(
            f"{label}: expected {EXPECTED_EXPORTS} sym_* exports, found {len(sym_exports)}"
        )
    if sym_exports != exports and len(exports) != len(sym_exports):
        unexpected = sorted(set(exports) - set(sym_exports))
        if unexpected:
            print(
                f"NOTE {label}: non-sym_* exports present: {', '.join(unexpected[:10])}",
                file=sys.stderr,
            )
    if REQUIRED_EXPORT not in sym_exports:
        errors.append(f"{label}: required export {REQUIRED_EXPORT} missing")
    print(f"{label}: sym_* exports={len(sym_exports)}")


def check_windows_dll(path: Path, version: str, errors: list[str]) -> None:
    try:
        imports, exports = parse_pe(path)
    except GateError as exc:
        errors.append(str(exc))
        return
    if version.encode("ascii") + b"\0" not in path.read_bytes():
        errors.append(f"Windows DLL does not contain expected version string {version!r}")
    normalized = sorted({name.lower() for name in imports})
    bad = [name for name in normalized if name not in ALLOWED_PE_IMPORTS]
    print(f"Windows DLL: {path}")
    print(f"Windows DLL imports: {', '.join(normalized) or '<none>'}")
    if bad:
        errors.append(f"Windows DLL imports disallowed DLLs: {', '.join(bad)}")
    check_exports("Windows DLL", exports, errors)


def check_linux_so(path: Path, version: str, errors: list[str]) -> None:
    try:
        needed, soname, exports = parse_elf(path)
    except GateError as exc:
        errors.append(str(exc))
        return
    if version.encode("ascii") + b"\0" not in path.read_bytes():
        errors.append(f"Linux .so does not contain expected version string {version!r}")
    print(f"Linux .so: {path}")
    print(f"Linux .so NEEDED: {', '.join(needed) or '<none>'}")
    print(f"Linux .so SONAME: {soname or '<none>'}")
    bad = sorted({name for name in needed if name not in ALLOWED_ELF_NEEDED})
    if bad:
        errors.append(f"Linux .so NEEDED contains disallowed libraries: {', '.join(bad)}")
    if soname != EXPECTED_SONAME:
        errors.append(f"Linux .so SONAME mismatch: {soname!r} != {EXPECTED_SONAME!r}")
    check_exports("Linux .so", exports, errors)


def check_linux_dir(directory: Path, version: str, errors: list[str]) -> None:
    print(f"Linux runtime dir: {directory}")
    base = directory / "SymphonyCrypto.so"
    soname = directory / EXPECTED_SONAME
    versioned = directory / f"SymphonyCrypto.so.{version}"
    for label, path in (("unversioned", base), ("SONAME", soname), ("versioned", versioned)):
        if not path.exists():
            errors.append(f"Linux runtime dir: missing {label} file {path.name}")
    stale = sorted(
        p.name
        for p in directory.glob("SymphonyCrypto.so.*")
        if p.name not in {EXPECTED_SONAME, f"SymphonyCrypto.so.{version}"}
    )
    if stale:
        errors.append(f"Linux runtime dir: stale versioned files present: {', '.join(stale)}")
    if base.exists() and soname.exists() and versioned.exists():
        blobs = [path.read_bytes() for path in (base, soname, versioned)]
        if not (blobs[0] == blobs[1] == blobs[2]):
            errors.append(
                "Linux runtime dir: SymphonyCrypto.so, SymphonyCrypto.so.2 and "
                f"SymphonyCrypto.so.{version} are not byte-identical"
            )
        else:
            print(
                f"Linux runtime dir: 3 runtime files identical ({len(blobs[0])} bytes, "
                f"version {version})"
            )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows-dll", type=Path, default=None)
    parser.add_argument("--linux-so", type=Path, default=None)
    parser.add_argument("--linux-dir", type=Path, default=None)
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Expected runtime version (default: project version from CMakeLists.txt)",
    )
    args = parser.parse_args()
    if not (args.windows_dll or args.linux_so or args.linux_dir):
        parser.error("at least one of --windows-dll, --linux-so, --linux-dir is required")

    try:
        version = args.expected_version or project_version()
    except GateError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    errors: list[str] = []
    if args.windows_dll is not None:
        check_windows_dll(args.windows_dll, version, errors)
    if args.linux_so is not None:
        check_linux_so(args.linux_so, version, errors)
    if args.linux_dir is not None:
        check_linux_dir(args.linux_dir, version, errors)

    if errors:
        print("\nABI gate FAILED:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(f"\nRuntime ABI gate PASSED (version {version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
