#!/usr/bin/env python3
from __future__ import annotations

import argparse
import bisect
import json
import struct
import sys
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


MAIN_EXECUTABLE = (
    "Payload/FortniteClient-IOS-Shipping.app/FortniteClient-IOS-Shipping"
)
EOSSDK = (
    "Payload/FortniteClient-IOS-Shipping.app/Frameworks/"
    "EOSSDK.framework/EOSSDK"
)
DEFAULT_OUTPUT = Path("out/fortnite-ios-40.41-offset-candidates.json")
DEFAULT_EXTRACT_DIR = Path("/private/tmp/fn-offsets")
MAIN_IMAGE_OFFSET_BASE = 0x100000000

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UUID = 0x1B
LC_FUNCTION_STARTS = 0x26
LC_ENCRYPTION_INFO_64 = 0x2C


ANCHOR_GROUPS: Sequence[Dict[str, Any]] = (
    {
        "label": "PacketHandler",
        "confidence": "high",
        "strings": (b"Packet failed PacketHandler processing.",),
    },
    {
        "label": "Stateless Handshake / NetDriver",
        "confidence": "high",
        "strings": (b"Stateless Handshake: NetDriverDefinition",),
    },
    {
        "label": "PendingNetDriver init failure path",
        "confidence": "high",
        "strings": (b"Error initializing the pending net driver.",),
    },
    {
        "label": "PendingNetGame",
        "confidence": "high",
        "strings": (
            b"UPendingNetGame::SetEncryptionKey: NetDriver is null.",
            b"UPendingNetGame::SetEncryptionKey",
            b"PendingNetGame",
        ),
    },
    {
        "label": "NetConnection",
        "confidence": "high",
        "strings": (
            b"UNetConnection::Close:",
            b"NetConnection::Close() [%ls] [%ls] [%ls] from NMT_Failure",
            b"NMT_CloseReason",
            b"NetConnection",
        ),
    },
    {
        "label": "ControlChannel",
        "confidence": "medium",
        "strings": (
            b"ControlChannel",
            b"ControlChannelClose",
            b"NMT_Failure",
            b"NMT_Challenge",
            b"UChannel::CleanUp",
            b"UChannel::ReceivedSequencedBunch",
            b"UChannel::Close: Sending CloseBunch",
            b"UNetConnection::SendCloseReason",
        ),
    },
    {
        "label": "BroadcastNetworkFailure",
        "confidence": "high",
        "strings": (
            b"UEngine::BroadcastNetworkFailure",
            b"BroadcastNetworkFailure",
            b"NetworkFailure:",
        ),
    },
    {
        "label": "UWorld::SendChallengeControlMessage",
        "confidence": "high",
        "strings": (
            b"UWorld::SendChallengeControlMessage: encryption failure",
            b"SendChallengeControlMessage",
        ),
    },
    {
        "label": "JoinSession",
        "confidence": "medium",
        "strings": (
            b"JoinSessionImpl",
            b"JoinInternetSession",
            b"JoinSessionUrl request complete",
        ),
    },
    {
        "label": "ProcessEvent",
        "confidence": "low",
        "strings": (
            b"ProcessEvent",
            b"UObject::ProcessEvent",
            b"STAT_ProcessEventQueue",
            b"STAT_ProcessEventListeners",
            b"bForceProcessEvent",
        ),
    },
    {
        "label": "StaticFindObject",
        "confidence": "low",
        "strings": (b"StaticFindObject", b"StaticFindObjectFast"),
    },
    {
        "label": "GEngine",
        "confidence": "low",
        "strings": (b"GEngine",),
    },
    {
        "label": "GWorld",
        "confidence": "low",
        "strings": (b"GWorld", b"UWorld"),
    },
    {
        "label": "GObjects",
        "confidence": "low",
        "strings": (
            b"GUObjectArray",
            b"GObjects",
            b"ObjObjects",
            b"UObjectArray",
            b"Compacting FUObjectHashTables data took",
        ),
    },
    {
        "label": "GNames/FNamePool",
        "confidence": "low",
        "strings": (
            b"FNamePool",
            b"GNames",
            b"NamePool",
            b"FName length is too long",
            b"FNameTokenStore::ResolveToken",
        ),
    },
)

EOS_EXPORTS = ("EOS_Auth_Login", "EOS_Connect_Login", "EOS_EResult_ToString")


@dataclass(frozen=True)
class Segment64:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


@dataclass(frozen=True)
class Section64:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    flags: int


def hx(value: Optional[int], width: int = 0) -> Optional[str]:
    if value is None:
        return None
    if width:
        return f"0x{value:0{width}x}"
    return f"0x{value:x}"


def decode_cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", "replace")


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def read_uleb128(data: bytes, offset: int, end: int) -> Tuple[int, int]:
    value = 0
    shift = 0
    while offset < end:
        b = data[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return value, offset
        shift += 7
    return value, offset


class MachOError(RuntimeError):
    pass


class MachO64:
    def __init__(self, path: str, data: bytes, image_offset_base: Optional[int]):
        self.path = path
        self.data = data
        self.image_offset_base = image_offset_base
        self.uuid: Optional[str] = None
        self.cryptid: Optional[int] = None
        self.segments: List[Segment64] = []
        self.sections: List[Section64] = []
        self.function_starts: List[int] = []
        self.symtab: Optional[Tuple[int, int, int, int]] = None
        self._parse()

    def _parse(self) -> None:
        if len(self.data) < 32:
            raise MachOError(f"{self.path}: too small for Mach-O header")

        magic, _, _, _, ncmds, _, _, _ = struct.unpack_from(
            "<IiiIIIII", self.data, 0
        )
        if magic != MH_MAGIC_64:
            raise MachOError(f"{self.path}: unsupported Mach-O magic {magic:#x}")

        offset = 32
        function_starts_cmd: Optional[Tuple[int, int]] = None

        for _ in range(ncmds):
            if offset + 8 > len(self.data):
                raise MachOError(f"{self.path}: truncated load command")
            cmd, cmdsize = struct.unpack_from("<II", self.data, offset)
            if cmdsize < 8 or offset + cmdsize > len(self.data):
                raise MachOError(f"{self.path}: invalid load command size")

            if cmd == LC_SEGMENT_64:
                self._parse_segment(offset)
            elif cmd == LC_UUID:
                raw_uuid = self.data[offset + 8 : offset + 24]
                self.uuid = str(uuid.UUID(bytes=raw_uuid)).upper()
            elif cmd == LC_ENCRYPTION_INFO_64:
                _, _, _, _, cryptid, _ = struct.unpack_from(
                    "<IIIIII", self.data, offset
                )
                self.cryptid = cryptid
            elif cmd == LC_FUNCTION_STARTS:
                dataoff, datasize = struct.unpack_from("<II", self.data, offset + 8)
                function_starts_cmd = (dataoff, datasize)
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<IIII", self.data, offset + 8)

            offset += cmdsize

        if function_starts_cmd:
            self.function_starts = self._parse_function_starts(*function_starts_cmd)

    def _parse_segment(self, offset: int) -> None:
        fields = struct.unpack_from("<II16sQQQQiiII", self.data, offset)
        (
            _,
            _,
            raw_name,
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            _,
            _,
            nsects,
            _,
        ) = fields
        segname = decode_cstr(raw_name)
        self.segments.append(Segment64(segname, vmaddr, vmsize, fileoff, filesize))

        section_offset = offset + 72
        for index in range(nsects):
            current = section_offset + index * 80
            (
                raw_sect,
                raw_seg,
                addr,
                size,
                file_offset,
                _,
                _,
                _,
                flags,
                _,
                _,
                _,
            ) = struct.unpack_from("<16s16sQQIIIIIIII", self.data, current)
            self.sections.append(
                Section64(
                    decode_cstr(raw_sect),
                    decode_cstr(raw_seg),
                    addr,
                    size,
                    file_offset,
                    flags,
                )
            )

    def _parse_function_starts(self, dataoff: int, datasize: int) -> List[int]:
        text = self.segment("__TEXT")
        if not text:
            return []
        end = min(dataoff + datasize, len(self.data))
        offset = dataoff
        current = 0
        starts: List[int] = []
        while offset < end:
            delta, offset = read_uleb128(self.data, offset, end)
            if delta == 0:
                break
            current += delta
            starts.append(text.vmaddr + current)
        return starts

    def segment(self, name: str) -> Optional[Segment64]:
        for segment in self.segments:
            if segment.name == name:
                return segment
        return None

    def section(self, segname: str, sectname: str) -> Optional[Section64]:
        for section in self.sections:
            if section.segname == segname and section.sectname == sectname:
                return section
        return None

    def file_to_vm(self, file_offset: int) -> Optional[int]:
        for segment in self.segments:
            start = segment.fileoff
            end = segment.fileoff + segment.filesize
            if start <= file_offset < end:
                return segment.vmaddr + (file_offset - start)
        return None

    def vm_to_file(self, vmaddr: int) -> Optional[int]:
        for segment in self.segments:
            start = segment.vmaddr
            end = segment.vmaddr + segment.vmsize
            if start <= vmaddr < end:
                file_offset = segment.fileoff + (vmaddr - segment.vmaddr)
                if file_offset < segment.fileoff + segment.filesize:
                    return file_offset
        return None

    def image_offset(self, vmaddr: Optional[int]) -> Optional[int]:
        if vmaddr is None:
            return None
        if self.image_offset_base is None:
            text = self.segment("__TEXT")
            base = text.vmaddr if text else 0
        else:
            base = self.image_offset_base
        return vmaddr - base

    def function_for_vm(self, vmaddr: int) -> Optional[int]:
        if not self.function_starts:
            return None
        index = bisect.bisect_right(self.function_starts, vmaddr) - 1
        if index < 0:
            return None
        return self.function_starts[index]

    def exports(self, names: Iterable[str]) -> Dict[str, Dict[str, Any]]:
        wanted = {f"_{name}": name for name in names}
        found: Dict[str, Dict[str, Any]] = {}
        if not self.symtab:
            return found

        symoff, nsyms, stroff, strsize = self.symtab
        str_end = min(stroff + strsize, len(self.data))
        for index in range(nsyms):
            nlist_offset = symoff + index * 16
            if nlist_offset + 16 > len(self.data):
                break
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                "<IBBHQ", self.data, nlist_offset
            )
            if n_strx == 0 or n_strx >= strsize:
                continue
            name_offset = stroff + n_strx
            if name_offset >= str_end:
                continue
            raw_name = self.data[name_offset:str_end].split(b"\x00", 1)[0]
            symbol_name = raw_name.decode("utf-8", "replace")
            public_name = wanted.get(symbol_name)
            if not public_name:
                continue
            found[public_name] = {
                "symbol": symbol_name,
                "n_type": n_type,
                "n_sect": n_sect,
                "n_desc": n_desc,
                "vmaddr": hx(n_value),
                "vmaddr_value": n_value,
                "image_offset": hx(self.image_offset(n_value), 7),
                "image_offset_value": self.image_offset(n_value),
            }
        return found

    def metadata(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "uuid": self.uuid,
            "cryptid": self.cryptid,
            "image_offset_base": hx(self.image_offset_base),
            "segments": [
                {
                    "name": segment.name,
                    "vmaddr": hx(segment.vmaddr),
                    "vmsize": hx(segment.vmsize),
                    "fileoff": hx(segment.fileoff),
                    "filesize": hx(segment.filesize),
                }
                for segment in self.segments
            ],
            "sections": [
                {
                    "segname": section.segname,
                    "sectname": section.sectname,
                    "addr": hx(section.addr),
                    "image_offset": hx(self.image_offset(section.addr)),
                    "size": hx(section.size),
                    "fileoff": hx(section.offset),
                    "flags": hx(section.flags),
                }
                for section in self.sections
            ],
            "function_starts_count": len(self.function_starts),
        }


def find_all(data: bytes, needle: bytes) -> List[int]:
    hits: List[int] = []
    start = 0
    while True:
        index = data.find(needle, start)
        if index < 0:
            return hits
        hits.append(index)
        start = index + 1


def cstr_bounds(data: bytes, offset: int) -> Tuple[int, int]:
    start = data.rfind(b"\x00", 0, offset) + 1
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return start, end


def decode_adrp(insn: int, pc: int) -> Optional[Tuple[int, int]]:
    if (insn & 0x9F000000) != 0x90000000:
        return None
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = sign_extend((immhi << 2) | immlo, 21) << 12
    rd = insn & 0x1F
    return rd, (pc & ~0xFFF) + imm


def decode_adr(insn: int, pc: int) -> Optional[Tuple[int, int]]:
    if (insn & 0x9F000000) != 0x10000000:
        return None
    immlo = (insn >> 29) & 0x3
    immhi = (insn >> 5) & 0x7FFFF
    imm = sign_extend((immhi << 2) | immlo, 21)
    rd = insn & 0x1F
    return rd, pc + imm


def decode_add_imm(insn: int) -> Optional[Tuple[int, int, int]]:
    if (insn & 0x7F000000) != 0x11000000:
        return None
    shift = (insn >> 22) & 0x3
    if shift not in (0, 1):
        return None
    imm = (insn >> 10) & 0xFFF
    if shift == 1:
        imm <<= 12
    rn = (insn >> 5) & 0x1F
    rd = insn & 0x1F
    return rd, rn, imm


def target_labels_for(
    target: int,
    intervals: Sequence[Tuple[int, int, Dict[str, Any], bytes, int, int]],
) -> List[Tuple[Dict[str, Any], bytes, int, int]]:
    matches: List[Tuple[Dict[str, Any], bytes, int, int]] = []
    for start, end, group, anchor, anchor_file_offset, anchor_vmaddr in intervals:
        if start <= target < end:
            matches.append((group, anchor, anchor_vmaddr, anchor_file_offset))
    return matches


def scan_string_xrefs(macho: MachO64) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    intervals: List[Tuple[int, int, Dict[str, Any], bytes, int, int]] = []
    anchor_hits: List[Dict[str, Any]] = []

    for group in ANCHOR_GROUPS:
        for anchor in group["strings"]:
            for file_offset in find_all(macho.data, anchor):
                vmaddr = macho.file_to_vm(file_offset)
                if vmaddr is None:
                    continue
                cstr_start, cstr_end = cstr_bounds(macho.data, file_offset)
                cstr_vmaddr = macho.file_to_vm(cstr_start)
                cstr_end_vmaddr = macho.file_to_vm(cstr_end)
                if cstr_vmaddr is not None and cstr_end_vmaddr is not None:
                    intervals.append(
                        (
                            cstr_vmaddr,
                            cstr_end_vmaddr,
                            group,
                            anchor,
                            file_offset,
                            vmaddr,
                        )
                    )
                anchor_hits.append(
                    {
                        "label": group["label"],
                        "anchor": anchor.decode("utf-8", "replace"),
                        "file_offset": hx(file_offset),
                        "vmaddr": hx(vmaddr),
                        "image_offset": hx(macho.image_offset(vmaddr)),
                    }
                )

    text = macho.section("__TEXT", "__text")
    if not text:
        return [], anchor_hits

    text_offset = text.offset
    text_end = min(text.offset + text.size, len(macho.data))
    candidates: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int, str]] = set()

    for file_offset in range(text_offset, text_end - 4, 4):
        pc = macho.file_to_vm(file_offset)
        if pc is None:
            continue
        insn = struct.unpack_from("<I", macho.data, file_offset)[0]

        adr = decode_adr(insn, pc)
        if adr:
            _, target = adr
            for group, anchor, anchor_vmaddr, anchor_file_offset in target_labels_for(
                target, intervals
            ):
                function_vmaddr = macho.function_for_vm(pc)
                key = (group["label"], function_vmaddr or pc, anchor.decode("latin1"))
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(
                    make_candidate(
                        macho,
                        group,
                        anchor,
                        anchor_vmaddr,
                        anchor_file_offset,
                        pc,
                        function_vmaddr,
                        "ADR",
                    )
                )

        adrp = decode_adrp(insn, pc)
        if not adrp:
            continue
        reg, page = adrp
        for lookahead in range(1, 9):
            add_offset = file_offset + lookahead * 4
            if add_offset + 4 > text_end:
                break
            add_pc = pc + lookahead * 4
            add_insn = struct.unpack_from("<I", macho.data, add_offset)[0]
            add = decode_add_imm(add_insn)
            if not add:
                continue
            rd, rn, imm = add
            if rn != reg or rd != reg:
                continue
            target = page + imm
            for group, anchor, anchor_vmaddr, anchor_file_offset in target_labels_for(
                target, intervals
            ):
                function_vmaddr = macho.function_for_vm(pc)
                key = (group["label"], function_vmaddr or pc, anchor.decode("latin1"))
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(
                    make_candidate(
                        macho,
                        group,
                        anchor,
                        anchor_vmaddr,
                        anchor_file_offset,
                        pc,
                        function_vmaddr,
                        "ADRP+ADD",
                    )
                )

    candidates.sort(
        key=lambda item: (
            item["label"],
            item.get("image_offset_value") or 0,
            item.get("xref_image_offset_value") or 0,
        )
    )
    return candidates, anchor_hits


def make_candidate(
    macho: MachO64,
    group: Dict[str, Any],
    anchor: bytes,
    anchor_vmaddr: int,
    anchor_file_offset: int,
    xref_vmaddr: int,
    function_vmaddr: Optional[int],
    xref_kind: str,
) -> Dict[str, Any]:
    function_offset = macho.image_offset(function_vmaddr)
    xref_offset = macho.image_offset(xref_vmaddr)
    anchor_offset = macho.image_offset(anchor_vmaddr)
    return {
        "image": "main",
        "label": group["label"],
        "confidence": group["confidence"],
        "source": "string_xref",
        "xref_kind": xref_kind,
        "anchor": anchor.decode("utf-8", "replace"),
        "anchor_file_offset": hx(anchor_file_offset),
        "anchor_vmaddr": hx(anchor_vmaddr),
        "anchor_image_offset": hx(anchor_offset),
        "anchor_image_offset_value": anchor_offset,
        "xref_vmaddr": hx(xref_vmaddr),
        "xref_image_offset": hx(xref_offset),
        "xref_image_offset_value": xref_offset,
        "function_vmaddr": hx(function_vmaddr),
        "image_offset": hx(function_offset, 7) if function_offset is not None else None,
        "image_offset_value": function_offset,
    }


def read_ipa_member(zf: zipfile.ZipFile, preferred: str) -> Tuple[str, bytes]:
    try:
        return preferred, zf.read(preferred)
    except KeyError:
        suffix = "/" + preferred.rsplit("/", 1)[-1]
        matches = [name for name in zf.namelist() if name.endswith(suffix)]
        if len(matches) == 1:
            return matches[0], zf.read(matches[0])
        raise


def write_extract(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    ipa_path = Path(args.ipa).expanduser()
    if not ipa_path.exists():
        raise FileNotFoundError(str(ipa_path))

    with zipfile.ZipFile(ipa_path, "r") as zf:
        main_name, main_data = read_ipa_member(zf, MAIN_EXECUTABLE)
        try:
            eos_name, eos_data = read_ipa_member(zf, EOSSDK)
        except KeyError:
            eos_name, eos_data = EOSSDK, b""

    extract_dir: Optional[Path] = None
    if not args.no_extract:
        extract_dir = Path(args.extract_dir).expanduser()
        write_extract(extract_dir / Path(main_name).name, main_data)
        if eos_data:
            write_extract(extract_dir / "EOSSDK", eos_data)

    main = MachO64(main_name, main_data, MAIN_IMAGE_OFFSET_BASE)
    candidates, anchor_hits = scan_string_xrefs(main)

    report: Dict[str, Any] = {
        "schema": "fortnite-ios-offset-candidates-v1",
        "input_ipa": str(ipa_path),
        "main_executable": main.metadata(),
        "anchor_hits": anchor_hits,
        "candidates": candidates,
        "unresolved_labels": unresolved_labels(candidates),
        "notes": [
            "Main executable image_offset values are vmaddr - 0x100000000.",
            "Runtime main address is _dyld_get_image_header(0) + image_offset.",
            "String-xref labels are candidates and must be runtime validated.",
        ],
    }
    if extract_dir:
        report["extract_dir"] = str(extract_dir)

    if eos_data:
        eos = MachO64(eos_name, eos_data, 0)
        report["eossdk"] = eos.metadata()
        report["eossdk"]["exports"] = eos.exports(EOS_EXPORTS)
    else:
        report["eossdk"] = {
            "path": eos_name,
            "error": "EOSSDK member not found in IPA",
            "exports": {},
        }

    return report


def unresolved_labels(candidates: Sequence[Dict[str, Any]]) -> List[str]:
    found = {candidate["label"] for candidate in candidates}
    return [
        group["label"]
        for group in ANCHOR_GROUPS
        if group["label"] not in found
    ]


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan Fortnite iOS IPA for static Mach-O offset candidates."
    )
    parser.add_argument("ipa", help="Path to the Fortnite IPA")
    parser.add_argument(
        "-o",
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Output JSON path (default: {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--extract-dir",
        default=str(DEFAULT_EXTRACT_DIR),
        help=f"Directory for extracted Mach-O files (default: {DEFAULT_EXTRACT_DIR})",
    )
    parser.add_argument(
        "--no-extract",
        action="store_true",
        help="Do not write extracted Mach-O files to disk",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)
    report = build_report(args)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"wrote {output}")
    print(f"main uuid: {report['main_executable'].get('uuid')}")
    print(f"main cryptid: {report['main_executable'].get('cryptid')}")
    print(f"candidates: {len(report['candidates'])}")
    if report.get("unresolved_labels"):
        print("unresolved labels: " + ", ".join(report["unresolved_labels"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
