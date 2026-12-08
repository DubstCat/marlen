#!/usr/bin/env python3
"""Statically decode Inno Setup 6.4.x loader metadata without executing the installer."""
from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import mmap
from pathlib import Path
import struct
from typing import Any
import zlib

OFFSET_TABLE_ID = b"rDlPtS" + bytes.fromhex("cde6d77b0b2a")
OFFSET_TABLE = struct.Struct("<12s8I")
BLOCK_HEADER = struct.Struct("<IB")
CHUNK_SIZE = 4096
MAX_BLOCK_STORED_SIZE = 512 * 1024 * 1024
MAX_BLOCK_OUTPUT_SIZE = 512 * 1024 * 1024
MAX_STRING_SIZE = 64 * 1024 * 1024
MAX_ENTRY_COUNT = 1_000_000

HEADER_STRINGS = (
    "AppName", "AppVerName", "AppId", "AppCopyright", "AppPublisher",
    "AppPublisherURL", "AppSupportPhone", "AppSupportURL", "AppUpdatesURL",
    "AppVersion", "DefaultDirName", "DefaultGroupName", "BaseFilename",
    "UninstallFilesDir", "UninstallDisplayName", "UninstallDisplayIcon",
    "AppMutex", "DefaultUserInfoName", "DefaultUserInfoOrg",
    "DefaultUserInfoSerial", "AppReadmeFile", "AppContact", "AppComments",
    "AppModifyPath", "CreateUninstallRegKey", "Uninstallable",
    "CloseApplicationsFilter", "SetupMutex", "ChangesEnvironment",
    "ChangesAssociations", "ArchitecturesAllowed",
    "ArchitecturesInstallIn64BitMode", "CloseApplicationsFilterExcludes",
)
HEADER_ANSI_STRINGS = ("LicenseText", "InfoBeforeText", "InfoAfterText", "CompiledCodeText")
COUNT_NAMES = (
    "languages", "custom_messages", "permissions", "types", "components", "tasks",
    "dirs", "files", "file_locations", "icons", "ini", "registry", "install_delete",
    "uninstall_delete", "run", "uninstall_run",
)
COMPRESSION_METHODS = ("stored", "zip", "bzip", "lzma", "lzma2")
HEADER_OPTIONS = (
    "DisableStartupPrompt", "CreateAppDir", "AllowNoIcons", "AlwaysRestart",
    "AlwaysUsePersonalGroup", "EnableDirDoesntExistWarning", "Password",
    "AllowRootDirectory", "DisableFinishedPage", "UsePreviousAppDir", "UsePreviousGroup",
    "UpdateUninstallLogAppName", "UsePreviousSetupType", "DisableReadyMemo",
    "AlwaysShowComponentsList", "FlatComponentsList", "ShowComponentSizes",
    "UsePreviousTasks", "DisableReadyPage", "AlwaysShowDirOnReadyPage",
    "AlwaysShowGroupOnReadyPage", "AllowUNCPath", "UserInfoPage", "UsePreviousUserInfo",
    "UninstallRestartComputer", "RestartIfNeededByRun", "ShowTasksTreeLines",
    "AllowCancelDuringInstall", "WizardImageStretch", "AppendDefaultDirName",
    "AppendDefaultGroupName", "EncryptionUsed", "SetupLogging", "SignedUninstaller",
    "UsePreviousLanguage", "DisableWelcomePage", "CloseApplications", "RestartApplications",
    "AllowNetworkDrive", "ForceCloseApplications", "AppNameHasConsts", "UsePreviousPrivileges",
    "WizardResizable", "UninstallLogging",
)
FILE_OPTIONS = (
    "ConfirmOverwrite", "UninsNeverUninstall", "RestartReplace", "DeleteAfterInstall",
    "RegisterServer", "RegisterTypeLib", "SharedFile", "CompareTimeStamp", "FontIsntTrueType",
    "SkipIfSourceDoesntExist", "OverwriteReadOnly", "OverwriteSameVersion", "CustomDestName",
    "OnlyIfDestFileExists", "NoRegError", "UninsRestartDelete", "OnlyIfDoesntExist",
    "IgnoreVersion", "PromptIfOlder", "DontCopy", "UninsRemoveReadOnly", "RecurseSubDirsExternal",
    "ReplaceSameVersionIfContentsDiffer", "DontVerifyChecksum", "UninsNoSharedFilePrompt",
    "CreateAllSubDirs", "32Bit", "64Bit", "ExternalSizePreset", "SetNTFSCompression",
    "UnsetNTFSCompression", "GacInstall",
)
LOCATION_FLAGS = ("VersionInfoValid", "TimeStampInUTC", "CallInstructionOptimized", "ChunkEncrypted", "ChunkCompressed")
RUN_OPTIONS = (
    "ShellExec", "SkipIfDoesntExist", "PostInstall", "Unchecked", "SkipIfSilent",
    "SkipIfNotSilent", "HideWizard", "Run32Bit", "Run64Bit", "RunAsOriginalUser",
    "DontLogParameters", "LogOutput",
)
RUN_STRINGS = (
    "Name", "Parameters", "WorkingDir", "RunOnceId", "StatusMsg", "Verb", "Description",
    "Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall",
)
FILE_STRINGS = (
    "SourceFilename", "DestName", "InstallFontName", "StrongAssemblyName", "Components",
    "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall",
)
ICON_STRINGS = (
    "IconName", "Filename", "Parameters", "WorkingDir", "IconFilename", "Comment", "Components",
    "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall", "AppUserModelID",
)


def set_names(raw: bytes, names: tuple[str, ...]) -> list[str]:
    value = int.from_bytes(raw, "little")
    return [name for index, name in enumerate(names) if value & (1 << index)]


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise ValueError(f"metadata truncated at {self.pos}, requested {size} bytes")
        result = self.data[self.pos:self.pos + size]
        self.pos += size
        return result

    def scalar(self, fmt: str) -> Any:
        return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]

    def string(self, wide: bool = True) -> str:
        size = self.scalar("<i")
        if size < 0 or size > MAX_STRING_SIZE or (wide and size % 2):
            raise ValueError(f"invalid Inno string length {size} at {self.pos - 4}")
        raw = self.take(size)
        return raw.decode("utf-16le" if wide else "cp1252", errors="replace")

    def binary_string(self) -> bytes:
        size = self.scalar("<i")
        if size < 0 or size > MAX_STRING_SIZE:
            raise ValueError(f"invalid Inno binary string length {size} at {self.pos - 4}")
        return self.take(size)

    def strings(self, names: tuple[str, ...]) -> dict[str, str]:
        return {name: self.string() for name in names}

    def version_data(self) -> dict[str, int]:
        win, nt, service_pack = struct.unpack("<IIH", self.take(10))
        return {"windows": win, "nt": nt, "service_pack": service_pack}


def find_offset_table(source_path: Path) -> dict[str, Any]:
    with source_path.open("rb") as handle:
        mapping = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            offset = mapping.find(OFFSET_TABLE_ID)
            if offset < 0:
                raise ValueError("Inno Setup loader offset table was not found")
            raw = mapping[offset:offset + OFFSET_TABLE.size]
        finally:
            mapping.close()
    values = OFFSET_TABLE.unpack(raw)
    result = {
        "offset": offset,
        "version": values[1],
        "total_size": values[2],
        "offset_exe": values[3],
        "uncompressed_size_exe": values[4],
        "crc_exe": f"{values[5]:08x}",
        "offset0": values[6],
        "offset1": values[7],
        "table_crc": f"{values[8]:08x}",
        "crc_matches": zlib.crc32(raw[:40]) & 0xFFFFFFFF == values[8],
    }
    if not result["crc_matches"]:
        raise ValueError("Inno Setup loader offset table CRC mismatch")
    return result


def read_compressed_block(source, offset: int) -> tuple[bytes, dict[str, Any]]:
    source.seek(offset)
    stored_crc_raw = source.read(4)
    header_raw = source.read(BLOCK_HEADER.size)
    if len(stored_crc_raw) != 4 or len(header_raw) != BLOCK_HEADER.size:
        raise ValueError("truncated Inno compressed block header")
    stored_size, compressed = BLOCK_HEADER.unpack(header_raw)
    stored_crc = struct.unpack("<I", stored_crc_raw)[0]
    if stored_crc != zlib.crc32(header_raw) & 0xFFFFFFFF:
        raise ValueError("Inno compressed block header CRC mismatch")
    if stored_size > MAX_BLOCK_STORED_SIZE:
        raise ValueError("Inno compressed block exceeds input limit")
    stored = source.read(stored_size)
    if len(stored) != stored_size:
        raise ValueError("truncated Inno compressed block body")
    chunks: list[bytes] = []
    chunk_results: list[dict[str, Any]] = []
    pos = 0
    while pos < len(stored):
        if len(stored) - pos < 5:
            raise ValueError("truncated Inno chunk CRC")
        expected = struct.unpack_from("<I", stored, pos)[0]
        size = min(CHUNK_SIZE, len(stored) - pos - 4)
        chunk = stored[pos + 4:pos + 4 + size]
        actual = zlib.crc32(chunk) & 0xFFFFFFFF
        chunk_results.append({"stored_offset": offset + 9 + pos, "size": size, "crc_matches": actual == expected})
        if actual != expected:
            raise ValueError(f"Inno chunk CRC mismatch at chunk {len(chunks)}")
        chunks.append(chunk)
        pos += 4 + size
    clean = b"".join(chunks)
    info: dict[str, Any] = {
        "offset": offset,
        "stored_size": stored_size,
        "compressed": bool(compressed),
        "chunk_count": len(chunks),
        "chunks_crc_match": True,
        "data_end_offset": offset + 9 + stored_size,
    }
    if not compressed:
        return clean, info
    if len(clean) < 6:
        raise ValueError("truncated Inno LZMA properties")
    props = clean[:5]
    value = props[0]
    lc = value % 9
    value //= 9
    lp = value % 5
    pb = value // 5
    dictionary_size = struct.unpack("<I", props[1:])[0]
    if dictionary_size > 64 * 1024 * 1024:
        raise ValueError("Inno LZMA dictionary exceeds limit")
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": dictionary_size, "lc": lc, "lp": lp, "pb": pb}]
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=filters)
    output = decoder.decompress(clean[5:], max_length=MAX_BLOCK_OUTPUT_SIZE + 1)
    if len(output) > MAX_BLOCK_OUTPUT_SIZE:
        raise ValueError("Inno decompressed block exceeds output limit")
    if not decoder.eof or decoder.unused_data:
        raise ValueError("Inno LZMA stream did not finish exactly")
    info.update({"properties_hex": props.hex(), "dictionary_size": dictionary_size, "lc": lc, "lp": lp, "pb": pb, "uncompressed_size": len(output)})
    return output, info


def parse_metadata(data: bytes) -> tuple[dict[str, Any], bytes, dict[str, list[bytes]]]:
    reader = Reader(data)
    header: dict[str, Any] = reader.strings(HEADER_STRINGS)
    for name in HEADER_ANSI_STRINGS[:3]:
        header[name] = reader.string(wide=False)
    compiled_code = reader.binary_string()
    counts = dict(zip(COUNT_NAMES, struct.unpack("<16i", reader.take(64))))
    for name, count in counts.items():
        if count < 0 or count > MAX_ENTRY_COUNT:
            raise ValueError(f"invalid Inno {name} count {count}")
    header["counts"] = counts
    header["min_version"] = reader.version_data()
    header["only_below_version"] = reader.version_data()
    header["wizard_style"] = ("classic", "modern")[reader.scalar("<B")]
    header["wizard_size_percent"] = struct.unpack("<ii", reader.take(8))
    header["wizard_image_alpha_format"] = reader.scalar("<B")
    header["password_test"] = reader.scalar("<i")
    header["encryption_kdf_salt_hex"] = reader.take(16).hex()
    header["encryption_kdf_iterations"] = reader.scalar("<i")
    nonce = reader.take(24)
    header["encryption_base_nonce_hex"] = nonce.hex()
    header["extra_disk_space_required"] = reader.scalar("<q")
    header["slices_per_disk"] = reader.scalar("<i")
    header["uninstall_log_mode"] = reader.scalar("<B")
    header["dir_exists_warning"] = reader.scalar("<B")
    header["privileges_required"] = ("none", "power_user", "admin", "lowest")[reader.scalar("<B")]
    header["privileges_required_overrides_allowed"] = set_names(reader.take(1), ("command_line", "dialog"))
    header["show_language_dialog"] = reader.scalar("<B")
    header["language_detection_method"] = reader.scalar("<B")
    method = reader.scalar("<B")
    if method >= len(COMPRESSION_METHODS):
        raise ValueError(f"unknown Inno compression method {method}")
    header["compression_method"] = COMPRESSION_METHODS[method]
    header["disable_dir_page"], header["disable_program_group_page"] = struct.unpack("<BB", reader.take(2))
    header["uninstall_display_size"] = reader.scalar("<q")
    header["options"] = set_names(reader.take(6), HEADER_OPTIONS)

    languages = []
    for _ in range(counts["languages"]):
        item = reader.strings(("Name", "LanguageName", "DialogFontName", "TitleFontName", "WelcomeFontName", "CopyrightFontName"))
        blobs = [reader.binary_string() for _ in range(4)]
        item["data_sizes"] = [len(blob) for blob in blobs]
        item["language_id"] = reader.scalar("<I")
        item["font_sizes"] = struct.unpack("<iiii", reader.take(16))
        item["right_to_left"] = bool(reader.scalar("<B"))
        languages.append(item)
    custom_messages = []
    for _ in range(counts["custom_messages"]):
        item = reader.strings(("Name", "Value"))
        item["language_index"] = reader.scalar("<i")
        custom_messages.append(item)
    permissions = []
    for _ in range(counts["permissions"]):
        permissions.append({"permissions_hex": reader.binary_string().hex()})
    # These entry kinds are zero in the current target. Their layouts are kept explicit for validation.
    types = []
    for _ in range(counts["types"]):
        item = reader.strings(("Name", "Description", "Languages", "Check"))
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["options_raw"] = reader.take(1).hex()
        item["type"] = reader.scalar("<B")
        item["size"] = reader.scalar("<q")
        types.append(item)
    components = []
    for _ in range(counts["components"]):
        item = reader.strings(("Name", "Description", "Types", "Languages", "Check"))
        item["extra_disk_space_required"] = reader.scalar("<q")
        item["level"] = reader.scalar("<i")
        item["used"] = bool(reader.scalar("<B"))
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["options_raw"] = reader.take(1).hex()
        item["size"] = reader.scalar("<q")
        components.append(item)
    tasks = []
    for _ in range(counts["tasks"]):
        item = reader.strings(("Name", "Description", "GroupDescription", "Components", "Languages", "Check"))
        item["level"] = reader.scalar("<i")
        item["used"] = bool(reader.scalar("<B"))
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["options_raw"] = reader.take(1).hex()
        tasks.append(item)
    dirs = []
    for _ in range(counts["dirs"]):
        item = reader.strings(("DirName", "Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall"))
        item["attributes"] = reader.scalar("<i")
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["permissions_entry"] = reader.scalar("<h")
        item["options_raw"] = reader.take(1).hex()
        dirs.append(item)
    files = []
    for _ in range(counts["files"]):
        item = reader.strings(FILE_STRINGS)
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["location_entry"] = reader.scalar("<i")
        item["attributes"] = reader.scalar("<i")
        item["external_size"] = reader.scalar("<q")
        item["permissions_entry"] = reader.scalar("<h")
        item["options"] = set_names(reader.take(4), FILE_OPTIONS)
        item["file_type"] = ("user_file", "uninstall_exe")[reader.scalar("<B")]
        files.append(item)
    icons = []
    for _ in range(counts["icons"]):
        item = reader.strings(ICON_STRINGS)
        item["toast_activator_clsid_hex"] = reader.take(16).hex()
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["icon_index"], item["show_cmd"] = struct.unpack("<ii", reader.take(8))
        item["close_on_exit"] = reader.scalar("<B")
        item["hot_key"] = reader.scalar("<H")
        item["options_raw"] = reader.take(1).hex()
        icons.append(item)
    ini = []
    for _ in range(counts["ini"]):
        item = reader.strings(("Filename", "Section", "Entry", "Value", "Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall"))
        item["min_version"] = reader.version_data()
        item["only_below_version"] = reader.version_data()
        item["options_raw"] = reader.take(1).hex()
        ini.append(item)
    registry = []
    for _ in range(counts["registry"]):
        item = reader.strings(("Subkey", "ValueName", "ValueData", "Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall"))
        item["root_key"] = reader.scalar("<I")
        item["permissions_entry"] = reader.scalar("<h")
        item["type"] = reader.scalar("<B")
        item["options"] = set_names(reader.take(2), ("CreateValueIfDoesntExist", "UninsDeleteValue", "UninsClearValue", "UninsDeleteEntireKey", "UninsDeleteEntireKeyIfEmpty", "PreserveStringType", "DeleteKey", "DeleteValue", "NoError", "DontCreateKey", "32Bit", "64Bit"))
        registry.append(item)
    deletes: dict[str, list[dict[str, Any]]] = {}
    for key in ("install_delete", "uninstall_delete"):
        entries = []
        for _ in range(counts[key]):
            item = reader.strings(("Name", "Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall"))
            item["min_version"] = reader.version_data()
            item["only_below_version"] = reader.version_data()
            item["delete_type"] = reader.scalar("<B")
            entries.append(item)
        deletes[key] = entries
    runs: dict[str, list[dict[str, Any]]] = {}
    for key in ("run", "uninstall_run"):
        entries = []
        for _ in range(counts[key]):
            item = reader.strings(RUN_STRINGS)
            item["min_version"] = reader.version_data()
            item["only_below_version"] = reader.version_data()
            item["show_cmd"] = reader.scalar("<i")
            item["wait"] = ("until_terminated", "no_wait", "until_idle")[reader.scalar("<B")]
            item["options"] = set_names(reader.take(2), RUN_OPTIONS)
            entries.append(item)
        runs[key] = entries
    image_blobs: dict[str, list[bytes]] = {}
    images: dict[str, list[dict[str, Any]]] = {}
    for key in ("wizard_images", "wizard_small_images"):
        count = reader.scalar("<I")
        if count > 1000:
            raise ValueError(f"unreasonable Inno {key} count {count}")
        blobs = [reader.binary_string() for _ in range(count)]
        image_blobs[key] = blobs
        images[key] = [
            {"size": len(blob), "sha256": hashlib.sha256(blob).hexdigest(), "magic_hex": blob[:16].hex()}
            for blob in blobs
        ]
    if reader.pos != len(data):
        raise ValueError(f"Inno primary metadata layout mismatch: consumed {reader.pos} of {len(data)} bytes")
    return {
        "header": header,
        "languages": languages,
        "custom_messages": custom_messages,
        "permissions": permissions,
        "types": types,
        "components": components,
        "tasks": tasks,
        "dirs": dirs,
        "files": files,
        "icons": icons,
        "ini": ini,
        "registry": registry,
        **deletes,
        **runs,
        **images,
        "compiled_code": {
            "size": len(compiled_code),
            "sha256": hashlib.sha256(compiled_code).hexdigest(),
            "format": "IFPS" if compiled_code.startswith(b"IFPS") else "unknown",
        },
        "metadata_bytes_consumed": reader.pos,
    }, compiled_code, image_blobs


def parse_file_locations(data: bytes, count: int) -> list[dict[str, Any]]:
    reader = Reader(data)
    locations = []
    for _ in range(count):
        item: dict[str, Any] = {}
        item["first_slice"], item["last_slice"], item["start_offset"] = struct.unpack("<iii", reader.take(12))
        item["chunk_suboffset"], item["original_size"], item["chunk_compressed_size"] = struct.unpack("<qqq", reader.take(24))
        item["sha256"] = reader.take(32).hex()
        item["source_timestamp_hex"] = reader.take(8).hex()
        item["file_version_ms"], item["file_version_ls"] = struct.unpack("<II", reader.take(8))
        item["flags"] = set_names(reader.take(1), LOCATION_FLAGS)
        locations.append(item)
    if reader.pos != len(data):
        raise ValueError(f"Inno file-location metadata layout mismatch: consumed {reader.pos} of {len(data)} bytes")
    return locations


def transform_call_instructions(raw: bytes, addr_offset: int) -> bytes:
    """Invert Inno's version-3 x86/x64 CALL/JMP filter for one 64-KiB block."""
    data = bytearray(raw)
    if len(data) < 5:
        return bytes(data)
    size = len(data) - 4
    index = 0
    while index < size:
        if data[index] in (0xE8, 0xE9):
            index += 1
            if data[index + 3] in (0x00, 0xFF):
                addr = (addr_offset + index + 4) & 0xFFFFFF
                rel = data[index] | (data[index + 1] << 8) | (data[index + 2] << 16)
                rel = (rel - addr) & 0xFFFFFFFF
                if rel & 0x800000:
                    data[index + 3] = (~data[index + 3]) & 0xFF
                data[index] = rel & 0xFF
                data[index + 1] = (rel >> 8) & 0xFF
                data[index + 2] = (rel >> 16) & 0xFF
            index += 4
        else:
            index += 1
    return bytes(data)


class PayloadWriter:
    def __init__(self, path: Path, file_entry: dict[str, Any], location: dict[str, Any]):
        self.path = path
        self.file_entry = file_entry
        self.location = location
        self.size = location["original_size"]
        self.filtered = "CallInstructionOptimized" in location["flags"]
        self.target = path.open("xb")
        self.pending = bytearray()
        self.addr_offset = 0
        self.sha256 = hashlib.sha256()
        self.total = 0

    def write(self, data: bytes) -> None:
        if self.total + len(data) > self.size:
            raise ValueError(f"payload exceeds declared size for {self.path.name}")
        self.pending.extend(data)
        while len(self.pending) >= 65536:
            block = bytes(self.pending[:65536])
            del self.pending[:65536]
            self._emit(block)

    def _emit(self, block: bytes) -> None:
        if self.filtered:
            block = transform_call_instructions(block, self.addr_offset)
        self.addr_offset = (self.addr_offset + len(block)) & 0xFFFFFFFF
        self.target.write(block)
        self.sha256.update(block)
        self.total += len(block)

    def finish(self) -> dict[str, Any]:
        if self.pending:
            block = bytes(self.pending)
            self.pending.clear()
            self._emit(block)
        self.target.close()
        if self.total != self.size:
            raise ValueError(f"payload size mismatch for {self.path.name}: {self.total} != {self.size}")
        digest = self.sha256.hexdigest()
        matches = digest == self.location["sha256"]
        if not matches:
            raise ValueError(f"payload SHA-256 mismatch for {self.path.name}")
        self.path.chmod(0o444)
        with self.path.open("rb") as handle:
            magic = handle.read(32)
        return {
            "index": self.file_entry["location_entry"],
            "destination": self.file_entry["DestName"],
            "path": str(self.path),
            "size": self.total,
            "sha256": digest,
            "sha256_matches_metadata": matches,
            "call_instruction_filter_inverted": self.filtered,
            "magic_hex": magic.hex(),
        }

    def abort(self) -> None:
        if not self.target.closed:
            self.target.close()


def extract_payloads(source_path: Path, metadata: dict[str, Any], output_dir: Path) -> list[dict[str, Any]]:
    """Extract the current single-slice, unencrypted solid LZMA2 chunk as bounded data files."""
    files = metadata["files"]
    locations = metadata["file_locations"]
    if not files or len(files) != len(locations):
        raise ValueError("file and file-location counts differ")
    if metadata["header"]["compression_method"] != "lzma2":
        raise ValueError("payload extractor currently requires Inno LZMA2")
    if "EncryptionUsed" in metadata["header"]["options"]:
        raise ValueError("encrypted Inno payload requires a separately verified key")
    for location in locations:
        if "ChunkEncrypted" in location["flags"]:
            raise ValueError("encrypted Inno chunk requires a separately verified key")
        if location["first_slice"] != 0 or location["last_slice"] != 0 or location["start_offset"] != 0:
            raise ValueError("payload extractor currently supports one embedded slice at offset zero")
    ordered = sorted(files, key=lambda item: locations[item["location_entry"]]["chunk_suboffset"])
    expected_uncompressed = locations[ordered[-1]["location_entry"]]["chunk_suboffset"] + locations[ordered[-1]["location_entry"]]["original_size"]
    compressed_size = locations[ordered[0]["location_entry"]]["chunk_compressed_size"]
    if any(locations[item["location_entry"]]["chunk_compressed_size"] != compressed_size for item in ordered):
        raise ValueError("payload files do not share one solid chunk")
    if expected_uncompressed > MAX_BLOCK_OUTPUT_SIZE:
        raise ValueError("solid Inno chunk exceeds output limit")
    output_dir.mkdir(parents=True, exist_ok=True)
    writers: list[PayloadWriter] = []
    try:
        for file_entry in ordered:
            location = locations[file_entry["location_entry"]]
            path = output_dir / f"payload-{file_entry['location_entry']:03d}.bin"
            writers.append(PayloadWriter(path, file_entry, location))
        writer_index = 0
        produced_total = 0
        with source_path.open("rb") as source:
            source.seek(metadata["offset_table"]["offset1"] + locations[0]["start_offset"])
            if source.read(4) != b"zlb\x1a":
                raise ValueError("invalid Inno compressed chunk ID")
            prop_raw = source.read(1)
            if len(prop_raw) != 1 or prop_raw[0] >= 40:
                raise ValueError("invalid Inno LZMA2 dictionary property")
            prop = prop_raw[0]
            dictionary_size = (2 | (prop & 1)) << (prop // 2 + 11)
            if dictionary_size > 1024 * 1024 * 1024:
                raise ValueError("Inno LZMA2 dictionary exceeds limit")
            decoder = lzma.LZMADecompressor(
                format=lzma.FORMAT_RAW,
                filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dictionary_size}],
            )
            compressed_left = compressed_size - 1
            if compressed_left < 0:
                raise ValueError("invalid Inno compressed chunk size")

            def route(produced: bytes) -> None:
                nonlocal writer_index, produced_total
                produced_total += len(produced)
                if produced_total > expected_uncompressed:
                    raise ValueError("Inno solid chunk produced more data than declared")
                view = memoryview(produced)
                while view:
                    if writer_index >= len(writers):
                        raise ValueError("Inno solid chunk has trailing undeclared output")
                    writer = writers[writer_index]
                    remaining = writer.size - writer.total - len(writer.pending)
                    count = min(len(view), remaining)
                    writer.write(view[:count].tobytes())
                    view = view[count:]
                    if writer.total + len(writer.pending) == writer.size:
                        writer_index += 1

            while compressed_left:
                chunk = source.read(min(1024 * 1024, compressed_left))
                if not chunk:
                    raise ValueError("truncated Inno solid LZMA2 chunk")
                compressed_left -= len(chunk)
                pending = chunk
                while True:
                    produced = decoder.decompress(pending, max_length=1024 * 1024)
                    route(produced)
                    pending = b""
                    if decoder.eof:
                        if decoder.unused_data:
                            raise ValueError("unexpected data after Inno LZMA2 end marker")
                        break
                    if decoder.needs_input:
                        break
                    if not produced:
                        raise ValueError("Inno LZMA2 decoder made no progress")
                if decoder.eof:
                    if compressed_left:
                        raise ValueError("Inno LZMA2 stream ended before declared compressed size")
                    break
        if not decoder.eof:
            raise ValueError("Inno solid LZMA2 chunk has no end marker")
        if produced_total != expected_uncompressed or writer_index != len(writers):
            raise ValueError("Inno solid chunk output does not match file map")
        results = [writer.finish() for writer in writers]
        results.sort(key=lambda item: item["index"])
        for item in results:
            item["chunk_compression"] = "lzma2"
            item["chunk_dictionary_size"] = dictionary_size
            item["chunk_compressed_size"] = compressed_size
            item["chunk_uncompressed_size"] = expected_uncompressed
            item["chunk_encrypted"] = False
        return results
    except Exception:
        for writer in writers:
            writer.abort()
            writer.path.unlink(missing_ok=True)
        raise


def decode_source(source_path: Path) -> tuple[dict[str, Any], bytes, bytes, dict[str, list[bytes]]]:
    table = find_offset_table(source_path)
    with source_path.open("rb") as source:
        source.seek(table["offset0"])
        setup_id = source.read(64).rstrip(b"\0").decode("ascii", errors="replace")
        block, block_info = read_compressed_block(source, table["offset0"] + 64)
        location_block, location_block_info = read_compressed_block(source, block_info["data_end_offset"])
    metadata, compiled_code, image_blobs = parse_metadata(block)
    metadata["file_locations"] = parse_file_locations(location_block, metadata["header"]["counts"]["file_locations"])
    metadata["file_location_block"] = location_block_info
    metadata["setup_id"] = setup_id
    metadata["offset_table"] = table
    metadata["metadata_block"] = block_info
    metadata["source_sha256"] = hashlib.sha256(source_path.read_bytes()).hexdigest()
    metadata["execution"] = False
    return metadata, compiled_code, block, image_blobs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--extract-payloads", action="store_true", help="Extract and verify unencrypted LZMA2 file payloads as read-only data")
    args = parser.parse_args()
    source = args.source.resolve()
    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    try:
        metadata, compiled_code, raw_metadata, image_blobs = decode_source(source)
        (output_dir / "compiled-code.ifps").write_bytes(compiled_code)
        (output_dir / "setup-metadata.bin").write_bytes(raw_metadata)
        for key, blobs in image_blobs.items():
            image_dir = output_dir / key
            image_dir.mkdir(exist_ok=True)
            for index, blob in enumerate(blobs):
                suffix = ".bmp" if blob.startswith(b"BM") else ".png" if blob.startswith(b"\x89PNG\r\n\x1a\n") else ".bin"
                (image_dir / f"image-{index:03d}{suffix}").write_bytes(blob)
            for index, item in enumerate(metadata[key]):
                suffix = ".bmp" if item["magic_hex"].startswith("424d") else ".png" if item["magic_hex"].startswith("89504e470d0a1a0a") else ".bin"
                item["path"] = str(image_dir / f"image-{index:03d}{suffix}")
        metadata["compiled_code"]["path"] = str(output_dir / "compiled-code.ifps")
        metadata["raw_metadata_path"] = str(output_dir / "setup-metadata.bin")
        if args.extract_payloads:
            metadata["payloads"] = extract_payloads(source, metadata, output_dir / "payloads")
        (output_dir / "inno-metadata.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2), encoding="utf-8")
        result = {"status": "completed", "output_dir": str(output_dir), "metadata": metadata}
    except Exception as exc:
        result = {"status": "failed", "error": f"{type(exc).__name__}: {exc}", "execution": False}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
