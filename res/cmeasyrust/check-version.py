#!/usr/bin/env python3
"""CMEasyRust: checks of the CM product version (owner 2026-12-13).

res/cmeasyrust/version.txt is the single source of the version CMEasyRust is
distributed under; src/cm_bridge/product_version.rs describes it. This script
is the release check of it, the same in both CI workflows:

    python3 res/cmeasyrust/check-version.py
        version.txt is a canonical CM version (upstream version, then 1000 +
        the CM revision) of the upstream release of Cargo.toml and
        flutter/pubspec.yaml

    python3 res/cmeasyrust/check-version.py --branch Ver1_4_9__006
        and it is the version of that release branch: 1.4.9.1006

    python3 res/cmeasyrust/check-version.py --variant flutter --exe Release/CMEasyRust.exe
    python3 res/cmeasyrust/check-version.py --variant sciter --exe Release/CMEasyRust.exe
        and the version resource of the executable, read from the PE file
        itself, carries
          - the CM version as its file version, as numbers (FILEVERSION) and
            as text (FileVersion);
          - the upstream version as its product version, which is not the CM
            version: the Flutter build name and number (1.4.9.67, "1.4.9+67")
            in the Flutter runner, the Cargo package version (1.4.9.0,
            "1.4.9") in the Sciter executable;
          - Comments that name the upstream release and its Flutter build.
        Both builds are distributed as CMEasyRust.exe, so the variant has to
        be told.

It reads only and needs the standard library only. Any failure ends with
exit code 1 and one "ERROR:" line per finding.

The grammar of version.txt is the one of product_version.rs and
product_version.cmake: four decimal parts 0..65535 without leading zeros,
joined by dots, with at most one LF or CRLF at the end and nothing else; the
fourth part is above 1000. The upstream release is the one top-level line
"version: X.Y.Z+N" of flutter/pubspec.yaml, read as product_version.rs reads
it.
"""

import argparse
import os
import re
import struct
import sys

PART_MAX = 65535
REVISION_OFFSET = 1000
VARIANTS = ("flutter", "sciter")
RT_VERSION = 16
FIXED_SIGNATURE = 0xFEEF04BD
FIXED_SIZE = 52


class Failure(Exception):
    """A finding that fails the check."""


def shown(text):
    """Text for a console of any code page."""
    return text.encode("ascii", "backslashreplace").decode("ascii")


# --- version.txt and the upstream version -----------------------------------


def parse_version(data):
    """(text, parts) of the bytes of a version file."""
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]
    if not re.fullmatch(rb"[0-9]+(?:\.[0-9]+)*", data):
        raise Failure("only digits and dots make a version: %r" % data)
    fields = data.split(b".")
    if len(fields) != 4:
        raise Failure("%r does not have four parts" % data)
    parts = []
    for field in fields:
        if len(field) > 1 and field.startswith(b"0"):
            raise Failure("%r has a part with a leading zero" % data)
        if len(field) > 5 or int(field) > PART_MAX:
            raise Failure("%r has a part above %d" % (data, PART_MAX))
        parts.append(int(field))
    return data.decode("ascii"), tuple(parts)


def read_version(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        raise Failure("%s: %s" % (path, error.strerror or error))
    try:
        return parse_version(data)
    except Failure as failure:
        raise Failure("%s: %s" % (path, failure))


def cargo_package_version(path):
    """The version of [package] in Cargo.toml."""
    section = None
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                header = re.fullmatch(r"\[{1,2}\s*([^\[\]]+?)\s*\]{1,2}\s*(?:#.*)?", line)
                if header:
                    section = header.group(1)
                    continue
                if section == "package":
                    found = re.fullmatch(r'version\s*=\s*"([^"]*)"\s*(?:#.*)?', line)
                    if found:
                        return found.group(1)
    except OSError as error:
        raise Failure("%s: %s" % (path, error.strerror or error))
    except UnicodeDecodeError:
        raise Failure("%s: not UTF-8" % path)
    raise Failure("%s: no version in [package]" % path)


def parse_upstream(data):
    """(version, build) of the bytes of pubspec.yaml: "version: X.Y.Z+N"."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Failure("not UTF-8")
    lines = [line[len("version:") :] for line in text.split("\n") if line.startswith("version:")]
    if not lines:
        raise Failure("no version line")
    if len(lines) > 1:
        raise Failure("more than one version line")
    rest = lines[0][:-1] if lines[0].endswith("\r") else lines[0]
    found = re.fullmatch(r"[ \t]+([0-9]+)\.([0-9]+)\.([0-9]+)\+([0-9]+)[ \t]*", rest)
    if not found:
        raise Failure("the version line %r is not \"version: X.Y.Z+N\"" % ("version:" + rest))
    for number in found.groups():
        if (len(number) > 1 and number.startswith("0")) or len(number) > 5 or int(number) > PART_MAX:
            raise Failure("the version line %r has a number that is not 0..%d without a leading zero" % ("version:" + rest, PART_MAX))
    return ".".join(found.groups()[:3]), found.group(4)


def read_upstream(path):
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        raise Failure("%s: %s" % (path, error.strerror or error))
    try:
        return parse_upstream(data)
    except Failure as failure:
        raise Failure("%s: %s" % (path, failure))


def branch_version(branch):
    """The CM version of a release branch VerX_Y_Z__NNN: X.Y.Z.(1000 + NNN)."""
    found = re.fullmatch(r"Ver([0-9]+)_([0-9]+)_([0-9]+)__([0-9]+)", branch)
    if not found:
        raise Failure("%r is not a release branch (VerX_Y_Z__NNN)" % branch)
    major, minor, patch, revision = (int(group) for group in found.groups())
    if revision < 1:
        raise Failure("the release branch %s has no CM revision (it starts at 1)" % branch)
    # the range is checked before the offset is added
    if revision > PART_MAX - REVISION_OFFSET:
        raise Failure(
            "the CM revision of the release branch %s is above %d, so %d + revision does not fit a version part"
            % (branch, PART_MAX - REVISION_OFFSET, REVISION_OFFSET)
        )
    return major, minor, patch, REVISION_OFFSET + revision


class Sources:
    """What the source tree says about the versions of a release."""

    def __init__(self, text, parts, cargo, upstream, build):
        self.text = text  # CM product version, "1.4.9.1006"
        self.parts = parts  # (1, 4, 9, 1006)
        self.cargo = cargo  # version of Cargo.toml, "1.4.9"
        self.upstream = upstream  # upstream version of pubspec.yaml, "1.4.9"
        self.build = build  # upstream Flutter build number of pubspec.yaml, "67"


def check_sources(root, branch):
    """The product version of the tree, checked against its upstream release."""
    text, parts = read_version(os.path.join(root, "res", "cmeasyrust", "version.txt"))
    print("CMEasyRust product version (res/cmeasyrust/version.txt): %s" % text)

    cargo = cargo_package_version(os.path.join(root, "Cargo.toml"))
    upstream, build = read_upstream(os.path.join(root, "flutter", "pubspec.yaml"))
    print("upstream version: Cargo.toml %s, flutter/pubspec.yaml %s+%s" % (cargo, upstream, build))
    findings = []
    if parts[3] <= REVISION_OFFSET:
        findings.append(
            "the product version %s is not a CM version: the fourth part is %d + the CM revision, which starts at 1"
            % (text, REVISION_OFFSET)
        )
    for source, version in (("Cargo.toml", cargo), ("flutter/pubspec.yaml", upstream)):
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
            raise Failure("%s: the upstream version %r is not understood" % (source, version))
        if version != ".".join(str(part) for part in parts[:3]):
            findings.append("the product version %s is not a revision of the upstream version %s of %s" % (text, version, source))

    if branch is not None:
        try:
            expected = branch_version(branch)
        except Failure as failure:
            findings.append(str(failure))
        else:
            if expected != parts:
                findings.append(
                    "the product version %s is not the version of the release branch %s (%s)"
                    % (text, branch, dotted(expected))
                )
            else:
                print("release branch %s: ok" % branch)

    if findings:
        raise Failure("\n".join(findings))
    return Sources(text, parts, cargo, upstream, build)


# --- the version resource of a PE file --------------------------------------


class Reader:
    """Bounds-checked little-endian reads; a short file is a finding."""

    def __init__(self, data, what):
        self.data = data
        self.what = what

    def take(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise Failure("%s: truncated or damaged (offset %d, size %d)" % (self.what, offset, size))
        return self.data[offset : offset + size]

    def u16(self, offset):
        return struct.unpack("<H", self.take(offset, 2))[0]

    def u32(self, offset):
        return struct.unpack("<I", self.take(offset, 4))[0]


def version_resources(data):
    """The raw RT_VERSION resources of a PE image: [(name, language, bytes)]."""
    pe = Reader(data, "PE file")
    if pe.take(0, 2) != b"MZ":
        raise Failure("not a PE file (no MZ header)")
    header = pe.u32(0x3C)
    if pe.take(header, 4) != b"PE\0\0":
        raise Failure("not a PE file (no PE signature)")
    section_count = pe.u16(header + 6)
    optional = header + 24
    optional_size = pe.u16(header + 20)
    magic = pe.u16(optional)
    if magic == 0x10B:
        directories = optional + 96
    elif magic == 0x20B:
        directories = optional + 112
    else:
        raise Failure("not a PE32 or PE32+ image (magic 0x%X)" % magic)
    if pe.u32(directories - 4) < 3:
        return []
    resource_rva = pe.u32(directories + 16)
    if resource_rva == 0:
        return []

    sections = []
    for index in range(section_count):
        entry = optional + optional_size + 40 * index
        sections.append((pe.u32(entry + 12), pe.u32(entry + 8), pe.u32(entry + 16), pe.u32(entry + 20)))

    def offset_of(rva):
        for address, virtual_size, raw_size, raw_offset in sections:
            if address <= rva < address + max(virtual_size, raw_size):
                return rva - address + raw_offset
        raise Failure("PE file: RVA 0x%X is outside of every section" % rva)

    base = offset_of(resource_rva)

    def entries(directory):
        count = pe.u16(directory + 12) + pe.u16(directory + 14)
        return [(pe.u32(directory + 16 + 8 * index), pe.u32(directory + 20 + 8 * index)) for index in range(count)]

    def subdirectory(target):
        if not target & 0x80000000:
            raise Failure("PE file: the resource directory is damaged")
        return base + (target & 0x7FFFFFFF)

    found = []
    for kind, names in entries(base):
        if kind != RT_VERSION:
            continue
        for name, languages in entries(subdirectory(names)):
            for language, leaf in entries(subdirectory(languages)):
                if leaf & 0x80000000:
                    raise Failure("PE file: the resource directory is damaged")
                rva = pe.u32(base + leaf)
                size = pe.u32(base + leaf + 4)
                found.append((name, language, pe.take(offset_of(rva), size)))
    return found


def aligned(offset):
    return (offset + 3) & ~3


def node(block, offset, limit):
    """(key, value offset, value length, end) of a block of a version resource."""
    length = block.u16(offset)
    if length < 6 or offset + length > limit:
        raise Failure("version resource: damaged block at offset %d" % offset)
    end = offset + length
    cursor = offset + 6
    while True:
        if cursor + 2 > end:
            raise Failure("version resource: unterminated key at offset %d" % offset)
        if block.take(cursor, 2) == b"\0\0":
            break
        cursor += 2
    key = block.take(offset + 6, cursor - offset - 6).decode("utf-16-le", "replace")
    return key, min(aligned(cursor + 2), end), block.u16(offset + 2), end


def children(block, offset, end):
    while offset + 6 <= end and block.u16(offset) != 0:
        key, value, value_length, child_end = node(block, offset, end)
        yield key, value, value_length, child_end
        offset = aligned(child_end)


def version_info(raw):
    """(file numbers, product numbers, [(table, {name: text})]) of a version resource."""
    block = Reader(raw, "version resource")
    key, value, value_length, end = node(block, 0, len(raw))
    if key != "VS_VERSION_INFO":
        raise Failure("version resource: the root is %r" % key)
    if value_length < FIXED_SIZE or block.u32(value) != FIXED_SIGNATURE:
        raise Failure("version resource: no VS_FIXEDFILEINFO")
    file_ms, file_ls, product_ms, product_ls = struct.unpack("<IIII", block.take(value + 8, 16))
    file_numbers = (file_ms >> 16, file_ms & 0xFFFF, file_ls >> 16, file_ls & 0xFFFF)
    product_numbers = (product_ms >> 16, product_ms & 0xFFFF, product_ls >> 16, product_ls & 0xFFFF)

    tables = []
    for key, value, _, child_end in children(block, aligned(value + value_length), end):
        if key != "StringFileInfo":
            continue
        for table, strings, _, table_end in children(block, value, child_end):
            texts = {}
            for name, text, _, text_end in children(block, strings, table_end):
                # the value is a NUL-terminated UTF-16 text; its length field
                # counts characters or bytes depending on the resource compiler
                whole = block.take(text, (text_end - text) & ~1).decode("utf-16-le", "replace")
                texts[name] = whole.split("\0", 1)[0]
            tables.append((table, texts))
    return file_numbers, product_numbers, tables


def dotted(numbers):
    return ".".join(str(number) for number in numbers)


def expected_resource(variant, sources):
    """What the version resource of a build has to carry, value by value."""
    upstream = tuple(int(part) for part in sources.upstream.split("."))
    if variant == "flutter":
        # Runner.rc: the Flutter build name and number of pubspec.yaml
        product_numbers = upstream + (int(sources.build),)
        product_text = "%s+%s" % (sources.upstream, sources.build)
    else:
        # winres: the Cargo package version, no fourth part
        product_numbers = upstream + (0,)
        product_text = sources.cargo
    return {
        "file numbers": sources.parts,
        "product numbers": product_numbers,
        "FileVersion": sources.text,
        "ProductVersion": product_text,
        "Comments": "Based on RustDesk %s (upstream Flutter build %s)" % (sources.upstream, sources.build),
    }


def check_executable(path, variant, sources):
    """The version resource of the file is the one of a <variant> build."""
    expected = expected_resource(variant, sources)
    print("%s (%s):" % (path, variant))
    print("  expected: FILEVERSION %s, FileVersion \"%s\"" % (dotted(expected["file numbers"]), expected["FileVersion"]))
    print("            PRODUCTVERSION %s, ProductVersion \"%s\"" % (dotted(expected["product numbers"]), expected["ProductVersion"]))
    print("            Comments \"%s\"" % expected["Comments"])
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as error:
        raise Failure("%s: %s" % (path, error.strerror or error))
    try:
        resources = version_resources(data)
        if not resources:
            raise Failure("no version resource")
        findings = []
        # the mistake this check exists for: the product version overwritten
        # with the CM version
        overwritten = " (it carries the CM product version; the product version has to stay the upstream one)"
        for name, language, raw in resources:
            file_numbers, product_numbers, tables = version_info(raw)
            print("  version resource %d, language 0x%04X:" % (name & 0x7FFFFFFF, language))
            print("    FILEVERSION     %s" % dotted(file_numbers))
            print("    PRODUCTVERSION  %s" % dotted(product_numbers))
            if file_numbers != expected["file numbers"]:
                findings.append("FILEVERSION is %s, expected %s" % (dotted(file_numbers), dotted(expected["file numbers"])))
            if product_numbers != expected["product numbers"]:
                findings.append(
                    "PRODUCTVERSION is %s, expected %s%s"
                    % (dotted(product_numbers), dotted(expected["product numbers"]), overwritten if product_numbers == sources.parts else "")
                )
            if not tables:
                findings.append("the version resource has no StringFileInfo table")
            for table, texts in tables:
                print("    StringFileInfo %s:" % shown(table))
                for key in sorted(texts):
                    print("      %-17s \"%s\"" % (shown(key), shown(texts[key])))
                for key in ("FileVersion", "ProductVersion", "Comments"):
                    if key not in texts:
                        findings.append("%s is missing in StringFileInfo %s" % (key, table))
                    elif texts[key] != expected[key]:
                        findings.append(
                            "%s is \"%s\" in StringFileInfo %s, expected \"%s\"%s"
                            % (key, texts[key], table, expected[key], overwritten if key == "ProductVersion" and texts[key] == sources.text else "")
                        )
        if findings:
            raise Failure("\n".join(findings))
    except Failure as failure:
        raise Failure("\n".join("%s: %s" % (path, line) for line in str(failure).split("\n")))
    print("  result: ok")


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="CMEasyRust: checks of the CM product version (read-only).")
    parser.add_argument("--root", default=os.path.normpath(os.path.join(here, "..", "..")), help="source tree (default: the tree of this script)")
    parser.add_argument("--branch", help="release branch the version has to belong to (VerX_Y_Z__NNN)")
    parser.add_argument("--variant", choices=VARIANTS, help="the build the executables come from; it decides the product version they have to carry")
    parser.add_argument("--exe", action="append", default=[], help="executable whose version resource has to be the one of that build")
    arguments = parser.parse_args()
    if arguments.exe and arguments.variant is None:
        parser.error("--exe needs --variant: both builds are named CMEasyRust.exe")
    if arguments.variant is not None and not arguments.exe:
        parser.error("--variant is for --exe; without an executable nothing of it is checked")

    def report(failure):
        sys.stdout.flush()
        for line in str(failure).split("\n"):
            print("ERROR: %s" % shown(line), file=sys.stderr)
        sys.stderr.flush()

    failed = False
    try:
        sources = check_sources(arguments.root, arguments.branch)
    except Failure as failure:
        report(failure)
        return 1
    for path in arguments.exe:
        try:
            check_executable(path, arguments.variant, sources)
        except Failure as failure:
            failed = True
            report(failure)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
