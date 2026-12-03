"""Pure-Python `.po` to `.mo` compiler so Django i18n works without GNU gettext binaries."""

from __future__ import annotations

import array
import ast
import struct
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand


def _parse_po(po_path: Path) -> dict[str, str]:
    messages: dict[str, str] = {}
    msgid_parts: list[str] = []
    msgstr_parts: list[str] = []
    section: str | None = None

    def _flush():
        nonlocal msgid_parts, msgstr_parts
        if msgid_parts or msgstr_parts:
            key = "".join(msgid_parts)
            val = "".join(msgstr_parts)
            if val:
                messages[key] = val
        msgid_parts = []
        msgstr_parts = []

    for raw_line in po_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("msgid "):
            _flush()
            section = "msgid"
            msgid_parts.append(ast.literal_eval(line[6:].strip()))
        elif line.startswith("msgstr "):
            section = "msgstr"
            msgstr_parts.append(ast.literal_eval(line[7:].strip()))
        elif line.startswith('"'):
            piece = ast.literal_eval(line)
            if section == "msgid":
                msgid_parts.append(piece)
            elif section == "msgstr":
                msgstr_parts.append(piece)

    _flush()
    return messages


def _write_mo(messages: dict[str, str], mo_path: Path) -> None:
    keys = sorted(messages.keys())
    offsets: list[tuple[int, int, int, int]] = []
    ids_blob = b""
    strs_blob = b""

    for key in keys:
        k_bytes = key.encode("utf-8")
        v_bytes = messages[key].encode("utf-8")
        offsets.append((len(ids_blob), len(k_bytes), len(strs_blob), len(v_bytes)))
        ids_blob += k_bytes + b"\x00"
        strs_blob += v_bytes + b"\x00"

    header_size = 7 * 4
    n = len(keys)
    keystart = header_size + n * 16
    valuestart = keystart + len(ids_blob)

    koffsets: list[int] = []
    voffsets: list[int] = []
    for k_off, k_len, v_off, v_len in offsets:
        koffsets.extend([k_len, keystart + k_off])
        voffsets.extend([v_len, valuestart + v_off])

    output = (
        struct.pack(
            "Iiiiiii",
            0x950412DE,  # GNU gettext magic
            0,           # format version
            n,           # number of strings
            header_size, # offset of table with original strings
            header_size + n * 8,  # offset of table with translation strings
            0,           # hash table size
            0,           # hash table offset
        )
        + array.array("i", koffsets).tobytes()
        + array.array("i", voffsets).tobytes()
        + ids_blob
        + strs_blob
    )
    mo_path.parent.mkdir(parents=True, exist_ok=True)
    mo_path.write_bytes(output)


class Command(BaseCommand):
    help = "Compile all locale/*/*.po files into .mo files using pure Python."

    def handle(self, *args, **options):
        compiled = 0
        for locale_dir in getattr(settings, "LOCALE_PATHS", []):
            root = Path(locale_dir)
            if not root.exists():
                continue
            for po_file in root.rglob("*.po"):
                messages = _parse_po(po_file)
                mo_file = po_file.with_suffix(".mo")
                _write_mo(messages, mo_file)
                compiled += 1
                self.stdout.write(f"Compiled {po_file} -> {mo_file} ({len(messages)} entries)")
        self.stdout.write(self.style.SUCCESS(f"Compiled {compiled} locale catalog(s)."))
