"""APK container and multidex support (pure ``zipfile``).

An APK is a zip archive holding one or more DEX files (``classes.dex``,
``classes2.dex``, ...), resources and a manifest.  This module models the
container without pulling in any dependency:

* :class:`ApkFile` - read, inspect, replace and add DEX files and arbitrary
  entries; :meth:`ApkFile.save` writes a new archive that keeps every untouched
  entry byte-for-byte (and its original compression method).
* :class:`DexEntry` - one DEX inside the archive, lazily parsed, with change
  tracking.
* :class:`MultiDexFile` - a virtual view over all DEX files of an APK, so a
  class can be looked up without caring which dex declares it (the common case
  in large apps).

Writes are deterministic: entries keep their original order, timestamps and
compression method, so re-saving an unmodified APK produces a stable archive.
"""
from __future__ import annotations

import io
import os
import re
import zipfile
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from .dexfile import DexFile
from .errors import ApkError

__all__ = ["ApkFile", "DexEntry", "MultiDexFile", "DEX_NAME_RE", "is_dex_name", "sort_dex_names"]

#: Multidex file naming convention used by d8/dx.
DEX_NAME_RE = re.compile(r"^classes(\d*)\.dex$")

#: Entries that carry APK signature data and become invalid after any rewrite.
SIGNATURE_PREFIXES = (
    "META-INF/MANIFEST.MF",
    "META-INF/CERT.SF",
    "META-INF/CERT.RSA",
    "META-INF/CERT.DSA",
    "META-INF/CERT.EC",
)


def is_dex_name(name: str) -> bool:
    return DEX_NAME_RE.match(name) is not None


def sort_dex_names(names: Iterable[str]) -> List[str]:
    """Sort ``classes.dex``, ``classes2.dex``, ... in load order."""

    def key(name: str) -> int:
        match = DEX_NAME_RE.match(name)
        if not match:
            return 1 << 30
        suffix = match.group(1)
        return 1 if suffix == "" else int(suffix)

    return sorted((name for name in names if is_dex_name(name)), key=key)


class DexEntry:
    """One DEX entry inside an APK.

    From DEX version 041 on an entry may hold several *logical* DEX files (a
    container); :attr:`dex` is the first of them and :attr:`dex_files` all of
    them.
    """

    __slots__ = ("name", "data", "_dex", "_container", "dirty", "orig_name")

    def __init__(self, name: str, data: bytes, orig_name: Optional[str] = None) -> None:
        self.name = name
        self.data = data
        self._dex: Optional[DexFile] = None
        self._container: Optional[Any] = None
        self.dirty = False
        self.orig_name = orig_name or name

    # ------------------------------------------------------------------
    @property
    def container(self) -> Any:
        """This entry as a :class:`~pydex.container.DexContainer` (cached)."""
        if self._container is None:
            from .container import DexContainer

            self._container = DexContainer(self.data, self.name)
        return self._container

    @property
    def is_container(self) -> bool:
        """True when the entry is a version 041 container with >1 logical file."""
        from .container import is_dex_container

        return is_dex_container(self.data) and len(self.container) > 1

    @property
    def dex_files(self) -> List[DexFile]:
        """Every logical DEX file in this entry (a single one before 041)."""
        return self.container.dex_files

    @property
    def dex(self) -> DexFile:
        """The parsed :class:`~pydex.dexfile.DexFile` (cached)."""
        if self._dex is None:
            self._dex = self.container.dex_files[0]
        return self._dex

    def mark_dirty(self) -> None:
        """Invalidate the parsed view after an in-place modification."""
        self._dex = None
        self._container = None
        self.dirty = True

    def set_dex(self, dex: DexFile) -> None:
        self.data = dex.data
        self._dex = dex
        self._container = None
        self.dirty = True

    def to_bytes(self) -> bytes:
        if self._dex is not None and self.dirty:
            self.data = self._dex.data
            self.dirty = False
        return self.data

    @property
    def size(self) -> int:
        return len(self.data)

    def __len__(self) -> int:
        return len(self.data)

    def __repr__(self) -> str:
        return "<DexEntry %s size=%d>" % (self.name, len(self.data))


class ApkFile:
    """An APK archive with multidex awareness."""

    def __init__(self, data: bytes, name: Optional[str] = None) -> None:
        self.name = name
        self.data = data
        self._entries: List[Tuple[str, bytes, int, int, int]] = []  # name, data, compress_type, date_time, external_attr
        self._index: Dict[str, int] = {}
        self._dex_entries: Dict[str, DexEntry] = {}
        self._load(data)
        self._removed: List[str] = []
        self._added: List[Tuple[str, bytes, int]] = []

    # ------------------------------------------------------------------
    # loading / saving
    # ------------------------------------------------------------------
    def _load(self, data: bytes) -> None:
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ApkError("not a valid APK/zip archive: %s" % exc)
        with archive:
            for info in archive.infolist():
                if info.is_dir():
                    continue
                payload = archive.read(info.filename)
                self._index[info.filename] = len(self._entries)
                self._entries.append(
                    (
                        info.filename,
                        payload,
                        info.compress_type,
                        info.date_time,
                        info.external_attr,
                    )
                )
                if is_dex_name(info.filename):
                    self._dex_entries[info.filename] = DexEntry(info.filename, payload)

    @classmethod
    def from_file(cls, path: Union[str, "os.PathLike[str]"]) -> "ApkFile":
        with open(path, "rb") as handle:
            return cls(handle.read(), os.fspath(path))

    @classmethod
    def from_bytes(cls, data: bytes, name: Optional[str] = None) -> "ApkFile":
        return cls(data, name)

    @classmethod
    def new(cls, name: Optional[str] = None) -> "ApkFile":
        """Create an empty APK container."""
        empty = io.BytesIO()
        with zipfile.ZipFile(empty, "w"):
            pass
        return cls(empty.getvalue(), name)

    def save(self, path: Union[str, "os.PathLike[str]"]) -> None:
        with open(path, "wb") as handle:
            handle.write(self.to_bytes())

    def to_bytes(self) -> bytes:
        buffer = io.BytesIO()
        removed = set(self._removed)
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as archive:
            for entry_name, payload, compress_type, date_time, external_attr in self._entries:
                if entry_name in removed:
                    continue
                dex_entry = self._dex_entries.get(entry_name)
                data = dex_entry.to_bytes() if dex_entry is not None else payload
                info = zipfile.ZipInfo(entry_name, date_time)
                info.compress_type = compress_type
                info.external_attr = external_attr
                archive.writestr(info, data)
            for entry_name, payload, compress_type in self._added:
                info = zipfile.ZipInfo(entry_name)
                info.compress_type = compress_type
                archive.writestr(info, payload)
        return buffer.getvalue()

    # ------------------------------------------------------------------
    # generic entries
    # ------------------------------------------------------------------
    def list_entries(self) -> List[str]:
        names = [entry[0] for entry in self._entries if entry[0] not in self._removed]
        names.extend(entry[0] for entry in self._added)
        return names

    def has_entry(self, name: str) -> bool:
        return name in self._index and name not in self._removed or any(e[0] == name for e in self._added)

    def read_entry(self, name: str) -> bytes:
        """Raw bytes of any archive entry."""
        dex_entry = self._dex_entries.get(name)
        if dex_entry is not None and name not in self._removed:
            return dex_entry.to_bytes()
        index = self._index.get(name)
        if index is None:
            for added_name, payload, _compress in self._added:
                if added_name == name:
                    return payload
            raise ApkError("APK has no entry %r" % name)
        return self._entries[index][1]

    def write_entry(self, name: str, data: bytes, compress_type: int = zipfile.ZIP_DEFLATED) -> None:
        """Add or replace an arbitrary entry."""
        index = self._index.get(name)
        if index is not None and name not in self._removed:
            old = self._entries[index]
            self._entries[index] = (old[0], data, old[2], old[3], old[4])
            return
        self._added = [entry for entry in self._added if entry[0] != name]
        self._added.append((name, data, compress_type))

    def remove_entry(self, name: str) -> bool:
        if name in self._index and name not in self._removed:
            self._removed.append(name)
            self._dex_entries.pop(name, None)
            return True
        before = len(self._added)
        self._added = [entry for entry in self._added if entry[0] != name]
        return len(self._added) != before

    @property
    def removed_entries(self) -> List[str]:
        return list(self._removed)

    # ------------------------------------------------------------------
    # dex handling
    # ------------------------------------------------------------------
    @property
    def dex_names(self) -> List[str]:
        """All DEX entry names in load order."""
        names = [name for name in self._dex_entries if name not in self._removed]
        names.extend(name for name, _payload, _compress in self._added if is_dex_name(name))
        return sort_dex_names(names)

    @property
    def dex_entries(self) -> Dict[str, DexEntry]:
        return {name: self._dex_entries[name] for name in self.dex_names if name in self._dex_entries}

    def get_dex_entry(self, name: str = "classes.dex") -> DexEntry:
        if name in self._removed:
            raise ApkError("DEX %r was removed from this APK" % name)
        entry = self._dex_entries.get(name)
        if entry is None:
            for added_name, payload, _compress in self._added:
                if added_name == name:
                    entry = DexEntry(name, payload)
                    self._dex_entries[name] = entry
                    return entry
            raise ApkError("APK has no DEX file %r (available: %s)" % (name, ", ".join(self.dex_names) or "none"))
        return entry

    def get_dex(self, name: str = "classes.dex") -> DexFile:
        """Parsed DEX file by entry name."""
        return self.get_dex_entry(name).dex

    @property
    def dex_files(self) -> List[DexFile]:
        return [self.get_dex_entry(name).dex for name in self.dex_names]

    def set_dex(self, name: str, dex: DexFile) -> None:
        """Replace (or add) a DEX entry."""
        self.write_entry(name, dex.data, zipfile.ZIP_DEFLATED)
        entry = DexEntry(name, dex.data)
        entry._dex = dex
        entry.dirty = False
        self._dex_entries[name] = entry
        self._removed = [removed for removed in self._removed if removed != name]

    def add_dex(self, dex: DexFile, name: Optional[str] = None) -> str:
        """Add a DEX file, auto naming it ``classesN.dex`` when unnamed."""
        if name is None:
            existing = set(self.dex_names)
            index = 2
            while "classes%d.dex" % index in existing:
                index += 1
            name = "classes%d.dex" % index
        self.set_dex(name, dex)
        return name

    def remove_dex(self, name: str) -> bool:
        return self.remove_entry(name)

    def rebuild_dex(self, name: str = "classes.dex", preserve_layout: bool = True) -> bytes:
        """Serialise a DEX entry and write it back into the archive."""
        dex = self.get_dex(name)
        data = dex.to_bytes(preserve_layout=preserve_layout)
        self.write_entry(name, data, zipfile.ZIP_DEFLATED)
        entry = DexEntry(name, data)
        self._dex_entries[name] = entry
        return data

    def iter_dex(self) -> Iterator[Tuple[str, DexFile]]:
        """Yield ``(name, dex)``, expanding version 041 containers.

        A container entry is reported once per logical file, named
        ``classes.dex[0]``, ``classes.dex[1]``, ...
        """
        for name in self.dex_names:
            files = self.get_dex_entry(name).dex_files
            if len(files) == 1:
                yield name, files[0]
            else:
                for index, dex in enumerate(files):
                    yield "%s[%d]" % (name, index), dex

    # ------------------------------------------------------------------
    def strip_signatures(self) -> List[str]:
        """Remove ``META-INF`` signature entries (the APK must be re-signed)."""
        removed = []
        for name in self.list_entries():
            upper = name.upper()
            if not upper.startswith("META-INF/"):
                continue
            if upper.endswith((".SF", ".RSA", ".DSA", ".EC", ".MF")):
                if self.remove_entry(name):
                    removed.append(name)
        return removed

    def multidex(self) -> "MultiDexFile":
        return MultiDexFile(self)

    # ------------------------------------------------------------------
    def summary(self) -> Dict[str, Any]:
        dex_summaries = []
        for name in self.dex_names:
            try:
                dex = self.get_dex(name)
            except Exception as exc:  # noqa: BLE001 - summary must never fail
                dex_summaries.append({"name": name, "error": str(exc)})
                continue
            info = dex.summary()
            info["name"] = name
            dex_summaries.append(info)
        return {
            "name": self.name,
            "size": len(self.data),
            "entries": len(self.list_entries()),
            "dex_files": dex_summaries,
        }

    def __len__(self) -> int:
        return len(self.list_entries())

    def __repr__(self) -> str:
        return "<ApkFile %s entries=%d dex=%d>" % (
            self.name or "<memory>",
            len(self.list_entries()),
            len(self.dex_names),
        )


class MultiDexFile:
    """A unified view over every DEX file in an APK."""

    def __init__(self, apk: Union[ApkFile, Sequence[DexFile]]) -> None:
        self.apk = apk if isinstance(apk, ApkFile) else None
        if isinstance(apk, ApkFile):
            self.dex_entries: List[Tuple[str, DexFile]] = list(apk.iter_dex())
        else:
            self.dex_entries = [("classes.dex" if index == 0 else "classes%d.dex" % (index + 1), dex)
                                for index, dex in enumerate(apk)]
        self._class_index: Dict[str, Tuple[str, Any]] = {}

    # ------------------------------------------------------------------
    @classmethod
    def from_file(cls, path: str) -> "MultiDexFile":
        return cls(ApkFile.from_file(path))

    # ------------------------------------------------------------------
    @property
    def dex_files(self) -> List[DexFile]:
        return [dex for _name, dex in self.dex_entries]

    @property
    def names(self) -> List[str]:
        return [name for name, _dex in self.dex_entries]

    def _build_index(self) -> None:
        for name, dex in self.dex_entries:
            for class_def in dex.classes:
                self._class_index.setdefault(class_def.class_type, (name, class_def))

    def get_class(self, descriptor: str):
        """Find a class in any DEX; returns the :class:`DexClassDef`."""
        if not self._class_index:
            self._build_index()
        if not descriptor.startswith("L"):
            descriptor = "L" + descriptor.replace(".", "/") + ";"
        found = self._class_index.get(descriptor)
        return found[1] if found else None

    def dex_of(self, descriptor: str) -> Optional[str]:
        """Name of the DEX file that declares ``descriptor``."""
        if not self._class_index:
            self._build_index()
        if not descriptor.startswith("L"):
            descriptor = "L" + descriptor.replace(".", "/") + ";"
        found = self._class_index.get(descriptor)
        return found[0] if found else None

    def iter_classes(self) -> Iterator[Tuple[str, Any]]:
        """Yield ``(dex_name, class_def)`` for every class in the APK."""
        for name, dex in self.dex_entries:
            for class_def in dex.classes:
                yield name, class_def

    def iter_methods(self) -> Iterator[Tuple[str, Any, Any]]:
        for name, dex in self.dex_entries:
            for class_def in dex.classes:
                for method in class_def.methods:
                    yield name, class_def, method

    def find_method(self, class_type: str, name: str, parameters: Optional[Sequence[str]] = None):
        """Locate a method across all DEX files."""
        class_def = self.get_class(class_type)
        if class_def is None:
            return None
        return class_def.find_method(name, parameters)

    # ------------------------------------------------------------------
    def statistics(self) -> Dict[str, Any]:
        from .analysis import dex_statistics

        per_dex = []
        totals = {"classes": 0, "methods": 0, "fields": 0, "strings": 0, "bytes": 0}
        for name, dex in self.dex_entries:
            stats = dex_statistics(dex)
            stats["name"] = name
            per_dex.append(stats)
            totals["classes"] += stats["classes"]
            totals["methods"] += stats["methods"]
            totals["fields"] += stats["fields"]
            totals["strings"] += stats["strings"]
            totals["bytes"] += stats["bytes"]
        return {"per_dex": per_dex, "totals": totals}

    def __len__(self) -> int:
        return len(self.dex_entries)

    def __iter__(self) -> Iterator[Tuple[str, DexFile]]:
        return iter(self.dex_entries)

    def __repr__(self) -> str:
        return "<MultiDexFile dex_files=%d>" % len(self.dex_entries)
