"""DEX version 041 container support.

Android 16 (API 36) introduced the *container* DEX format: several logical DEX
files concatenated into one physical file, where every offset is relative to
the container start so that logical files can share string (and other) data.
Each logical file keeps its own ``header_item``:

* ``file_size`` is the distance to the next header (or the container end);
* ``container_size`` is the size of the whole physical container;
* ``header_offset`` is where this header sits inside the container;
* ``data_size``/``data_off`` are unused.

A container therefore looks like::

    +----------------+ 0x00
    | header 0 (0x78)|
    | ...index/data..|
    +----------------+ file_size(0)
    | header 1 (0x78)|
    | ...            |
    +----------------+ container_size

:class:`DexContainer` walks those headers and exposes one
:class:`~pydex.dexfile.DexFile` per logical file.  Pre-041 files are accepted
and reported as a single-entry container, which makes ``open_container()`` safe
to use on any DEX bytes.
"""
from __future__ import annotations

import os
from typing import Any, Dict, Iterator, List, Optional, Union

from .dexfile import DexFile, Issue
from .errors import DexFormatError, DexParseError
from .header import DEX_CONTAINER_VERSION, HEADER_SIZE, HEADER_SIZE_V41, DexHeader

__all__ = ["DexContainer", "is_dex_container", "open_container"]


def is_dex_container(data: bytes) -> bool:
    """True if ``data`` starts with a version 041+ (container) DEX header."""
    if len(data) < 8 or bytes(data[:4]) != b"dex\n":
        return False
    version = bytes(data[4:7])
    try:
        value = int(version)
    except ValueError:
        return False
    return value >= DEX_CONTAINER_VERSION


class DexContainer:
    """A physical DEX file holding one or more logical DEX files."""

    def __init__(self, data: bytes, name: Optional[str] = None) -> None:
        self.data = bytes(data)
        self.name = name
        self._headers: List[DexHeader] = []
        self.files: List[DexFile] = []
        self.trailing = 0
        self._parse()

    # ------------------------------------------------------------------
    def _parse(self) -> None:
        if len(self.data) < HEADER_SIZE:
            raise DexParseError(
                "file is too small to contain a DEX header (%d bytes)" % len(self.data)
            )
        first = DexHeader.from_bytes(self.data)
        self._headers = [first]
        if not first.has_container:
            # A pre-041 file is a container with exactly one entry.
            self.files = [DexFile(self.data, self.name)]
            return

        container_size = first.container_size
        if container_size > len(self.data):
            raise DexParseError(
                "DEX container is truncated: header expects 0x%x bytes, only 0x%x present"
                % (container_size, len(self.data))
            )
        self.trailing = len(self.data) - container_size

        offset = 0
        index = 0
        while offset < container_size:
            header = first if offset == 0 else self._parse_header(offset)
            self._validate_header(header, offset, container_size)
            if header is not first:
                self._headers.append(header)

            if index == 0:
                logical_name = self.name
            else:
                logical_name = "%s#%d" % (self.name or "<memory>", index + 1)
            self.files.append(DexFile(self.data, logical_name, header_offset=offset))

            end = offset + header.file_size
            if end <= offset:  # defensive: file_size was validated to be >= 0x78
                raise DexParseError("logical DEX at 0x%x has file_size 0" % offset)
            offset = end
            index += 1

        if offset != container_size:
            raise DexParseError(
                "logical DEX files end at 0x%x but the container is 0x%x bytes"
                % (offset, container_size)
            )

    def _parse_header(self, offset: int) -> DexHeader:
        if offset + HEADER_SIZE_V41 > len(self.data):
            raise DexParseError(
                "truncated header at 0x%x: the container claims a header there "
                "but only %d bytes remain" % (offset, len(self.data) - offset)
            )
        try:
            return DexHeader.from_bytes(self.data, offset)
        except DexFormatError as exc:
            raise DexParseError("invalid logical DEX header at 0x%x: %s" % (offset, exc))

    @staticmethod
    def _validate_header(header: DexHeader, offset: int, container_size: int) -> None:
        if not header.has_container:
            raise DexFormatError(
                "logical DEX at 0x%x uses version %s inside a version 041 container"
                % (offset, header.version_string)
            )
        if header.header_offset != offset:
            raise DexFormatError(
                "logical DEX at 0x%x claims header_offset 0x%x" % (offset, header.header_offset)
            )
        if header.container_size != container_size:
            raise DexFormatError(
                "logical DEX at 0x%x claims container_size 0x%x (actual 0x%x)"
                % (offset, header.container_size, container_size)
            )
        if offset + header.file_size > container_size:
            raise DexFormatError(
                "logical DEX at 0x%x ends at 0x%x, past the container (0x%x bytes)"
                % (offset, offset + header.file_size, container_size)
            )
        # Section bounds/alignment are validated by DexFile.verify() (see below),
        # so opening a damaged file still gives an inspectable object.

    # ------------------------------------------------------------------
    @classmethod
    def from_file(cls, path: Union[str, "os.PathLike[str]"]) -> "DexContainer":
        with open(path, "rb") as handle:
            data = handle.read()
        return cls(data, os.fspath(path))

    @classmethod
    def from_bytes(cls, data: bytes, name: Optional[str] = None) -> "DexContainer":
        return cls(data, name)

    # ------------------------------------------------------------------
    @property
    def version(self) -> int:
        return self._headers[0].version

    @property
    def is_container(self) -> bool:
        """True when the physical file uses the version 041 container layout."""
        return self._headers[0].has_container

    @property
    def container_size(self) -> int:
        return self._headers[0].container_size if self.is_container else len(self.data)

    @property
    def headers(self) -> List[DexHeader]:
        return list(self._headers)

    @property
    def dex_files(self) -> List[DexFile]:
        return list(self.files)

    def __iter__(self) -> Iterator[DexFile]:
        return iter(self.files)

    def __getitem__(self, index: int) -> DexFile:
        return self.files[index]

    def __len__(self) -> int:
        return len(self.files)

    # ------------------------------------------------------------------
    def verify(self, deep: bool = True) -> List[Issue]:
        """Verify every logical file plus the container-wide rules."""
        issues: List[Issue] = []
        if self.is_container:
            total = sum(header.file_size for header in self._headers)
            if total != self.container_size:
                issues.append(
                    Issue(
                        "error",
                        "logical file sizes sum to 0x%x but container_size is 0x%x"
                        % (total, self.container_size),
                        0,
                    )
                )
            if self.trailing:
                issues.append(
                    Issue(
                        "warning",
                        "%d trailing byte(s) after the container" % self.trailing,
                        self.container_size,
                    )
                )
        for index, dex in enumerate(self.files):
            for issue in dex.verify(deep=deep):
                issues.append(issue)
            if not self.is_container:
                continue
            header = dex.header
            if header.data_off or header.data_size:
                issues.append(
                    Issue(
                        "warning",
                        "logical DEX %d: data_size/data_off are unused in version 041 "
                        "(0x%x/0x%x)" % (index, header.data_size, header.data_off),
                        header.header_offset,
                    )
                )
        return issues

    def summary(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "is_container": self.is_container,
            "container_size": self.container_size,
            "physical_size": len(self.data),
            "files": [
                {
                    "name": dex.name,
                    "header_offset": dex.header.header_offset,
                    "file_size": dex.header.file_size,
                    "classes": len(dex.classes),
                }
                for dex in self.files
            ],
        }

    def to_bytes(self) -> bytes:
        """The physical bytes (unchanged)."""
        return self.data

    def __repr__(self) -> str:
        return "<DexContainer %s version=%s files=%d size=0x%x>" % (
            self.name or "<memory>",
            self._headers[0].version_string,
            len(self.files),
            len(self.data),
        )


def open_container(
    path: Union[str, "os.PathLike[str]", bytes, bytearray, memoryview],
    name: Optional[str] = None,
) -> DexContainer:
    """Open a DEX container from a path or raw bytes."""
    if isinstance(path, (bytes, bytearray, memoryview)):
        return DexContainer(bytes(path), name)
    return DexContainer.from_file(path)
