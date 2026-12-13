"""Exception hierarchy used across PyDex.

Every error carries an optional :class:`DexContext` describing where in the
file the failure happened, which mirrors dexlib2's ``ExceptionWithContext``.
"""
from __future__ import annotations

from typing import Any, Optional


class DexError(Exception):
    """Base class for every error raised by PyDex."""

    def __init__(self, message: str, context: "Optional[DexContext]" = None) -> None:
        super().__init__(message)
        self.message = message
        self.context = context

    def __str__(self) -> str:
        if self.context:
            return "%s\n%s" % (self.message, self.context)
        return self.message

    def with_context(self, **kwargs: Any) -> "DexError":
        """Attach/replace context information and return ``self``."""
        if self.context is None:
            self.context = DexContext(**kwargs)
        else:
            for key, value in kwargs.items():
                if value is not None:
                    setattr(self.context, key, value)
        return self


class DexContext:
    """Human readable description of the location of a problem."""

    __slots__ = ("file", "dex_offset", "class_name", "method", "field", "extra")

    def __init__(
        self,
        file: Optional[str] = None,
        dex_offset: Optional[int] = None,
        class_name: Optional[str] = None,
        method: Optional[str] = None,
        field: Optional[str] = None,
        extra: Optional[str] = None,
    ) -> None:
        self.file = file
        self.dex_offset = dex_offset
        self.class_name = class_name
        self.method = method
        self.field = field
        self.extra = extra

    def __str__(self) -> str:
        parts = []
        if self.file:
            parts.append("file: %s" % self.file)
        if self.class_name:
            parts.append("class: %s" % self.class_name)
        if self.method:
            parts.append("method: %s" % self.method)
        if self.field:
            parts.append("field: %s" % self.field)
        if self.dex_offset is not None:
            parts.append("dex offset: 0x%x" % self.dex_offset)
        if self.extra:
            parts.append(self.extra)
        return "\n".join(parts)


class DexFormatError(DexError):
    """The byte stream is not a structurally valid DEX file."""


class DexParseError(DexFormatError):
    """A specific structure could not be decoded."""


class DexWriteError(DexError):
    """A DEX file could not be serialised (e.g. an index pool overflowed)."""


class InstructionError(DexError):
    """Malformed or unsupported Dalvik instruction."""


class PoolOverflowError(DexWriteError):
    """A 16-bit index pool exceeded 65536 entries."""


class VerificationError(DexError):
    """A DEX integrity check failed (magic, checksum, signature, offsets...)."""


class ApkError(DexError):
    """Problem while reading or writing an APK container."""


class UnsupportedFeatureError(DexError):
    """A valid but unimplemented DEX/ODEX feature was encountered."""
