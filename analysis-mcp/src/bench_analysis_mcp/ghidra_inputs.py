"""Nested Ghidra tool arguments shared by MCP and the worker client."""

from __future__ import annotations

from typing import Annotated, NotRequired

from pydantic import ConfigDict, Field, with_config
from typing_extensions import TypedDict

from .ghidra_protocol import MAX_STRUCT_OFFSET


@with_config(ConfigDict(extra="forbid"))
class StructureField(TypedDict):
    name: str
    type: str
    offset: NotRequired[Annotated[int | None, Field(ge=0, le=MAX_STRUCT_OFFSET)]]
    comment: NotRequired[str | None]


@with_config(ConfigDict(extra="forbid"))
class FunctionParameter(TypedDict):
    name: str
    type: str
