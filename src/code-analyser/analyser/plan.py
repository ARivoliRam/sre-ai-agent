"""The fix plan: the one structured output of the analysis stage and the only input of the PR stage."""
from __future__ import annotations

from pydantic import BaseModel, Field


class PlanEdit(BaseModel):
    path: str = Field(max_length=300, description="Repository-relative file path.")
    old: str = Field(max_length=1000, description="Exact existing text; it must occur exactly once in the file.")
    new: str = Field(max_length=1000, description="Replacement text: the old text with only the change the task and the limits allow.")


class FixPlan(BaseModel):
    root_cause: str = Field(max_length=600)
    summary: str = Field(max_length=300)
    risk: str = Field(max_length=400)
    edits: list[PlanEdit] = Field(min_length=1, max_length=6)
