""""Was this right?" marks: set or clear a person's mark on a detection,
block or hold, and read the per-rule counts.

Writes need the page token and the caller check (an agent cannot mark its
own blocks wrong); no confirmation prompt. Marks stay on this computer and
never change a decision.
"""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from securevector.app.database.connection import get_database
from securevector.app.database.repositories.feedback_marks import KINDS, FeedbackMarksRepository
from securevector.app.server.routes._person import person_token

router = APIRouter()


class MarkRequest(BaseModel):
    item_kind: Literal["detection", "block", "hold"]
    item_id: str = Field(..., min_length=1, max_length=64)
    verdict: Literal["right", "wrong"]


@router.put("/feedback/marks", dependencies=[Depends(person_token)])
async def set_mark(body: MarkRequest):
    mark = await FeedbackMarksRepository(get_database()).set_mark(body.item_kind, body.item_id, body.verdict)
    if mark is None:
        raise HTTPException(status_code=404, detail="Item not found")
    return mark


@router.delete("/feedback/marks/{item_kind}/{item_id}", dependencies=[Depends(person_token)])
async def clear_mark(item_kind: str, item_id: str):
    if item_kind not in KINDS:
        raise HTTPException(status_code=422, detail="Unknown item kind")
    cleared = await FeedbackMarksRepository(get_database()).clear_mark(item_kind, item_id)
    return {"cleared": cleared}


@router.get("/feedback/marks")
async def get_marks(item_kind: Literal["detection", "block", "hold"], ids: str = Query("", max_length=20000)):
    wanted = [i for i in ids.split(",") if i][:500]
    return {"marks": await FeedbackMarksRepository(get_database()).marks_for(item_kind, wanted)}


@router.get("/feedback/rules")
async def rule_counts():
    return {"rules": await FeedbackMarksRepository(get_database()).rule_counts()}


@router.get("/feedback/recent-blocks")
async def recent_blocks(window_days: int = Query(7, ge=1, le=90), limit: int = Query(20, ge=1, le=100)):
    items = await FeedbackMarksRepository(get_database()).recent_blocks(window_days, limit)
    return {"items": items}
