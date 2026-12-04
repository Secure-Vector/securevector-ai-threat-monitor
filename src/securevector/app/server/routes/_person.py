"""Route dependencies for writes that a person in the app makes.

`person_confirmed`: the per-run UI token, the caller check and the
confirmation on this computer (services/decisions.require_person).
`person_token`: the UI token and the caller check only
(services/decisions.require_person_token), for frequent or low-impact writes.

Used as `dependencies=[Depends(person_confirmed)]` on the route; a CLI path
that calls the handler function in-process is not affected.
"""

from __future__ import annotations

from typing import Optional

from fastapi import Header, Request


async def person_confirmed(request: Request, x_sv_ui_token: Optional[str] = Header(None)) -> None:
    from securevector.app.services import decisions

    await decisions.require_person(request, x_sv_ui_token)


async def person_token(request: Request, x_sv_ui_token: Optional[str] = Header(None)) -> None:
    from securevector.app.services import decisions

    await decisions.require_person_token(request, x_sv_ui_token)
