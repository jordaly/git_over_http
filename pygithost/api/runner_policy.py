"""Administrator API for the Docker runner policy managed on the server.

``GET``/``PUT /api/v1/admin/ci/runner-policy``. Same data as Server settings >
Docker runner policy; runners receive it with every job claim.
"""

import asyncio
import json
from collections.abc import Mapping

from .. import database
from ..docker_profile import policy, server_policy
from .errors import APIError
from .types import APIContext, DynamicJSONObject
from .validation import fields

PATH = "/api/v1/admin/ci/runner-policy"


def authorize(api: APIContext) -> None:
    # The policy sets what Docker jobs may do on every runner.
    if not api.identity["is_admin"]:
        raise APIError(403, "forbidden", "Administrator required for the runner policy.")
    if api.identity.get("repository") is not None:
        raise APIError(
            403, "forbidden", "A repository-bound token cannot change server-wide settings."
        )


async def snapshot() -> DynamicJSONObject:
    raw = await asyncio.to_thread(database.db_ci_runner_policy_get)
    stored = json.loads(raw) if raw else None
    resolved = {key: value for key, value in policy(stored).items() if key != "secrets"}
    return {"managed": stored is not None, "policy": stored, "resolved": resolved}


async def read(api: APIContext) -> object:
    authorize(api)
    api.parameters()
    return await snapshot()


async def update(api: APIContext) -> tuple[int, Mapping[str, object]]:
    authorize(api)
    if api.request.method != "PUT":
        raise APIError(405, "method_not_allowed", "Use PUT to replace the runner policy.")
    document = api.document
    fields(document, {"policy"}, {"policy"})
    value = document["policy"]
    try:
        stored = "" if value is None else json.dumps(server_policy(value), indent=2)
    except ValueError as exc:
        raise APIError(422, "validation_error", str(exc)) from None
    async with api.handler.server.settings_lock:
        await asyncio.to_thread(
            database.db_ci_runner_policy_set,
            stored,
            actor=api.identity["username"],
            actor_user_id=api.identity["user_id"],
            ip=api.request.peer_ip,
        )
    return 200, await snapshot()
