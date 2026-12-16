from __future__ import annotations

from typing import Any, Callable

from ..models import Adapter
from .consent_log import ConsentLogAdapter
from .managed_abac import ManagedABACAdapter
from .privabac import PrivABACControlAdapter, PrivABACVerticalAdapter
from .zktls_only import FixtureCommitOnlyAdapter

AdapterFactory = Callable[[dict[str, Any]], Adapter]

REGISTRY: dict[str, AdapterFactory] = {
    "privabac_control": lambda cfg: PrivABACControlAdapter(cfg),
    "privabac_vertical": lambda cfg: PrivABACVerticalAdapter(cfg),
    "managed_abac": lambda cfg: ManagedABACAdapter(cfg),
    "consent_log": lambda cfg: ConsentLogAdapter(cfg),
    "fixture_commit_only": lambda cfg: FixtureCommitOnlyAdapter(cfg),
}


def build_adapter(name: str, config: dict[str, Any]) -> Adapter:
    try:
        factory = REGISTRY[name]
    except KeyError as exc:
        raise KeyError(f"unknown design {name!r}; known: {', '.join(sorted(REGISTRY))}") from exc
    return factory(config)
