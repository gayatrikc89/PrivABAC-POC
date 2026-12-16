from __future__ import annotations

import random
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from .crypto import make_decryption_share


@dataclass
class CommitteeNetworkConfig:
    base_latency_ms: float = 12.0
    jitter_ms: float = 4.0
    processing_ms: float = 1.0
    drop_rate: float = 0.0
    seed: int = 7

    @property
    def simulated(self) -> bool:
        return self.base_latency_ms > 0 or self.jitter_ms > 0 or self.processing_ms > 0


def collect_threshold_shares(
    capsule: dict[str, Any],
    committee_key,
    context: bytes,
    config: CommitteeNetworkConfig,
) -> dict[str, Any]:
    """Query the committee and collect decryption shares.

    The wallet queries every committee node (t+1 is the liveness minimum; the
    prototype queries n so that a dropped node does not stall the request). This
    function does **not** verify the shares: verification happens once, in
    ``crypto.threshold_decrypt``, which is the trust boundary and which reports a reason
    for every rejected share. This function records which nodes did not respond. Verifying here as
    well would double the modexp work for no security benefit.
    """
    rng = random.Random(config.seed)
    start = time.perf_counter()

    def node_job(share, delay_ms: float, dropped: bool) -> dict[str, Any] | None:
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        if dropped:
            return None
        if config.processing_ms > 0:
            time.sleep(config.processing_ms / 1000.0)
        return make_decryption_share(capsule, share, context)

    jobs = []
    for s in committee_key.shares:
        delay = (
            max(0.0, rng.gauss(config.base_latency_ms, config.jitter_ms))
            if config.simulated
            else 0.0
        )
        jobs.append((s, delay, rng.random() < config.drop_rate))

    if config.simulated:
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            futures = [ex.submit(node_job, *job) for job in jobs]
            results = [f.result() for f in futures]
    else:
        # CPU-bound shares under the GIL: a serial loop is faster than spawning
        # threads and is what the benchmark should measure.
        results = [node_job(*job) for job in jobs]

    shares = [r for r in results if r is not None]
    node_status = [
        {"index": job[0].index, "status": "ok" if r is not None else "offline (no response)"}
        for job, r in zip(jobs, results)
    ]
    elapsed_ms = (time.perf_counter() - start) * 1000
    return {
        "shares": shares,
        "received_count": len(shares),
        "dropped_count": len(results) - len(shares),
        "node_status": node_status,
        "elapsed_ms": elapsed_ms,
        "threshold_met": len(shares) >= committee_key.threshold,
    }
