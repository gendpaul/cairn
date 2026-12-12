"""
proto.faultnet — APPLICATION-LEVEL network fault injection (Phase IX §4-5, V-033 partial).

This module injects faults at the LOGICAL MESSAGE boundary — on the already-parsed, already-
decrypted consensus messages the engine exchanges (proposals, votes, txs, sync frames). It
models four adversarial conditions required for endurance testing WITHOUT the Linux kernel:

  * loss        — a message is dropped with probability `loss`.
  * latency     — delivery is delayed by a sample in [min_latency, max_latency].
  * reordering  — emerges naturally from variable latency (a later message can arrive first);
                  an explicit `reorder` knob additionally perturbs delivery order.
  * partition   — named validator groups cannot exchange messages during a window; within a
                  group delivery is unaffected (models a network split / asymmetric reachability).

======================================================================================
WHAT THIS IS **NOT** (item 5 — read before citing any result from this module)
======================================================================================
This is APPLICATION-LEVEL SIMULATION, not kernel-level network testing. It operates ABOVE the
socket/TLS layer, so it CANNOT and DOES NOT reproduce:
  - TCP retransmission, RTO, fast-retransmit, or duplicate-ACK behavior,
  - congestion control (cwnd/ssthresh), Nagle/delayed-ACK interactions,
  - real IP fragmentation / MTU / PMTUD, or byte-stream (vs message) framing effects,
  - SYN / TLS-handshake loss, half-open or reset connections, socket-buffer backpressure,
  - in-kernel qdisc queueing, bufferbloat, or NIC-level drops.
Those require the kernel traffic-control subsystem (`tc qdisc ... netem`) on a real or virtual
NIC/veth pair — a dedicated Linux host whose kernel ships `sch_netem` (the stock WSL2 kernel does
NOT; see audit/NETWORK_SOAK_72H_RESULTS.md). Results from faultnet bound CONSENSUS-LOGIC
resilience to lost/late/reordered/partitioned *messages*; they say nothing about TRANSPORT
resilience. The two levels are complementary and must be reported separately (see
audit/FAULT_INJECTION_LEVELS.md).
"""
from __future__ import annotations
from dataclasses import dataclass, field
import random

# Machine-checkable level marker (item 5): faultnet is ABOVE the socket; it is NOT kernel netem.
LEVEL = "application"            # vs "kernel" (tc qdisc netem on a real/virtual NIC)
KERNEL_EFFECTS_COVERED = ()     # explicitly: no TCP/IP/qdisc behavior is modeled here


@dataclass
class FaultConfig:
    loss: float = 0.0                 # P(drop) per message, 0..1
    min_latency: float = 0.0          # seconds
    max_latency: float = 0.0          # seconds (>= min_latency)
    reorder: float = 0.0              # extra P(apply a random jitter that can reorder), 0..1
    seed: int = 0
    # partitions: list of (start_t, end_t, [group_a_members], [group_b_members]) windows during
    # which members of group_a cannot exchange messages with group_b (symmetric).
    partitions: list = field(default_factory=list)

    def __post_init__(self):
        if not (0.0 <= self.loss <= 1.0): raise ValueError("loss must be in [0,1]")
        if self.max_latency < self.min_latency: raise ValueError("max_latency < min_latency")
        if not (0.0 <= self.reorder <= 1.0): raise ValueError("reorder must be in [0,1]")


class FaultModel:
    """Deterministic (seeded) decision oracle for a single fault configuration."""
    def __init__(self, cfg: FaultConfig):
        self.cfg = cfg
        self.rng = random.Random(cfg.seed)

    def _partitioned(self, t: float, src: str, dst: str) -> bool:
        for (t0, t1, ga, gb) in self.cfg.partitions:
            if t0 <= t < t1:
                ga, gb = set(ga), set(gb)
                if (src in ga and dst in gb) or (src in gb and dst in ga):
                    return True
        return False

    def decide(self, t: float, src: str, dst: str):
        """Return (deliver: bool, deliver_time: float). deliver=False means dropped."""
        if src == dst:
            return (True, t)                         # self-delivery never faults
        if self._partitioned(t, src, dst):
            return (False, t)                        # partitioned: dropped (no path)
        if self.cfg.loss > 0 and self.rng.random() < self.cfg.loss:
            return (False, t)                        # random loss
        lat = 0.0
        if self.cfg.max_latency > 0:
            lat = self.rng.uniform(self.cfg.min_latency, self.cfg.max_latency)
        if self.cfg.reorder > 0 and self.rng.random() < self.cfg.reorder:
            # add an independent jitter spike that can push this message past a later one
            lat += self.rng.uniform(0, max(self.cfg.max_latency, 0.05) * 4)
        return (True, t + lat)


def simulate(events, cfg: FaultConfig):
    """Pure fault simulation. `events`: iterable of (t_send, src, dst, payload) in send order.
    Returns the DELIVERED events as a list of (t_deliver, src, dst, payload), sorted by delivery
    time (ties broken by original send order) — i.e. the order a receiver actually observes.
    Deterministic given cfg.seed."""
    model = FaultModel(cfg)
    delivered = []
    for i, (t, src, dst, payload) in enumerate(events):
        ok, dt = model.decide(t, src, dst)
        if ok:
            delivered.append((dt, i, src, dst, payload))
    delivered.sort(key=lambda e: (e[0], e[1]))
    return [(dt, src, dst, payload) for (dt, i, src, dst, payload) in delivered]


def delivery_stats(events, delivered):
    """Summary metrics for a simulated run (used by tests + endurance reports)."""
    sent = len(list(events)) if not isinstance(events, list) else len(events)
    got = len(delivered)
    return {"sent": sent, "delivered": got, "dropped": sent - got,
            "loss_rate": (sent - got) / sent if sent else 0.0}


# --------------------------------------------------------------------------------------
# Live asyncio adapter: an optional fault layer the soak harness can insert between a
# validator's outbound queue and the socket writer. Still APPLICATION-LEVEL (see header).
# --------------------------------------------------------------------------------------
class AsyncFaultChannel:
    """Wrap an async `send(obj)` callable with loss/latency/partition for a given (src -> dst).
    Used by run_bft_net when --faults is supplied. Deterministic per (seed, src, dst)."""
    def __init__(self, cfg: FaultConfig, src: str, clock):
        self.model = FaultModel(cfg); self.src = src; self.clock = clock

    async def relay(self, dst: str, obj, raw_send):
        import asyncio
        t = self.clock()
        ok, dt = self.model.decide(t, self.src, dst)
        if not ok:
            return False                              # dropped
        delay = max(0.0, dt - t)
        if delay > 0:
            await asyncio.sleep(delay)
        await raw_send(obj)
        return True
