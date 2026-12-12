"""
proto.test_faultnet — application-level fault-injection model (Phase IX §4-5).
Run: python -m proto.test_faultnet

Verifies the four conditions (loss, latency, reordering, partition) are injected correctly and
deterministically, and that the module is explicitly marked application-level (NOT kernel netem).
"""
import unittest
from .faultnet import FaultConfig, FaultModel, simulate, delivery_stats, LEVEL, KERNEL_EFFECTS_COVERED


def _mesh(nodes, n_rounds):
    """Every node sends to every other node, n_rounds times; integer send clock."""
    ev = []
    t = 0
    for _ in range(n_rounds):
        for s in nodes:
            for d in nodes:
                if s != d:
                    ev.append((float(t), s, d, (s, d, t)))
        t += 1
    return ev


class TestFaultModel(unittest.TestCase):
    def test_level_is_application_not_kernel(self):
        # item 5: the distinction must be machine-checkable, not just prose
        self.assertEqual(LEVEL, "application")
        self.assertEqual(KERNEL_EFFECTS_COVERED, ())

    def test_loss_rate_approximates_config(self):
        ev = _mesh(["a", "b", "c", "d"], 500)        # 6000 directed messages
        out = simulate(ev, FaultConfig(loss=0.3, seed=1))
        st = delivery_stats(ev, out)
        self.assertAlmostEqual(st["loss_rate"], 0.3, delta=0.03)
        self.assertGreater(st["delivered"], 0)

    def test_zero_loss_delivers_all(self):
        ev = _mesh(["a", "b", "c"], 100)
        out = simulate(ev, FaultConfig(seed=5))
        self.assertEqual(len(out), len(ev))

    def test_latency_within_bounds(self):
        ev = _mesh(["a", "b"], 200)
        out = simulate(ev, FaultConfig(min_latency=0.1, max_latency=0.5, seed=2))
        self.assertEqual(len(out), len(ev))           # latency never drops
        for (dt, s, d, (ss, dd, t)) in out:
            self.assertGreaterEqual(dt, t + 0.1 - 1e-9)
            self.assertLessEqual(dt, t + 0.5 + 1e-9)

    def test_reordering_occurs(self):
        # with high variable latency + reorder jitter, same-pair messages arrive out of send order
        ev = [(float(i), "a", "b", i) for i in range(200)]
        out = simulate(ev, FaultConfig(min_latency=0.0, max_latency=0.5, reorder=0.5, seed=3))
        payload_order = [p for (_dt, _s, _d, p) in out]
        self.assertNotEqual(payload_order, sorted(payload_order), "expected some reordering")
        self.assertEqual(sorted(payload_order), list(range(200)))   # none lost

    def test_partition_blocks_cross_group_only(self):
        nodes = ["a", "b", "c", "d"]
        # a,b | c,d split for t in [0,5)
        cfg = FaultConfig(partitions=[(0.0, 5.0, ["a", "b"], ["c", "d"])], seed=0)
        ev = _mesh(nodes, 10)                          # t=0..9
        out = simulate(ev, cfg)
        for (dt, s, d, (ss, dd, t)) in out:
            if t < 5:
                cross = ({s, d} == {"a", "c"} or {s, d} == {"a", "d"}
                         or {s, d} == {"b", "c"} or {s, d} == {"b", "d"})
                self.assertFalse(cross, f"cross-partition delivery leaked at t={t}: {s}->{d}")
        # after the window, cross-group delivery resumes
        late_cross = [e for e in out if e[3][2] >= 5 and
                      ({e[1], e[2]} == {"a", "c"})]
        self.assertTrue(late_cross, "cross-group traffic must resume after the partition heals")

    def test_determinism(self):
        ev = _mesh(["a", "b", "c"], 50)
        cfg = lambda: FaultConfig(loss=0.2, min_latency=0.01, max_latency=0.2, reorder=0.3, seed=7)
        self.assertEqual(simulate(ev, cfg()), simulate(ev, cfg()))

    def test_self_delivery_never_faults(self):
        m = FaultModel(FaultConfig(loss=1.0, seed=0))   # drop everything...
        ok, dt = m.decide(0.0, "a", "a")                # ...except self
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
