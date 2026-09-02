# Contributing to Cairn

Cairn is a commons — it's meant to be built and carried by many hands. Contributions
of code, review, documentation, and node operation are all welcome.

## Getting set up

```bash
pip install -r requirements.txt        # only dependency: cryptography
python -m unittest discover -s tests   # run the test suite
python scripts/evidence.py             # the "evidence harness" (design vs. real failures)
python scripts/fuzz.py                 # property-based fuzzing
```

## What we value in a change

- **Tests.** Every behavioural change comes with tests. The suite is standard-library
  `unittest` (no dependencies) plus a fuzz harness that asserts core invariants.
- **Determinism.** Consensus code must be integer-exact and reproducible across
  machines — no floating point in anything that decides election, rewards, or
  finality. If your change touches consensus, `python scripts/fuzz.py` must stay
  clean and every node must reproduce the same state root.
- **Honesty about limits.** If something is a simplification or a known gap, say so
  in the code and docs, the way the rest of the codebase does. See `LESSONS.md` and
  `SECURITY_REVIEW.md` for the tone.
- **Small, focused pull requests** with a clear description of the problem and the
  approach.

## Security

Please do **not** open public issues for security vulnerabilities. See
[`SECURITY.md`](SECURITY.md) for responsible disclosure.

## Governance

Cairn's protocol parameters are changed on-chain by stewardship-weighted governance,
not by any single maintainer. Code contributions are reviewed on merit; protocol
changes ultimately answer to the stewards.

## License

By contributing, you agree that your contributions are licensed under the project's
MIT License (see [`LICENSE`](LICENSE)).
