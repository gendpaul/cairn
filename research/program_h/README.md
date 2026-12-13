# Program H: experimental cryptography (research only)

**Status: EXPERIMENTAL. NOT VALIDATED. NOT INTEGRATED.**

Phase IX Part III §18: proof-of-concept implementations are kept in a separate directory on a
separate branch (`program-h`). Nothing here is imported by `cairn/` or `proto/`, and nothing here may
enter consensus, the wallet or any release candidate. All keys are generated fresh, test-only and
discarded; all data is synthetic.

Rules followed by every PoC:

- Report **measured** numbers only, labelled with the machine and date. Projected or extrapolated
  figures are labelled as such and kept apart from measurements.
- New security assumptions are marked **UNVALIDATED**. No proof is claimed that has not been written
  out and checked.
- A negative result is a result. "This does not help Cairn at its scale" is recorded, not buried.

| PoC | Hypothesis | Question |
|---|---|---|
| `poc/compact_cert.py` | H5 / H-D | Does a hash-based compact certificate (Micali et al., S&P 2021) beat plain ML-DSA-44 concatenation at Cairn's validator-set sizes, and what happens to accountability? |
| `poc/ecc.py` | H-C | Size/time of hash-only (SLH-DSA) epoch checkpoint certificates vs per-block ML-DSA certificates |
| `poc/pcas.py` | H-A | What survives a total ML-DSA break with pre-committed hash-based succession keys? |
| `poc/mhv.py` | C-8 (new) | Can monetary conservation of pruned history be verified from epoch net deltas alone (epoch-tagged offline memory checking), and what is lost vs full replay? |
| `poc/fsecc.py` | C-9 / H-E | Epoch-indexed forward-secure WOTS+ checkpoint signatures: size, forward security, forgeability after equivocation |
| `poc/quorum_alt.py` | H5 follow-up | Compact-certificate crossover model, committee sampling bounds, signature-scheme measurements, amortised re-certification |

Run (WSL, soak venv's `pqcrypto`), always resource-limited:
`nice -n 19 taskset -c 14,15 python -m research.program_h.poc.<name>` (`mhv` also accepts `small` and `sparse`;
`fsecc` accepts `small`). Results: `results/poc_<name>_<date>.jsonl`. Reports: `G:/NewWorld/audit/program_h/`.
