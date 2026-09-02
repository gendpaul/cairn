# Security Policy

## Our approach: open scrutiny, not a rubber stamp

Cairn takes the Bitcoin path to security: **open the code, invite the world to attack
it, and let real value accrue only after it has been battle-tested.** We do not treat
a paid audit as a substitute for that — but we also don't pretend the code is
flawless. No non-trivial consensus code ever has been (Bitcoin itself once had a bug
that minted 184 billion BTC).

What we *do* claim: there are **no known outstanding vulnerabilities**, the consensus
core is covered by a large test suite and a property-based fuzz harness, and every
issue found so far — including several real ones — is fixed and documented in
[`SECURITY_REVIEW.md`](SECURITY_REVIEW.md).

What we ask: **help us find what we missed.** That is the whole point of doing this
in the open.

**Do not secure real value on a build that has not been battle-tested.** Treat early
releases as experimental.

## Reporting a vulnerability

Please report vulnerabilities **privately** — do not open a public issue or PR that
reveals an exploit.

- Contact: `security@<project-domain>` *(set to a monitored, project-controlled
  address before launch)*.
- Include a description, affected component, and a reproduction if possible.
- Please allow reasonable time for a fix before public disclosure.

Highest-priority areas: anything that breaks **supply conservation**, **finality
safety** (a finalized checkpoint being reverted), **steward-election fairness**, or
the **hand-rolled cryptography** (the ECVRF over edwards25519 — the most likely place
for a subtle, serious bug).

## Bug bounty

Once a network is live, a bounty rewards responsibly-disclosed vulnerabilities, scaled
to severity. This is cheaper and more in the project's spirit than a corporate audit,
and it aligns the incentives of the best possible reviewers with the health of the
chain. *(Bounty scope and amounts to be published at launch.)*

## Known limitations

Documented openly in [`SECURITY_REVIEW.md`](SECURITY_REVIEW.md) and `LESSONS.md`,
including: the reference ECVRF is **not constant-time** (a native, audited library is
the right production step), and full **Sybil resistance** depends on an external
proof-of-personhood source. These are named, not hidden — and they are exactly the
kind of thing open review should press on.
