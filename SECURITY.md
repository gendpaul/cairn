# Security policy

## Status

Cairn is pre-launch. No public network is running, and no main network exists. The code has
**not had an external security audit**. Do not use it to hold anything of value.

The developers have reviewed the code themselves, including a systematic review against the
historical record of attacks on cryptocurrencies (consensus halts, replay, signature and key
handling, transaction-pool abuse, address poisoning, long-range attacks and others). The issues
that review found were fixed and tested. Self-review is not a substitute for independent review,
and there will be problems it missed.

## Scope

In scope: the reference client in `proto/` on the `phase10-admission` branch of
https://github.com/gendpaul/cairn, its documentation in `docs/`, and the protocol it implements:

- consensus and finality (proposals, votes, certificates, rounds, the double-sign guard);
- validator admission, jailing and slashing;
- the issuance schedule, the 100,000,000 CRN cap and supply accounting;
- transactions, the waiting-transaction pool and block contents;
- signatures (ML-DSA-44 through liboqs), addresses and key files;
- the peer transport (TLS 1.3 with the ML-DSA identity greeting and the ML-KEM-768 layer, which is
  Cairn's own code), peer discovery and sync;
- checkpoints and the weak-subjectivity check;
- the node program, the command-line and desktop wallets, and the test-network faucet.

Out of scope: the `cairn/` directory (a 2026-09 prototype that is not the release code), research
branches such as `program-h`, and third-party libraries themselves (liboqs, OpenSSL,
`cryptography`). A problem in a library should be reported to that project; a note to us about
how it affects Cairn is welcome too.

Of most interest: anything that could finalize two conflicting blocks, halt a network, mint past
the schedule or the cap, move or burn funds without the owner's key, slash an honest validator,
replay a transaction or vote across networks, leak a key, or let a peer read or alter encrypted
traffic.

## Reporting a vulnerability

Please report privately. Do not open a public issue or pull request that reveals an exploit.

- Email: `dpaulgenesis@proton.me`
- Include what is affected (file, commit or release), what an attacker can do, and how to
  reproduce it, if you can.
- Please allow reasonable time for a fix before you disclose publicly.

## Bug bounty

There is no bug bounty at present. Whether one is offered later, and on what terms, has not been
decided.

## After a report

What happens next, including how a fix is released and when the problem is disclosed, is in
[Upgrades and emergencies](docs/UPGRADES.md#emergencies).
