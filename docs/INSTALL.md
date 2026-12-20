# Install

The wallet and node are Python programs. They run on **Linux and macOS**. On Windows, use
[WSL](https://learn.microsoft.com/windows/wsl/install) (Ubuntu) and follow the Linux steps
inside it.

## Requirements

- Python **3.12** (the version the tests ran with; newer versions are expected to work but are
  untested).
- `git`.
- Free disk space: a node warns below 10 GB free and stops cleanly below 2 GB free (both
  adjustable, see [Running a node](NODE.md#disk-space)). The wallet alone needs almost none.

## Steps

```sh
git clone https://github.com/gendpaul/cairn.git
cd cairn
git checkout phase10-admission        # until a release includes the node program

python3 -m venv .venv
. .venv/bin/activate
pip install -r proto/requirements.txt
```

`proto/requirements.txt` pins the two libraries the release code needs:
`cryptography` (TLS, keystore encryption, ML-KEM-768 connection keys) and `pqcrypto`
(ML-DSA-44 signatures).

All later commands assume you are in the `cairn` folder with the virtual environment active
(`. .venv/bin/activate` in each new terminal).

## Check it works

```sh
python -m proto.wallet
```

prints the wallet's help. To run the wallet and node tests (a few minutes):

```sh
python -m proto.test_wallet_tls
python -m proto.test_cairn_node
```

Each ends with `OK`.
