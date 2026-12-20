# Install

The wallet and node are Python programs. They run on **Linux and macOS**. On Windows, use
[WSL](https://learn.microsoft.com/windows/wsl/install) (Ubuntu) and follow the Linux steps
inside it.

## Requirements

- Python **3.12** (the version the tests ran with; newer versions are expected to work but are
  untested).
- `git`.
- A C compiler, `make` and CMake 3.18 or newer, to build the signature library once:
  - Ubuntu/Debian: `sudo apt install build-essential cmake git python3-venv`
  - macOS: `xcode-select --install` (compiler and make), then `brew install cmake`
  - Without admin rights, or with an older CMake: run `pip install cmake` inside the virtual
    environment (after the `python3 -m venv` step below).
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

`proto/requirements.txt` pins `cryptography` (TLS, keystore encryption, ML-KEM-768 connection keys).

Signatures use **liboqs 0.17.0** (Open Quantum Safe), a C library that pip cannot install. Build
it once into the virtual environment (about a minute):

```sh
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git ../liboqs-0.17.0
git -C ../liboqs-0.17.0 rev-parse HEAD   # must print 53cad902c0e2b9104de2497c0cf2c86d1f6a2b83
cmake -S ../liboqs-0.17.0 -B ../liboqs-0.17.0/build -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF \
      -DOQS_ALGS_ENABLED=STD -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_INSTALL_PREFIX="$VIRTUAL_ENV"
cmake --build ../liboqs-0.17.0/build --parallel 4
cmake --install ../liboqs-0.17.0/build
python -c "from proto import crypto_core; print(crypto_core.BACKEND_NAME)"   # liboqs 0.17.0
```

What the options do: a release build of the shared library; `OQS_DIST_BUILD=ON` makes it run on
any CPU of the architecture and pick the fast (AVX2) code at run time when the CPU has it;
`OQS_USE_OPENSSL=OFF` uses liboqs's own hash code, so it does not depend on the system OpenSSL;
`OQS_ALGS_ENABLED=STD` builds only the NIST-standardized algorithms. The library lands in
`.venv/lib/` (`liboqs.so` on Linux, `liboqs.dylib` on macOS), where Cairn finds it. To use a
liboqs installed elsewhere, set `CAIRN_LIBOQS` to the full path of the library file. Cairn
refuses to start if it finds no liboqs, or one older than 0.17.0. The macOS steps are the same
but were not tested on a Mac.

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
