# Pufferfish

Pufferfish is a prototype sharding blockchain that executes each cross-shard transaction in a single stateless task. A two-stage state-aware transaction scheduler assigns transactions to committees and selects subtrees for collaborative intra-shard state construction. The system publishes a snapshot atomically after verification and storage complete. A replacement committee can take over a stalled task while preserving downstream certificates.

## Requirements

- Go 1.22 or later, a C toolchain and GNU Make
- Python 3.11 or 3.12 for analysis
- PyCryptodome for new measurements
- Linux x86-64 with Bash, GNU coreutils, findutils and patch for the full experiment

The reference experiments used Go 1.26.1 and Python 3.12.3 on eight physical P-cores of an Intel Core i9-14900KF. The driver uses four Go workers per process. On hybrid Linux systems it uses `taskset` to select one thread per available P-core. On other hosts it inherits the CPU affinity. The short run also supports macOS.

## Layout

- [benchmark/](benchmark/) contains the Go implementation, the Folium and Porygon baselines and the experiment drivers.
- [results/](results/) contains the main measurements and the two scheduling variants.
- [analysis/](analysis/) contains the statistical analysis and plotting code.
- [scripts/](scripts/) contains the input downloader.

## Build and test

```sh
make build
make test
```

The executable is written to `out/pufferfish`.

## Experiments

Recompute statistics and generate TeX tables and plots from the included measurements with the Python standard library.

```sh
make reproduce
```

The output directory is `out/reproduced/`. To run new experiments, install the Python dependency in an active virtual environment.

```sh
python3 -m pip install pycryptodome
make smoke
make full
```

Both runs fetch a fixed [BlockEmulator revision](https://github.com/HuangLab-SYSU/block-emulator/tree/ef9d18024179f6949a655e76a1e5cf60d9fbc1e4) and its Ethereum transaction trace into `data/block-emulator/`. Set `BLOCKEMULATOR_DIR` to use an existing copy. The native processes communicate over loopback.

The short run writes to `out/smoke/`. The full run recalibrates the service times and writes to `out/full-<RUN_ID>/`. Each run needs a fresh directory. Use `make clean` to remove generated outputs. The input cache is retained.

The three systems use native Keccak-256 for commitments and authenticated state. The discrete-event clock uses measured service times. Input files and archives use SHA-256 checksums.

## License

[MIT](LICENSE). See [NOTICE](NOTICE) for third-party software and data.
