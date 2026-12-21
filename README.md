# Bare-Metal OpenASIP / TCE Compiler for Mahoraga (`mahoraga128-openasip`)

[![Mahoraga128 RTL](https://img.shields.io/badge/RTL-mahoraga128-1f6feb?style=flat-square&logo=github)](https://github.com/The-Silis-Foundation/mahoraga128)
[![LLVM / Clang-24](https://img.shields.io/badge/Compiler-llvm--mahoraga128-0969da?style=flat-square&logo=llvm)](https://github.com/The-Silis-Foundation/llvm-mahoraga128)
[![Linux 7.4 Port](https://img.shields.io/badge/Linux-7.4.0--rc7--mahoraga64-238636?style=flat-square&logo=linux)](https://github.com/The-Silis-Foundation/mahoraga128-linux)
[![License](https://img.shields.io/badge/License-Apache--2.0-lightgrey?style=flat-square)](LICENSE)

Bare-metal **OpenASIP / TCE** compiler bridge, machine description generator (`ADF`/`OPP`/`IDF`), behavioral OSAL plugin, and `.tpef` → Mahoraga assembly lowering toolchain used in early **Mahoraga TTA-SWAR** architecture co-design and bare-metal bring-up.

> **Relationship to the native LLVM/Linux stack:**  
> This repository preserves the standalone **bare-metal OpenASIP/TCE** flow (32-bit/multi-bus TTA exploration, `ttasim` golden verification, and custom SWAR/bitmanip intrinsics). For the newer **64-bit native LLVM/Clang-24 + LLD** compiler targeting `musl-1.2.5`, `BusyBox 1.36.1`, and `Linux 7.4.0-rc7`, use [`llvm-mahoraga128`](https://github.com/The-Silis-Foundation/llvm-mahoraga128) and [`mahoraga128-linux`](https://github.com/The-Silis-Foundation/mahoraga128-linux).

---

## Contents

| File | Purpose |
| :--- | :--- |
| `idf_compiler_maker.py` | Generates `mahoraga.adf`, `mahoraga.opp`, `mahoraga.idf`, and `mahoraga.json` from parameterized machine config / `mahoraga_pkg.vhd`. |
| `mahoraga_cc.py` | Runtime-parameterized CLI driver (`--archfile` / `--buscount` / `--alucount` / `--lsucount` / `--xlen`) wrapping `tcecc`, `tcedisasm`, and `tpef_to_mahoraga.py`. |
| `tpef_to_mahoraga.py` | Lowers OpenASIP `.tpef` schedules into hazard-safe Mahoraga TTA bundles (`FMT=00/01/10`, `RF_A`/`RF_B`, native `BOOL_RF` guards, delay slots, DMEM hex). |
| `mahoraga_osal.cc` | Behavioral OSAL definitions (`PEXT`, `BEXT`, `BINS`, `SWAR_*`, `ZIP`/`UNZIP`, `DOT8`, `MAC`, `CLZ`, `POPCNT`) compiled via `buildopset` for `ttasim`. |
| `mahoraga_intrinsics.h` | C intrinsics header for bare-metal SWAR/bitmanip kernels. |
| `openasip_run.sh` | Wrapper script invoking native `tcecc`/`tcedisasm` or the local `mahoraga-openasip:local` Docker container. |
| `examples/` | Smoke (`smoke_c.c`) and intrinsics (`intrinsics_c.c`) C examples. |

---

## Usage

Generate machine description and compile a bare-metal C program (requires OpenASIP/TCE tools natively or via `mahoraga-openasip:local` Docker image):

```bash
# Parameterized driver
python3 mahoraga_cc.py examples/smoke_c.c -o build/smoke -O3 \
  --buscount 8 --alucount 2 --lsucount 2 --shiftcount 1 --mulcount 1 --xlen 32

# Direct ADF/OPP generator + compile bridge (inside mahoraga128 layout)
python3 idf_compiler_maker.py --compile examples/intrinsics_c.c -o build/intrinsics -O3 --intrinsics
```
