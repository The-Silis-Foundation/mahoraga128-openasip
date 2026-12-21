#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Parameterized Mahoraga compiler driver (decoupled from VHDL scraping).

Accepts an optional --archfile JSON plus direct CLI overrides for bus/FU counts,
XLEN, divider enable, and indirect RF addressing. Generates OpenASIP artifacts
(.adf / .opp / .idf / arch_resolved.json), emits matching VHDL generic maps on
demand, and optionally drives tcecc -> tpef_to_mahoraga.py -> mahoraga_asm.py.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))
import idf_compiler_maker as icm  # noqa: E402

DEFAULT_ARCH: Dict[str, Any] = {
    "bus_count": 8,
    "alu_count": 2,
    "lsu_count": 2,
    "shift_count": 1,
    "mul_count": 1,
    "xlen": 32,
    "div_en": True,
    "rf_indirect_en": True,
    "rf_a_size": 32,
    "rf_b_size": 32,
    "bool_rf_size": 2,
    "alu_latency": 2,
    "bundle_w": 128,
    "priv_en": False,
    "mmu_en": False,
    "tlb_entries": 16,
}

# Hard encoding ceiling of Mahoraga v0.5.1 fixed 128-bit instruction bundle:
# FMT=01 uses 82 move bits (BUS0..BUS7) + 2-bit IMM_LUT = 84/84 payload bits.
MAX_128B_BUSES = 8


def format_vhdl_generics(cfg: Dict[str, Any]) -> str:
    div_b = "true" if cfg["div_en"] else "false"
    ind_b = "true" if cfg["rf_indirect_en"] else "false"
    priv_b = "true" if cfg.get("priv_en", False) else "false"
    mmu_b = "true" if cfg.get("mmu_en", False) else "false"
    return "\n".join([
        f"-- mahoraga_pkg.vhd constants (compile-time):",
        f"--   XLEN         => {cfg['xlen']}",
        f"--   NUM_BUSES    => {cfg['bus_count']}",
        f"--   N_ALU_SWAR   => {cfg['alu_count']}",
        f"--   N_LSU        => {cfg['lsu_count']}",
        f"--   N_SHIFT_PERM => {cfg['shift_count']}",
        f"--   N_MUL_DIV    => {cfg['mul_count']}",
        "generic map (",
        f"  G_FU_DIV_EN      => {div_b},",
        f"  G_RF_INDIRECT_EN => {ind_b},",
        f"  G_ALU_LATENCY    => {cfg.get('alu_latency', 2)},",
        f"  G_BUNDLE_W       => {cfg.get('bundle_w', 128)},",
        f"  G_PRIV_EN        => {priv_b},",
        f"  G_MMU_EN         => {mmu_b},",
        f"  G_TLB_ENTRIES    => {cfg.get('tlb_entries', 16)}",
        ")",
    ])


def main() -> int:
    ap = argparse.ArgumentParser(description="Parameterized Mahoraga C compiler driver")
    ap.add_argument("--archfile", type=Path, default=None, help="Base architecture JSON file")
    ap.add_argument("--buscount", type=int, default=None, help="Transport bus count (128b encoding max: 8)")
    ap.add_argument("--alucount", type=int, default=None, help="ALU_SWAR FU count")
    ap.add_argument("--lsucount", type=int, default=None, help="LSU FU count")
    ap.add_argument("--shiftcount", type=int, default=None, help="SHIFT_PERM FU count")
    ap.add_argument("--mulcount", type=int, default=None, help="MUL_DIV FU count")
    ap.add_argument("--xlen", type=int, choices=[32, 64], default=None, help="Datapath width in bits")
    ap.add_argument("--div", dest="div_en", action="store_true", default=None, help="Enable hardware DIV/REM")
    ap.add_argument("--no-div", dest="div_en", action="store_false", help="Disable hardware DIV/REM")
    ap.add_argument("--rf-ind", dest="rf_ind_en", action="store_true", default=None, help="Enable RF_IND indirect indexing")
    ap.add_argument("--no-rf-ind", dest="rf_ind_en", action="store_false", help="Disable RF_IND indirect indexing")
    ap.add_argument("--alu-lat", dest="alu_latency", type=int, choices=[1, 2], default=None, help="ALU_SWAR pipeline latency in cycles (1 or 2)")
    ap.add_argument("--bundle-w", dest="bundle_w", type=int, choices=[64, 128], default=None, help="Instruction bundle width in bits (64 requires bus_count<=4)")
    ap.add_argument("--priv", dest="priv_en", action="store_true", default=None, help="Enable M/S/U privilege modes and precise traps (G_PRIV_EN=true)")
    ap.add_argument("--no-priv", dest="priv_en", action="store_false", help="Disable privilege/trap logic (G_PRIV_EN=false)")
    ap.add_argument("--mmu", dest="mmu_en", action="store_true", default=None, help="Enable Sv32 MMU/TLB (implies --priv)")
    ap.add_argument("--no-mmu", dest="mmu_en", action="store_false", help="Disable Sv32 MMU/TLB (G_MMU_EN=false)")
    ap.add_argument("--smt", dest="smt_en", action="store_true", default=None, help="Enable Option C Split/Merge TTA-SMT (G_SMT_EN=true)")
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "build" / "compiler_param", help="Output directory")
    ap.add_argument("--emit-vhdl-generics", action="store_true", help="Print matching mahoraga_core VHDL generic map")
    ap.add_argument("--adf-only", action="store_true", help="Allow generating ADF for >8-bus exploration (skip 128b check)")
    ap.add_argument("--compile", nargs="+", metavar="SRC", help="Compile C/C++ sources via OpenASIP tcecc")
    ap.add_argument("-o", "--output", type=Path, default=None, help="Output file prefix or .tpef path")
    ap.add_argument("-O3", action="store_true", help="Enable -O3 optimization")
    ap.add_argument("--intrinsics", action="store_true", help="Define __MAHORAGA__=1 for mahoraga_intrinsics.h")
    args = ap.parse_args()

    cfg: Dict[str, Any] = dict(DEFAULT_ARCH)
    if args.archfile is not None:
        cfg.update(json.loads(args.archfile.read_text()))

    if args.buscount is not None:
        cfg["bus_count"] = args.buscount
    if args.alucount is not None:
        cfg["alu_count"] = args.alucount
    if args.lsucount is not None:
        cfg["lsu_count"] = args.lsucount
    if args.shiftcount is not None:
        cfg["shift_count"] = args.shiftcount
    if args.mulcount is not None:
        cfg["mul_count"] = args.mulcount
    if args.xlen is not None:
        cfg["xlen"] = args.xlen
    if args.div_en is not None:
        cfg["div_en"] = args.div_en
    if args.rf_ind_en is not None:
        cfg["rf_indirect_en"] = args.rf_ind_en
    if args.alu_latency is not None:
        cfg["alu_latency"] = args.alu_latency
    if args.bundle_w is not None:
        cfg["bundle_w"] = args.bundle_w
    if cfg.get("bundle_w", 128) == 64 and cfg["bus_count"] > 4:
        print(f"[mahoraga_cc] ERROR: --bundle-w 64 requires --buscount <= 4 (got {cfg['bus_count']}).", file=sys.stderr)
        return 2
    if args.priv_en is not None:
        cfg["priv_en"] = args.priv_en
    if args.mmu_en is not None:
        cfg["mmu_en"] = args.mmu_en
        if args.mmu_en:
            cfg["priv_en"] = True

    if cfg["bus_count"] > MAX_128B_BUSES and not args.adf_only:
        print(
            f"[mahoraga_cc] ERROR: bus_count={cfg['bus_count']} exceeds the 128-bit v0.5.1 "
            f"encoding ceiling (max {MAX_128B_BUSES} buses; FMT=01 uses 82 move + 2 IMM_LUT = 84/84 payload bits). "
            f"Pass --adf-only for wider-bundle ADF exploration.",
            file=sys.stderr,
        )
        return 2

    resolved = icm.generate_from_cfg(cfg, args.out_dir, str(args.archfile) if args.archfile else "cli-flags")
    resolved["bundle_w"] = cfg.get("bundle_w", 128)
    if args.smt_en:
        resolved["smt_en"] = True
    arch_json = args.out_dir / "arch_resolved.json"
    adf_path = args.out_dir / "mahoraga.adf"

    if args.emit_vhdl_generics:
        print(format_vhdl_generics(resolved))

    if not args.compile:
        return 0

    if not args.output:
        ap.error("--compile requires -o <out_prefix_or_tpef>")

    tcecc = shutil.which("tcecc")
    wrapper = SCRIPT_DIR / "openasip_run.sh"
    if not tcecc and wrapper.exists():
        tcecc = str(wrapper)
    if not tcecc:
        print("[mahoraga_cc] ERROR: tcecc not found.", file=sys.stderr)
        return 1

    out_str = str(args.output)
    tpef_path = args.output if out_str.endswith(".tpef") else Path(out_str + ".tpef")
    tpef_path.parent.mkdir(parents=True, exist_ok=True)
    cmd: List[str] = [tcecc]
    if tcecc == str(wrapper):
        cmd.append("tcecc")
    cmd += [
        "--little-endian",
        "-a", str(adf_path),
        *(["-D__MAHORAGA__=1"] if args.intrinsics else []),
        "-I", str(SCRIPT_DIR),
        *(["-O3", "--unroll-threshold=600"] if args.O3 else ["-O2"]),
        *[str(Path(s)) for s in args.compile],
        "-o", str(tpef_path),
    ]
    print("[mahoraga_cc] Running:", " ".join(cmd))
    res = subprocess.run(cmd, check=False)
    if res.returncode != 0:
        return res.returncode

    if out_str.endswith(".tpef"):
        return 0

    s_path = Path(out_str + ".s")
    dmem_path = Path(out_str + "_dmem.hex")
    imem_path = Path(out_str + "_imem.hex")
    lres = subprocess.run(
        [
            sys.executable, str(SCRIPT_DIR / "tpef_to_mahoraga.py"),
            str(tpef_path), "-a", str(adf_path), "-o", str(s_path),
            "--dmem", str(dmem_path), "--archfile", str(arch_json),
        ],
        check=False,
    )
    if lres.returncode != 0:
        return lres.returncode

    ares = subprocess.run(
        [
            sys.executable, str(REPO_ROOT / "tools" / "asm" / "mahoraga_asm.py"),
            str(s_path), "-o", str(imem_path), "--archfile", str(arch_json),
        ],
        check=False,
    )
    return ares.returncode


if __name__ == "__main__":
    sys.exit(main())
