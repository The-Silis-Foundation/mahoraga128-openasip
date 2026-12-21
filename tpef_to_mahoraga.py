#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Mahoraga v0.4 - OpenASIP (.tpef) -> Mahoraga Assembly (.s) + DMEM (.hex) Lowering Bridge

Lowers OpenASIP compiled TPEF programs (via tcedisasm -s) into runnable
Mahoraga v0.4 128-bit bundle assembly for tools/asm/mahoraga_asm.py:
  - Extracts DATA sections (DA blocks) into 32-bit little-endian DMEM hex words
  - Reorders OpenASIP's 1 delay slot before JUMP/CALL (matching Mahoraga's 0-delay-slot squash)
  - Lowers BOOL_RF.0 / BOOL_RF.1 predicates via r62/r63 + ALU0 Z/NZ guards
  - Lowers GCU.ra reads via CSR_RD(0x02) -> GCU0.CSR
  - Assigns RFR0..RFR3 and allocates BUS0..BUS7 using mahoraga_asm.py's exact socket tables
  - Splits multi-immediate, bus-conflict, and mixed-LANE cycles while remapping all branch targets
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(REPO_ROOT / "tools" / "asm"))

import mahoraga_asm as masm  # noqa: E402

DEFAULT_ADF = REPO_ROOT / "build" / "compiler" / "mahoraga.adf"

# OpenASIP opname -> (Mahoraga opname, required LANE)
OP_MAP: Dict[str, Tuple[str, str]] = {
    "ADD": ("ADD", "1X32"),
    "SUB": ("SUB", "1X32"),
    "AND": ("AND", "1X32"),
    "IOR": ("OR", "1X32"),
    "OR": ("OR", "1X32"),
    "XOR": ("XOR", "1X32"),
    "EQ": ("CMP_EQ", "1X32"),
    "GT": ("CMP_GTS", "1X32"),
    "GTU": ("CMP_GTU", "1X32"),
    "LT": ("CMP_LTS", "1X32"),
    "LTU": ("CMP_LTU", "1X32"),
    "SWAR_ADD8_SAT": ("ADD_SAT", "4X8"),
    "SWAR_ADD16_SAT": ("ADD_SAT", "2X16"),
    "SWAR_CMP_EQ8": ("CMP_EQ", "4X8"),
    "SHL": ("SLL", "1X32"),
    "SHR": ("SRA", "1X32"),
    "SHRU": ("SRL", "1X32"),
    "ROL": ("ROL", "1X32"),
    "ROR": ("ROR", "1X32"),
    "PEXT": ("PEXT", "1X32"),
    "BEXT": ("BEXT", "1X32"),
    "BINS": ("BINS", "1X32"),
    "ZIP": ("ZIP", "1X32"),
    "UNZIP": ("UNZIP", "1X32"),
    "POPCNT": ("POPCNT", "1X32"),
    "CLZ": ("CLZ", "1X32"),
    "MUL": ("MUL", "1X32"),
    "MAC": ("MAC", "1X32"),
    "DOT8": ("DOT", "4X8"),
    "DIV": ("DIV", "1X32"),
    "DIVU": ("DIVU", "1X32"),
    "MOD": ("REM", "1X32"),
    "MODU": ("REMU", "1X32"),
    "LDW": ("LD_W", "1X32"),
    "LD32": ("LD_W", "1X32"),
    "LDH": ("LD_H", "1X32"),
    "LD16": ("LD_H", "1X32"),
    "LDHU": ("LD_HU", "1X32"),
    "LDU16": ("LD_HU", "1X32"),
    "LDQ": ("LD_B", "1X32"),
    "LD8": ("LD_B", "1X32"),
    "LDQU": ("LD_BU", "1X32"),
    "LDU8": ("LD_BU", "1X32"),
    "STW": ("ST_W", "1X32"),
    "ST32": ("ST_W", "1X32"),
    "STH": ("ST_H", "1X32"),
    "ST16": ("ST_H", "1X32"),
    "STQ": ("ST_B", "1X32"),
    "ST8": ("ST_B", "1X32"),
    "JUMP": ("JUMP", "1X32"),
    "CALL": ("CALL", "1X32"),
}


def run_openasip_tool(tool: str, args: List[str]) -> str:
    exe = shutil.which(tool)
    cmd = [exe, *args] if exe else [str(SCRIPT_DIR / "openasip_run.sh"), tool, *args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{tool} failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")
    return res.stdout


def parse_tcedisasm_sections(disasm_text: str) -> Tuple[List[Dict], Dict[str, int], List[int]]:
    """
    Parse `tcedisasm -s` output into:
      - instructions: list of {"labels": [...], "proc": str|None, "moves": [...]}
      - label_to_idx: map of label name -> instruction index
      - dmem_bytes: flat byte list from DATA data 0 section
    """
    instructions: List[Dict] = []
    label_to_idx: Dict[str, int] = {}
    dmem_bytes: List[int] = []

    section = None
    cur_proc = None
    pending_labels: List[str] = []

    for raw in disasm_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("CODE "):
            section = "CODE"
            continue
        if line.startswith("DATA "):
            section = "DATA"
            continue

        if section == "DATA":
            # Format: "DA 4" (zero/init count) or "1:0xff" or "4:0x00"
            m_da = re.match(r"^DA\s+(\d+)\s*;?$", line)
            if m_da:
                # DA N without explicit bytes means N zero bytes if followed by ;
                if line.endswith(";"):
                    dmem_bytes.extend([0] * int(m_da.group(1)))
                continue
            m_byte = re.match(r"^(\d+):0x([0-9a-fA-F]+)\s*;?$", line)
            if m_byte:
                cnt = int(m_byte.group(1))
                val = int(m_byte.group(2), 16)
                dmem_bytes.extend([val] * cnt)
            continue

        if section != "CODE":
            continue

        if line.startswith(":procedure "):
            cur_proc = line[len(":procedure "):].rstrip(";").strip()
            continue
        if line.endswith(":") and "->" not in line:
            lbl = line[:-1].strip()
            pending_labels.append(lbl)
            label_to_idx[lbl] = len(instructions)
            continue

        # Instruction line ending with ';'
        line = line.rstrip(";").strip()
        if not line:
            continue
        moves = []
        for slot in [s.strip() for s in line.split(",") if s.strip()]:
            if slot == "..." or slot.upper() == "NOP":
                continue
            if "->" not in slot:
                continue
            lhs, rhs = [x.strip() for x in slot.split("->", 1)]
            guard = None
            m_g = re.match(r"^([?!]BOOL_RF\.\d+)\s+(.*)$", lhs)
            if m_g:
                guard = m_g.group(1)
                lhs = m_g.group(2).strip()
            moves.append((guard, lhs, rhs))

        instructions.append({
            "orig_idx": len(instructions),
            "labels": pending_labels,
            "proc": cur_proc,
            "moves": moves,
        })
        pending_labels = []

    return instructions, label_to_idx, dmem_bytes


def is_ctrl_move(dst: str) -> bool:
    return dst.startswith("GCU.pc.")


def reorder_delay_slots(instructions: List[Dict], label_to_idx: Dict[str, int]) -> List[Dict]:
    """
    OpenASIP ADF uses delay-slots=1, whereas Mahoraga squashes the 1 fetch bubble
    after JUMP/CALL. Move the 1 delay-slot instruction immediately BEFORE the JUMP/CALL
    (preserving non-branch moves and keeping target indices aligned).
    """
    n = len(instructions)
    out = [{"orig_idx": ins["orig_idx"], "labels": list(ins["labels"]), "proc": ins["proc"], "moves": list(ins["moves"])} for ins in instructions]

    out_final: List[Dict] = []
    i = 0
    while i < len(out):
        if (i + 1 < len(out)
                and any(is_ctrl_move(dst) for _, _, dst in out[i]["moves"])
                and not any(is_ctrl_move(dst) for _, _, dst in out[i + 1]["moves"])):
            ctrl_ins = out[i]
            ds_ins = out[i + 1]
            non_ctrl = [m for m in ctrl_ins["moves"] if not is_ctrl_move(m[2])]
            only_ctrl = [m for m in ctrl_ins["moves"] if is_ctrl_move(m[2])]
            ctrl_bool_guards = {
                m[0].lstrip("?!").upper()
                for m in only_ctrl
                if m[0] is not None and "BOOL_RF." in m[0].upper()
            }
            ds_bool_pre_ctrl = []
            snap_setup = []
            ds_bool_after = []
            if ctrl_bool_guards:
                moved_bool = [m for m in non_ctrl if m[2].upper() in ctrl_bool_guards]
                if moved_bool:
                    non_ctrl = [m for m in non_ctrl if m[2].upper() not in ctrl_bool_guards]
                    only_ctrl = moved_bool + only_ctrl
                moved_ds_bool = [m for m in ds_ins["moves"] if m[2].upper() in ctrl_bool_guards]
                if moved_ds_bool:
                    ds_ins = {
                        "orig_idx": ds_ins["orig_idx"],
                        "labels": ds_ins["labels"],
                        "proc": ds_ins["proc"],
                        "moves": [m for m in ds_ins["moves"] if m[2].upper() not in ctrl_bool_guards],
                    }
                    # Snapshot jump guard (B0 or B1) into the other free BOOL_RF slot so
                    # moved_ds_bool executes BEFORE the jump (seen on both taken & fall-through paths).
                    bw = next(iter(ctrl_bool_guards)) if len(ctrl_bool_guards) == 1 else None
                    snap = ("BOOL_RF.1" if bw == "BOOL_RF.0" else "BOOL_RF.0") if bw else None
                    snap_busy = (snap is None) or any(
                        (g is not None and g.lstrip("?!").upper() == snap)
                        or s.upper() == snap
                        or d.upper() == snap
                        for m_list in (ctrl_ins["moves"], ds_ins["moves"], moved_ds_bool)
                        for g, s, d in m_list
                    )
                    if not snap_busy:
                        snap_setup = [[(None, "0", snap)], [(f"?{bw}", "1", snap)]]
                        ds_bool_pre_ctrl = moved_ds_bool
                        only_ctrl = [
                            (f"{g[0]}{snap}" if (g is not None and g.lstrip("?!").upper() == bw) else g, s, d)
                            for g, s, d in only_ctrl
                        ]
                    else:
                        ds_bool_after = moved_ds_bool
            if non_ctrl:
                # Keep non-control moves at exact original cycle T, then ds_ins at T+1, then jump/call at T+2
                out_final.append({
                    "orig_idx": ctrl_ins["orig_idx"],
                    "labels": ctrl_ins["labels"],
                    "proc": ctrl_ins["proc"],
                    "moves": non_ctrl,
                })
                if ds_ins["moves"]:
                    out_final.append(ds_ins)
                for sm in snap_setup:
                    out_final.append({"orig_idx": None, "labels": [], "proc": ctrl_ins["proc"], "moves": sm})
                if ds_bool_pre_ctrl:
                    out_final.append({"orig_idx": None, "labels": [], "proc": ctrl_ins["proc"], "moves": ds_bool_pre_ctrl})
                out_final.append({
                    "orig_idx": None,
                    "labels": [],
                    "proc": ctrl_ins["proc"],
                    "moves": only_ctrl,
                })
            else:
                # Pure jump/call: move delay slot before jump/call, preserving orig_idx on first insn
                if ds_ins["moves"]:
                    reads_fu = any(
                        any(k in s.upper() for k in (".OUT", ".RDATA"))
                        for _, s, _ in ds_ins["moves"]
                    )
                    if reads_fu:
                        out_final.append({
                            "orig_idx": ctrl_ins["orig_idx"],
                            "labels": ctrl_ins["labels"] + ds_ins["labels"],
                            "proc": ctrl_ins["proc"],
                            "moves": [],
                        })
                        ds_ins["orig_idx"] = None
                        ds_ins["labels"] = []
                    else:
                        ds_ins["orig_idx"] = ctrl_ins["orig_idx"]
                        ds_ins["labels"] = ctrl_ins["labels"] + ds_ins["labels"]
                    ctrl_ins["orig_idx"] = None
                    ctrl_ins["labels"] = []
                    out_final.append(ds_ins)
                for sm in snap_setup:
                    out_final.append({
                        "orig_idx": ctrl_ins["orig_idx"],
                        "labels": ctrl_ins["labels"],
                        "proc": ctrl_ins["proc"],
                        "moves": sm,
                    })
                    ctrl_ins["orig_idx"] = None
                    ctrl_ins["labels"] = []
                if ds_bool_pre_ctrl:
                    out_final.append({
                        "orig_idx": None,
                        "labels": [],
                        "proc": ctrl_ins["proc"],
                        "moves": ds_bool_pre_ctrl,
                    })
                out_final.append({
                    "orig_idx": ctrl_ins["orig_idx"],
                    "labels": ctrl_ins["labels"],
                    "proc": ctrl_ins["proc"],
                    "moves": only_ctrl,
                })
            # Every Mahoraga JUMP/CALL has a 1-cycle delay slot; append a NOP delay slot
            # since ds_ins was hoisted before ctrl_ins so the next block is never
            # accidentally executed as the delay slot.
            out_final.append({
                "orig_idx": None,
                "labels": [],
                "proc": ctrl_ins["proc"],
                "moves": ds_bool_after,
            })
            i += 2
            continue
        out_final.append(out[i])
        i += 1
    return out_final


def map_src_dst(
    src: str, dst: str, label_to_idx: Dict[str, int]
) -> Tuple[str, str, Optional[str], Optional[str]]:
    """
    Map OpenASIP (src, dst) -> (mhg_src, mhg_dst, req_lane, target_ref).
    target_ref is set if src is a branch/call target (label or integer insn idx).
    """
    lane: Optional[str] = None
    target_ref: Optional[str] = None

    # Map destination (RF_A -> r0..31, RF_B -> r32..63, BOOL_RF.0/1 -> B0/B1)
    m_rfa_d = re.match(r"^RF_A\.(\d+)$", dst, re.IGNORECASE)
    m_rfb_d = re.match(r"^RF_B\.(\d+)$", dst, re.IGNORECASE)
    m_rf_d = re.match(r"^RF_SHARED\.(\d+)$", dst, re.IGNORECASE)
    m_brf_d = re.match(r"^BOOL_RF\.(\d+)$", dst, re.IGNORECASE)
    m_gcu_d = re.match(r"^GCU\.pc\.(\w+)$", dst, re.IGNORECASE)
    m_fu_d = re.match(r"^([A-Za-z]+\d+)\.([A-Za-z0-9_]+)(?:\.([A-Za-z0-9_]+))?$", dst)

    if m_rfa_d:
        mhg_dst = f"r{int(m_rfa_d.group(1))}"
    elif m_rfb_d:
        mhg_dst = f"r{32 + int(m_rfb_d.group(1))}"
    elif m_rf_d:
        mhg_dst = f"r{int(m_rf_d.group(1))}"
    elif m_brf_d:
        mhg_dst = f"B{int(m_brf_d.group(1)) & 1}"
    elif dst.upper() == "GCU.RA":
        mhg_dst = "r58"
    elif m_gcu_d:
        op = m_gcu_d.group(1).upper()
        mhg_op, lane = OP_MAP.get(op, (op, "1X32"))
        mhg_dst = f"GCU0.TRIG_{mhg_op}"
    elif m_fu_d:
        unit, port, op = m_fu_d.group(1).upper(), m_fu_d.group(2).lower(), m_fu_d.group(3)
        if op:
            mhg_op, lane = OP_MAP.get(op.upper(), (op.upper(), "1X32"))
            mhg_dst = f"{unit}.TRIG_{mhg_op}"
        elif unit.startswith("ALU"):
            mhg_dst = f"{unit}.{'A' if port == 'in1' else 'M'}"
        elif unit.startswith("SHIFT"):
            mhg_dst = f"{unit}.{'A' if port == 'in1' else 'C'}"
        elif unit.startswith("MUL"):
            mhg_dst = f"{unit}.A"
        elif unit.startswith("LSU"):
            mhg_dst = f"{unit}.{'ADDR' if port == 'addr' else 'WDATA'}"
        else:
            mhg_dst = dst
    else:
        mhg_dst = dst

    # Map source
    m_rfa_s = re.match(r"^RF_A\.(\d+)$", src, re.IGNORECASE)
    m_rfb_s = re.match(r"^RF_B\.(\d+)$", src, re.IGNORECASE)
    m_rf_s = re.match(r"^RF_SHARED\.(\d+)$", src, re.IGNORECASE)
    m_brf_s = re.match(r"^BOOL_RF\.(\d+)$", src, re.IGNORECASE)
    m_fu_s = re.match(r"^([A-Za-z]+\d+)\.([A-Za-z0-9_]+)$", src)

    if m_gcu_d and (src in label_to_idx or re.match(r"^\d+$", src)):
        target_ref = src
        mhg_src = f"IMM({src})"
    elif re.match(r"^-?(?:0x[0-9a-fA-F]+|\d+)$", src):
        mhg_src = f"IMM({src})"
    elif src in label_to_idx:
        target_ref = src
        mhg_src = f"IMM({src})"
    elif m_rfa_s:
        mhg_src = f"r{int(m_rfa_s.group(1))}"
    elif m_rfb_s:
        mhg_src = f"r{32 + int(m_rfb_s.group(1))}"
    elif m_rf_s:
        mhg_src = f"r{int(m_rf_s.group(1))}"
    elif m_brf_s:
        mhg_src = f"B{int(m_brf_s.group(1)) & 1}"
    elif src.upper() == "GCU.RA":
        mhg_src = "GCU0.CSR"
    elif m_fu_s:
        unit = m_fu_s.group(1).upper()
        mhg_src = f"{unit}.RDATA" if unit.startswith("LSU") else f"{unit}.RES"
    else:
        mhg_src = src

    return mhg_src, mhg_dst, lane, target_ref


def can_pack_bundle(moves: List[Tuple[str, str, str]]) -> bool:
    """Return True if all (guard, mhg_src, mhg_dst) moves fit into ONE Mahoraga v0.5 bundle."""
    imms: Set[str] = set()
    r_a: List[str] = []
    r_b: List[str] = []
    w_a: Optional[str] = None
    w_b: Optional[str] = None
    for _g, s, d in moves:
        if s.startswith("IMM("):
            imms.add(s)
        elif re.match(r"^r(\d+)$", s, re.IGNORECASE):
            idx = int(s[1:])
            if idx < 32:
                if s not in r_a:
                    r_a.append(s)
            else:
                if s not in r_b:
                    r_b.append(s)
        if re.match(r"^r(\d+)$", d, re.IGNORECASE):
            idx = int(d[1:])
            if idx < 32:
                if w_a is not None and w_a != d:
                    return False
                w_a = d
            else:
                if w_b is not None and w_b != d:
                    return False
                w_b = d
    if len(imms) > 1 or len(r_a) > 2 or len(r_b) > 2:
        return False

    def norm_src(s: str) -> str:
        if s.startswith("IMM("):
            return "IMM"
        return s

    def norm_dst(d: str) -> str:
        if re.match(r"^r\d+$", d, re.IGNORECASE):
            return "RFW0" if int(d[1:]) < 32 else "RFW1"
        return d

    # Determine allowed FMTs based on immediate value
    allowed_fmts = [1, 0, 2]
    if imms:
        imm_expr = next(iter(imms))[4:-1]
        try:
            v = int(imm_expr, 0)
            if v in masm.FMT1_IMM_LUT:
                allowed_fmts = [1, 0, 2]
            elif masm.fits_signed(v, 21):
                allowed_fmts = [0, 2]
            else:
                allowed_fmts = [2]
        except ValueError:
            # Symbolic label: assume fits 21-bit (FMT 0 or 2)
            allowed_fmts = [0, 2]

    pairs = [(norm_src(s), norm_dst(d)) for _g, s, d in moves]

    for fmt in allowed_fmts:
        buses = masm.FMT_BUSES[fmt]
        used: Set[int] = set()
        reg_to_rfr: Dict[str, str] = {}
        used_rfrs: Set[str] = set()

        def solve(idx: int) -> bool:
            if idx == len(pairs):
                return True
            ns, nd = pairs[idx]
            is_rf = re.match(r"^r\d+$", ns, re.IGNORECASE) is not None
            for b in buses:
                if b in used or nd not in masm.BUS_DST_MAP[b]:
                    continue
                if is_rf:
                    if ns in reg_to_rfr:
                        cand_rfrs = [reg_to_rfr[ns]]
                    else:
                        bank_ports = ("RFR0", "RFR1") if int(ns[1:]) < 32 else ("RFR2", "RFR3")
                        cand_rfrs = [p for p in bank_ports if p not in used_rfrs]
                    for rfr in cand_rfrs:
                        if rfr in masm.BUS_SRC_MAP[b]:
                            added = ns not in reg_to_rfr
                            if added:
                                reg_to_rfr[ns] = rfr
                                used_rfrs.add(rfr)
                            used.add(b)
                            if solve(idx + 1):
                                return True
                            used.remove(b)
                            if added:
                                del reg_to_rfr[ns]
                                used_rfrs.remove(rfr)
                elif ns in masm.BUS_SRC_MAP[b]:
                    used.add(b)
                    if solve(idx + 1):
                        return True
                    used.remove(b)
            return False

        if solve(0):
            return True
    return False


def is_trigger_dst(d: str) -> bool:
    return ".TRIG_" in d


def needs_imm32_spill(src: str, dst: str) -> bool:
    """True if src is a >21-bit IMM targeting a socket not reachable in FMT=10 (e.g. SHIFT0, MUL0)."""
    if not src.startswith("IMM("):
        return False
    expr = src[4:-1].strip()
    try:
        v = int(expr, 0)
    except ValueError:
        return False
    if v in masm.FMT1_IMM_LUT or masm.fits_signed(v, 21):
        return False
    norm_d = ("RFW0" if int(dst[1:]) < 32 else "RFW1") if re.match(r"^r\d+$", dst, re.IGNORECASE) else dst
    return not any(norm_d in masm.BUS_DST_MAP[b] for b in masm.FMT_BUSES[2])


def guard_to_mhg(g: Optional[str]) -> str:
    if g is None:
        return ""
    is_pos = g.startswith("?")
    idx = 1 if g.endswith(".1") else 0
    if idx == 1:
        return "B1?" if is_pos else "NB1?"
    return "B0?" if is_pos else "NB0?"


def pack_cycle_moves(
    mapped_moves: List[Tuple[Optional[str], str, str, Optional[str], Optional[str]]]
) -> List[Tuple[str, List[Tuple[str, str, str, Optional[str]]]]]:
    """
    Split a single OpenASIP cycle's moves into 1 or more valid Mahoraga v0.5 bundles:
      - Separate incompatible LANE widths
      - Separate non-triggering moves from triggering moves if bus/IMM/RFW conflicts occur
      - Native 1-cycle BOOL_RF guards (B0?/NB0?/B1?) require zero ALU1 setup bundles!
    """
    if not mapped_moves:
        return [("1X32", [])]

    bundles: List[Tuple[str, List[Tuple[str, str, str, Optional[str]]]]] = []
    ordered = sorted(
        mapped_moves,
        key=lambda m: (2 if m[2].startswith("GCU0.TRIG_") else (1 if is_trigger_dst(m[2]) else 0)),
    )

    cur_lane = "1X32"
    cur_list: List[Tuple[str, str, str, Optional[str]]] = []
    for g, s, d, lane, tref in ordered:
        g_str = guard_to_mhg(g)
        eff_lane = lane or "1X32"
        cand = cur_list + [(g_str, s, d, tref)]
        lane_ok = (not cur_list) or (lane is None) or (eff_lane == cur_lane)
        raw_hazard = any(s == prev_d for _, _, prev_d, _ in cur_list if re.match(r"^r\d+$", prev_d))
        trig_conflict = (
            is_trigger_dst(d)
            and any(is_trigger_dst(px[2]) and px[2].split(".")[0] != d.split(".")[0] for px in cur_list)
            and len({px[2].split(".")[0] for px in ordered if is_trigger_dst(px[2])}) > 1
        )
        if lane_ok and not raw_hazard and not trig_conflict and can_pack_bundle([(x[0], x[1], x[2]) for x in cand]):
            if lane is not None:
                cur_lane = eff_lane
            cur_list = cand
        else:
            if cur_list:
                bundles.append((cur_lane, cur_list))
            cur_lane = eff_lane
            cur_list = [(g_str, s, d, tref)]
    if cur_list:
        bundles.append((cur_lane, cur_list))

    return bundles


def lower_tpef(tpef_path: Path, adf_path: Path, out_s: Path, out_dmem: Optional[Path] = None, out_pc_map: Optional[Path] = None, alu_lat: int = 2) -> None:
    disasm = run_openasip_tool("tcedisasm", ["-s", str(adf_path), str(tpef_path)])
    instructions, label_to_idx, dmem_bytes = parse_tcedisasm_sections(disasm)
    instructions = reorder_delay_slots(instructions, label_to_idx)

    # Rebuild label_to_idx keyed by orig_idx after delay-slot reordering
    label_to_idx = {}
    for ins in instructions:
        if ins.get("orig_idx") is not None:
            for lbl in ins["labels"]:
                label_to_idx[lbl] = ins["orig_idx"]

    orig_to_new_idx: Dict[int, int] = {}
    # Bundle tuple: (labels, lane, b_moves, is_halt, orig_ids)
    all_bundles: List[Tuple[List[str], str, List[Tuple[str, str, str, Optional[str]]], bool, Set[int]]] = []

    def emit_bundle(lbls: List[str], lane: str, b_moves: List[Tuple[str, str, str, Optional[str]]], is_halt: bool, oids: Optional[Set[int]] = None) -> None:
        all_bundles.append((lbls, lane, b_moves, is_halt, set(oids) if oids else set()))

    # Pre-scan in-flight FU hazards: if TPEF insn i triggers FU (latency L) and insn i+k
    # (1 <= k < L) reads FU's output (either straight-line or across a jump to T_idx),
    # insn i+k is reading an OLDER result. Expanding insn i can push insn i+k past trig_b + L,
    # clobbering FU.RES. Save FU.RES -> dedicated scratch reg at trig_b + 1 and redirect insn i+k.
    # Also build orig_idx -> list_idx map to follow jumps across basic blocks.
    orig_to_list_idx: Dict[int, int] = {}
    for li, ins in enumerate(instructions):
        if ins.get("orig_idx") is not None:
            orig_to_list_idx[ins["orig_idx"]] = li

    def get_jump_target_list_idx(ins_moves) -> Optional[int]:
        for _, s, d in ins_moves:
            if d.upper() in ("GCU.PC.JUMP", "GCU.PC.CALL"):
                su = s.strip()
                if su in label_to_idx:
                    return orig_to_list_idx.get(label_to_idx[su])
                try:
                    return orig_to_list_idx.get(int(su, 0))
                except ValueError:
                    pass
        return None

    fu_lat = {"ALU0": alu_lat, "ALU1": alu_lat, "SHIFT0": 2, "MUL0": 3, "LSU0": 3, "LSU1": 3}
    fu_save_pool = ["r57", "r56", "r63", "r62", "r61", "r60", "r59"]
    hazard_edges: List[Tuple[int, str, int]] = []
    normal_producers: Dict[Tuple[int, str], Set[int]] = {}
    for i, ins in enumerate(instructions):
        triggered_fus: Set[str] = set()
        for _, _, d in ins["moves"]:
            du = d.upper()
            pfx = d.split(".")[0].upper()
            if pfx in fu_lat and (".IN2." in du or ".ADDR." in du):
                triggered_fus.add(pfx)
        for fu in sorted(triggered_fus):
            lat = 3 if (fu == "SHIFT0" and any(".PEXT" in d.upper() for _, _, d in ins["moves"])) else fu_lat[fu]
            frontier: List[int] = [i]
            for k in range(1, lat + 1):
                next_frontier: List[int] = []
                for cur_li in frontier:
                    nxt_li = cur_li + 1
                    if nxt_li >= len(instructions):
                        continue
                    nxt = instructions[nxt_li]
                    candidates: List[int] = []
                    if nxt.get("orig_idx") is None and nxt["moves"]:
                        trig_guards = {g for g, _, d in instructions[i]["moves"] if d.upper().startswith(f"{fu}.") and (".IN2." in d.upper() or ".ADDR." in d.upper())}
                        ctrl_guards = {g for g, _, d in nxt["moves"] if d.upper() in ("GCU.PC.JUMP", "GCU.PC.CALL")}
                        opp_guard = (
                            len(trig_guards) == 1 and len(ctrl_guards) == 1
                            and None not in trig_guards and None not in ctrl_guards
                            and next(iter(trig_guards))[1:] == next(iter(ctrl_guards))[1:]
                            and next(iter(trig_guards))[0] != next(iter(ctrl_guards))[0]
                        )
                        tgt_li = get_jump_target_list_idx(nxt["moves"])
                        if tgt_li is not None and not opp_guard:
                            candidates.append(tgt_li)
                        if any(g is not None for g, _, _ in nxt["moves"]):
                            ft_li = nxt_li + 2 if (nxt_li + 1 < len(instructions) and not instructions[nxt_li + 1]["moves"]) else nxt_li + 1
                            if ft_li < len(instructions):
                                candidates.append(ft_li)
                    elif not nxt["moves"] and not nxt["labels"] and cur_li > i and any(is_ctrl_move(d) for _, _, d in instructions[cur_li]["moves"]):
                        if nxt_li + 1 < len(instructions):
                            candidates.append(nxt_li + 1)
                    else:
                        candidates.append(nxt_li)

                    for cand_li in candidates:
                        cand = instructions[cand_li]
                        reads_fu = any(
                            s.upper().startswith(f"{fu}.") and (".OUT" in s.upper() or ".RDATA" in s.upper())
                            for _, s, _ in cand["moves"]
                        )
                        if reads_fu:
                            if k < lat:
                                hazard_edges.append((i, fu, cand_li))
                            else:
                                normal_producers.setdefault((cand_li, fu), set()).add(i)
                        if any(d.upper().startswith(f"{fu}.") and (".IN2." in d.upper() or ".ADDR." in d.upper()) for _, _, d in cand["moves"]):
                            continue
                        tgt_li = get_jump_target_list_idx(cand["moves"])
                        if tgt_li is not None:
                            next_frontier.append(cand_li)
                            continue
                        if any(is_ctrl_move(d) for _, _, d in cand["moves"]):
                            continue
                        next_frontier.append(cand_li)
                frontier = next_frontier

    sreg_intervals: Dict[str, List[Tuple[int, int]]] = {r: [] for r in fu_save_pool}
    save_after_trig: Dict[int, Dict[str, str]] = {}
    redirect_fu_read: Dict[Tuple[int, str], str] = {}
    for _fix_iter in range(6):
        all_bundles.clear()
        orig_to_new_idx.clear()
        trig_b_map: Dict[Tuple[int, str], int] = {}
        read_b_map: Dict[Tuple[int, str], int] = {}
        emitted_exit = False
        ra_in_r58 = False
        cur_proc = None
        for ins_idx, ins in enumerate(instructions):
            # Track raw FU reads/triggers for fixed-point save_after_trig pruning
            cur_pass_start = len(all_bundles)
            if True:
                pass
                cur_oids: Set[int] = {ins["orig_idx"]} if ins.get("orig_idx") is not None else set()
            if ins.get("orig_idx") is not None:
                orig_to_new_idx[ins["orig_idx"]] = len(all_bundles)
            if ins["proc"] != cur_proc:
                cur_proc = ins["proc"]
                ra_in_r58 = False
            if ins["proc"] == "_exit" or "_exit" in ins["labels"]:
                if not emitted_exit:
                    emit_bundle(ins["labels"], "1X32", [], True, cur_oids)
                    emitted_exit = True
                continue

            # If any move reads GCU.ra and it hasn't been restored to r58, read CSR 0x02
            reads_ra = any(s.upper() == "GCU.RA" for _, s, _ in ins["moves"])
            pre_labels = list(ins["labels"])
            if reads_ra and not ra_in_r58:
                emit_bundle(pre_labels, "1X32", [("", "IMM(2)", "GCU0.TRIG_CSR_RD", None)], False, cur_oids)
                cur_oids = set()
                emit_bundle([], "1X32", [], False)
                pre_labels = []

            # Order moves in cycle: (1) non-triggering FU reads (to beat in-flight overwrites),
            # (2) other non-triggers / spills, (3) non-GCU triggers, (4) GCU triggers.
            def move_prio(item):
                _g, _s, _d = item
                is_fu_src = any(k in _s.upper() for k in (".OUT", ".RDATA"))
                is_t = ".TRIG_" in _d.upper() or (
                    re.match(r"^[A-Za-z]+\d+\.[A-Za-z0-9_]+\.[A-Za-z0-9_]+$", _d) is not None
                ) or _d.upper().startswith("GCU.PC.")
                if _d.upper().startswith("GCU.PC."):
                    return 3
                if is_t:
                    return 2
                if is_fu_src:
                    return 0
                return 1

            raw_moves = list(ins["moves"])
            mapped = []
            spill_idx = 31
            pre_spills = []
            for g, s, d in sorted(raw_moves, key=move_prio):
                ms, md, lane, tref = map_src_dst(s, d, label_to_idx)
                # Redirect in-flight FU read if an earlier trigger saved it before clobbering
                for fu_k in fu_lat:
                    if (ins_idx, fu_k) in redirect_fu_read and ms.startswith(f"{fu_k}."):
                        ms = redirect_fu_read[(ins_idx, fu_k)]
                        break
                if s.upper() == "GCU.RA" and ra_in_r58:
                    ms = "r58"
                g_str = guard_to_mhg(g)
                if not can_pack_bundle([(g_str, ms, md)]):
                    sreg = f"r{spill_idx}"
                    spill_idx -= 1
                    pre_spills.append((g, ms, sreg, None, None))
                    ms = sreg
                mapped.append((g, ms, md, lane, tref))
                # 1-input SHIFT0 ops (CLZ, POPCNT) read operand from SHIFT0.A in RTL
                if md in ("SHIFT0.TRIG_CLZ", "SHIFT0.TRIG_POPCNT"):
                    pre_spills.append((g, ms, "SHIFT0.A", None, None))
                if d.upper() == "GCU.RA":
                    ra_in_r58 = True
                if d.upper() == "GCU.PC.CALL":
                    ra_in_r58 = False

            # Emit any FU-result reads (unguarded directly, or guarded saved to r57/r56) FIRST at cycle T
            # BEFORE spills or ALU1+2NOP guard setups so in-flight FU results are never overwritten!
            spill_regs_used = {sp[2] for sp in pre_spills}
            early_bundles_moves = []
            save_idx = 55
            saved_fu_map: Dict[str, str] = {}
            new_mapped = []
            rf_written = {md for _, _, md, _, _ in mapped if re.match(r"^r\d+$", md)}
            rf_read = {ms for _, ms, _, _, _ in mapped if re.match(r"^r\d+$", ms)}
            war_regs = sorted(rf_written & rf_read)
            war_map: Dict[str, str] = {}
            for wr in war_regs:
                sreg = f"r{save_idx}"
                save_idx -= 1
                war_map[wr] = sreg
                early_bundles_moves.append((None, wr, sreg, None, None))
            if war_map:
                mapped = [
                    (g, war_map.get(ms, ms), md, lane, tref)
                    for g, ms, md, lane, tref in mapped
                ]

            # Handle WAR hazards on B0/B1 (e.g. cycle both guards on B0 and writes B0)
            bool_war_set: Set[str] = set()
            for bw in ("B0", "B1"):
                writes_bw = any(md == bw for _, _, md, _, _ in mapped)
                reads_bw = any(
                    ms == bw or (g is not None and bw in g.upper().replace("BOOL_RF.0", "B0").replace("BOOL_RF.1", "B1"))
                    for g, ms, _, _, _ in mapped
                )
                if writes_bw and reads_bw and len(mapped) > 1:
                    bool_war_set.add(bw)
            post_bool_writes: List[Tuple[Optional[str], str, str, Optional[str], Optional[str]]] = []
            if bool_war_set:
                remapped = []
                for g, ms, md, lane, tref in mapped:
                    if md in bool_war_set:
                        if ".RES" in ms or ".RDATA" in ms:
                            sreg = f"r{save_idx}"
                            save_idx -= 1
                            early_bundles_moves.append((g, ms, sreg, None, None))
                            post_bool_writes.append((g, sreg, md, lane, tref))
                        else:
                            post_bool_writes.append((g, ms, md, lane, tref))
                    else:
                        remapped.append((g, ms, md, lane, tref))
                mapped = remapped

            will_split = bool(war_map or pre_spills or bool_war_set) or len(pack_cycle_moves(pre_spills + mapped)) > 1
            for g, ms, md, lane, tref in mapped:
                is_fu_read = (".RES" in ms or ".RDATA" in ms) and ms not in spill_regs_used
                if is_fu_read and g is None and not is_trigger_dst(md):
                    early_bundles_moves.append((None, ms, md, lane, tref))
                elif is_fu_read and will_split:
                    if ms not in saved_fu_map:
                        sreg = f"r{save_idx}"
                        save_idx -= 1
                        saved_fu_map[ms] = sreg
                        early_bundles_moves.append((None, ms, sreg, None, None))
                    new_mapped.append((g, saved_fu_map[ms], md, lane, tref))
                else:
                    new_mapped.append((g, ms, md, lane, tref))

            if early_bundles_moves and will_split:
                early_packed = pack_cycle_moves(early_bundles_moves)
                for p_idx, (lane, b_moves) in enumerate(early_packed):
                    emit_bundle(pre_labels if p_idx == 0 else [], lane, b_moves, False, cur_oids)
                    cur_oids = set()
                pre_labels = []
                mapped = new_mapped

            # Run ALU1 guard setup BEFORE guarded spills & triggers inside pack_cycle_moves
            mapped = pre_spills + mapped
            packed = pack_cycle_moves(mapped)
            if post_bool_writes:
                packed = packed + pack_cycle_moves(post_bool_writes)
            saved_done: Set[str] = set()
            for p_idx, (lane, b_moves) in enumerate(packed):
                lbls = pre_labels if p_idx == 0 else []
                emit_bundle(lbls, lane, b_moves, False, cur_oids)
                cur_oids = set()
                if ins_idx in save_after_trig:
                    # Immediately after the bundle that triggers FU, save the previous FU.RES
                    # at trig_b + 1 (before any unguarded_tail pushes us to trig_b + 2).
                    trig_here = [
                        (fu_k, sreg_v) for fu_k, sreg_v in sorted(save_after_trig[ins_idx].items())
                        if fu_k not in saved_done and any(
                            d.startswith(f"{fu_k}.TRIG_") for _, _, d, _ in b_moves
                        )
                    ]
                    if trig_here:
                        save_moves = []
                        for fu_k, sreg_v in trig_here:
                            saved_done.add(fu_k)
                            src_port = f"{fu_k}.RDATA" if fu_k.startswith("LSU") else f"{fu_k}.RES"
                            save_moves.append((None, src_port, sreg_v, "1X32", None))
                        for _, sm in pack_cycle_moves(save_moves):
                            emit_bundle([], "1X32", sm, False)

            for b_i in range(cur_pass_start, len(all_bundles)):
                for _, ms_b, md_b, _ in all_bundles[b_i][2]:
                    for fu_k in fu_lat:
                        if ms_b.startswith(f"{fu_k}."):
                            read_b_map[(ins_idx, fu_k)] = b_i
                        if md_b.startswith(f"{fu_k}.TRIG_"):
                            trig_b_map.setdefault((ins_idx, fu_k), b_i)

        # Check if any hazard edge actually expanded past trig_b + lat (or crosses a jump)
        added_hazard = False
        for i_h, fu_h, cand_h in hazard_edges:
            if (cand_h, fu_h) in redirect_fu_read:
                sreg_alloc = redirect_fu_read[(cand_h, fu_h)]
                if save_after_trig.get(i_h, {}).get(fu_h) != sreg_alloc:
                    save_after_trig.setdefault(i_h, {})[fu_h] = sreg_alloc
                    added_hazard = True
                continue
            crosses_jump = cand_h not in (i_h + 1, i_h + 2)
            tb = trig_b_map.get((i_h, fu_h), 0)
            rb = read_b_map.get((cand_h, fu_h), 10**9)
            edge_lat = 3 if (fu_h == "SHIFT0" and any(".PEXT" in d.upper() for _, _, d in instructions[i_h]["moves"])) else fu_lat[fu_h]
            if crosses_jump or rb >= tb + edge_lat:
                sreg_alloc = save_after_trig.get(i_h, {}).get(fu_h) or redirect_fu_read.get((cand_h, fu_h))
                if sreg_alloc is None:
                    prods = [i_h] + list(normal_producers.get((cand_h, fu_h), ()))
                    lo_i = min(prods)
                    hi_i = cand_h
                    req_spans = [(lo_i, hi_i)] if lo_i <= hi_i else [(lo_i, len(instructions)), (0, hi_i)]
                    for cand_r in fu_save_pool:
                        conflict = False
                        for a0, b0 in req_spans:
                            for a1, b1 in sreg_intervals[cand_r]:
                                if not (b0 < a1 or b1 < a0):
                                    conflict = True
                                    break
                            if conflict:
                                break
                        if not conflict:
                            sreg_alloc = cand_r
                            break
                    if sreg_alloc is None:
                        # Least-loaded fallback if >7 live simultaneously
                        sreg_alloc = min(fu_save_pool, key=lambda r: len(sreg_intervals[r]))
                    sreg_intervals[sreg_alloc].extend(req_spans)
                redirect_fu_read[(cand_h, fu_h)] = sreg_alloc
                save_after_trig.setdefault(i_h, {})[fu_h] = sreg_alloc
                added_hazard = True
        for (cand_h, fu_h), sreg_alloc in list(redirect_fu_read.items()):
            for prod_i in normal_producers.get((cand_h, fu_h), ()):
                if save_after_trig.get(prod_i, {}).get(fu_h) != sreg_alloc:
                    save_after_trig.setdefault(prod_i, {})[fu_h] = sreg_alloc
                    added_hazard = True
        if not added_hazard:
            break

    # Collect all original target IDs referenced by branches/calls so optimization passes
    # never merge across or delete into a branch target.
    referenced_orig_ids: Set[int] = set()
    for _, _, b_moves, _, _ in all_bundles:
        for _, _, _, tref in b_moves:
            if tref is not None:
                if tref in label_to_idx:
                    referenced_orig_ids.add(label_to_idx[tref])
                else:
                    try:
                        referenced_orig_ids.add(int(tref))
                    except ValueError:
                        pass

    def is_tgt_bundle(b: Tuple) -> bool:
        lbls, _, _, _, oids = b
        return bool(lbls) or bool(oids & referenced_orig_ids)

    def safe_to_shrink(bundles_list: List[Tuple], del_start: int, del_count: int) -> bool:
        """True if deleting del_count bundles at del_start does not violate any FU latency."""
        lat_map = {"ALU0": alu_lat, "ALU1": alu_lat, "SHIFT0": 2, "MUL0": 3, "LSU0": 3, "LSU1": 3, "GCU0": 2}
        # Check triggers in [del_start - 3, del_start - 1]
        for ti in range(max(0, del_start - 3), del_start):
            for _, _, md, _ in bundles_list[ti][2]:
                pfx = md.split(".")[0]
                if pfx in lat_map and ".TRIG_" in md:
                    if pfx == "GCU0" and md != "GCU0.TRIG_CSR_RD":
                        continue
                    lat = 3 if md == "SHIFT0.TRIG_PEXT" else lat_map[pfx]
                    # Check if any bundle at or after del_start + del_count reads pfx output
                    # within (ti + lat) + 1 (or before next trigger).
                    for ri in range(del_start + del_count, min(len(bundles_list), ti + lat + del_count)):
                        if is_tgt_bundle(bundles_list[ri]):
                            break
                        reads_pfx = any(
                            ms.startswith(f"{pfx}.") and (".RES" in ms or ".RDATA" in ms or ".CSR" in ms)
                            for _, ms, _, _ in bundles_list[ri][2]
                        )
                        if reads_pfx and (ri - del_count) < ti + lat:
                            return False
        return True

    # Pass B: Hazard-safe intra-basic-block peephole bundle compactor.
    # Safely merges adjacent sparse bundles (including independent FU triggers and
    # FU.RES/RDATA reads across distinct FUs) without ever crossing labels, branches,
    # calls, or FU-latency boundaries.
    def _fu_of(port: str) -> Optional[str]:
        if "." in port:
            return port.split(".", 1)[0].upper()
        return None

    def _is_num_imm(src: str) -> Optional[int]:
        if src.startswith("IMM(") and src.endswith(")"):
            try:
                return int(src[4:-1], 0)
            except ValueError:
                return None
        return None

    def _update_const_regs(const_regs: Dict[str, int], b_moves) -> None:
        """Update provably live numeric constants held in GPRs after executing a bundle."""
        writes = {m[2] for m in b_moves if re.match(r"^r\d+$", m[2], re.IGNORECASE)}
        for rn in writes:
            const_regs.pop(rn, None)
        for g_s, ms, md, _ in b_moves:
            if g_s == "" and re.match(r"^r\d+$", md, re.IGNORECASE):
                iv = _is_num_imm(ms)
                if iv is not None:
                    const_regs[md] = iv

    # Global unused-register constant hoisting pool (balanced across RF_A and RF_B).
    # Safe only when RF_IND is not used anywhere in the program; registers chosen here
    # never appear anywhere in all_bundles, so no branch/call/loop can ever clobber them.
    uses_rf_ind = any(
        "RF_IND" in m[2] or "[ind]" in m[1].lower() or "[ind]" in m[2].lower()
        for _, _, b_mvs, _, _ in all_bundles for m in b_mvs
    )
    used_gprs: Set[int] = set()
    imm_freq: Dict[int, int] = {}
    for _, _, b_mvs, _, _ in all_bundles:
        for _, ms, md, _ in b_mvs:
            for tok in (ms, md):
                m_r = re.match(r"^r(\d+)$", tok, re.IGNORECASE)
                if m_r:
                    used_gprs.add(int(m_r.group(1)))
            iv = _is_num_imm(ms)
            if iv is not None:
                imm_freq[iv] = imm_freq.get(iv, 0) + 1
    hoist_pool_a = [f"r{r}" for r in range(1, 28) if r not in used_gprs]
    hoist_pool_b = [f"r{r}" for r in range(32, 52) if r not in used_gprs]
    # Interleave RF_A and RF_B to balance RFR0/RFR1 vs RFR2/RFR3 read ports and RFW0 vs RFW1
    hoist_pool: List[str] = []
    for pa, pb in zip(hoist_pool_a, hoist_pool_b):
        hoist_pool.extend([pa, pb])
    hoist_pool.extend(hoist_pool_a[len(hoist_pool_b):] + hoist_pool_b[len(hoist_pool_a):])
    # Map hot constants (freq >= 3) -> candidate unused reg; emit prologue ONLY for used ones!
    hoist_cand: Dict[int, str] = {}
    hoist_used: Dict[int, str] = {}
    if not uses_rf_ind and hoist_pool:
        hot_vals = [v for v, c in sorted(imm_freq.items(), key=lambda kv: (-kv[1], kv[0])) if c >= 3]
        for v, rn in zip(hot_vals, hoist_pool[:8]):
            hoist_cand[v] = rn

    def _try_merge_pair(idx: int, b0, b1, prev_opt, const_regs: Dict[str, int]):
        _, lane0, bm0, h0, _ = b0
        _, lane1, bm1, h1, _ = b1
        if h0 or h1 or not bm0 or not bm1:
            return None
        if is_tgt_bundle(b1):
            return None
        if prev_opt and any(
            "GCU0.TRIG_JUMP" in m[2] or "GCU0.TRIG_CALL" in m[2] or "GCU0.TRIG_TBL_JUMP" in m[2]
            for m in prev_opt[-1][2]
        ):
            return None
        if any("GCU0.TRIG_" in m[2] for m in bm0):
            return None
        if any("GCU0.TRIG_" in m[2] for m in bm1):
            return None
        # Never merge if b0 contains a conditional guard that could depend on an earlier cycle
        if any(m[0] in ("Z?", "NZ?", "ANY?") for m in bm0):
            return None
        # Never merge across two LSU memory operations in different cycles (preserves store/load order)
        if (any(m[2].startswith("LSU") and ".TRIG_" in m[2] for m in bm0)
                and any(m[2].startswith("LSU") and ".TRIG_" in m[2] for m in bm1)):
            return None
        # Never merge a bundle with a store trigger and a bundle reading/writing memory-dependent regs
        if any(m[2].startswith("LSU") and "TRIG_ST_" in m[2] for m in bm0) and any(m[2].startswith("LSU") for m in bm1):
            return None
        if any(m[2].startswith("LSU") and "TRIG_ST_" in m[2] for m in bm1) and any(m[2].startswith("LSU") for m in bm0):
            return None
        # Never pull a b0 or b1 trigger closer to a downstream reader expecting latency `lat_x`
        lat_map_c = {"ALU0": alu_lat, "ALU1": alu_lat, "SHIFT0": 2, "MUL0": 3, "LSU0": 3, "LSU1": 3, "GCU0": 2}
        for b_mvs in (bm0, bm1):
            t_fus = {_fu_of(m[2]) for m in b_mvs if ".TRIG_" in m[2]} - {None}
            for fx in t_fus:
                lat_x = 3 if any(m[2] == "SHIFT0.TRIG_PEXT" for m in b_mvs) and fx == "SHIFT0" else lat_map_c.get(fx, 2)
                for ri in range(idx + 2, min(len(all_bundles), idx + 1 + lat_x)):
                    if any(m[1].startswith(f"{fx}.") and (".RES" in m[1] or ".RDATA" in m[1] or ".CSR" in m[1]) for m in all_bundles[ri][2]):
                        return None
        if any(m[2].startswith("MUL0.TRIG_DIV") or m[2].startswith("MUL0.TRIG_REM") for m in bm0):
            return None
        if any(m[2].startswith("MUL0.TRIG_DIV") or m[2].startswith("MUL0.TRIG_REM") for m in bm1):
            return None
        if any(m[2] == "RF_IND" for m in bm0):
            return None
        if not (lane0 == lane1 or lane0 == "1X32" or lane1 == "1X32"):
            return None
        if not safe_to_shrink(all_bundles, idx, 1):
            return None

        w0 = {m[2] for m in bm0}
        w1 = {m[2] for m in bm1}
        r0 = {m[1] for m in bm0}
        r1 = {m[1] for m in bm1}
        # Never merge across RAW / WAW / WAR on any register or FU operand port
        if (w0 & r1) or (w0 & w1) or (r0 & w1):
            return None
        # Never merge if b0 writes a guard used by b1
        g1_b0 = any(m[0] in ("B0?", "NB0?") for m in bm1)
        g1_b1 = any(m[0] in ("B1?", "NB1?") for m in bm1)
        if ("B0" in w0 and g1_b0) or ("B1" in w0 and g1_b1):
            return None
        # Never merge if b0 triggers FU X and b1 reads X.RES/RDATA or writes X's operand or triggers X
        trig_fu0 = {_fu_of(m[2]) for m in bm0 if ".TRIG_" in m[2]} - {None}
        trig_fu1 = {_fu_of(m[2]) for m in bm1 if ".TRIG_" in m[2]} - {None}
        if trig_fu0 & trig_fu1:
            return None
        for fx in trig_fu0:
            if any(m[1].startswith(f"{fx}.") for m in bm1):
                return None
            if any(m[2].startswith(f"{fx}.") for m in bm1):
                return None
        # Never merge if b0 reads X.RES/RDATA/CSR and b1 triggers X
        read_fu0 = {_fu_of(m[1]) for m in bm0 if (".RES" in m[1] or ".RDATA" in m[1] or ".CSR" in m[1])} - {None}
        if read_fu0 & trig_fu1:
            return None
        # Pulling b1's FU.RES/RDATA read 1 cycle earlier must not violate an in-flight trigger
        # Check against `prev_opt` (the actual post-merge indices emitted so far in this pass!).
        read_fu1 = {_fu_of(m[1]) for m in bm1 if (".RES" in m[1] or ".RDATA" in m[1] or ".CSR" in m[1])} - {None}
        if read_fu1:
            lat_map_b = {"ALU0": alu_lat, "ALU1": alu_lat, "SHIFT0": 2, "MUL0": 3, "LSU0": 3, "LSU1": 3, "GCU0": 2}
            cur_pos = len(prev_opt)
            for ti in range(max(0, cur_pos - 3), cur_pos):
                for _, _, md, _ in prev_opt[ti][2]:
                    pfx = _fu_of(md)
                    if pfx in read_fu1 and ".TRIG_" in md:
                        lat = 3 if md == "SHIFT0.TRIG_PEXT" else lat_map_b[pfx]
                        if cur_pos < ti + lat:
                            return None
        # Check physical ALU0/ALU1 flag update hazard: don't merge ALU trigger into bundle guarded on Z/NZ/ANY
        if any(m[2].startswith("ALU") and ".TRIG_" in m[2] for m in bm0):
            if any(m[0] in ("Z?", "NZ?", "ANY?") for m in bm1):
                return None
        # Verify physical bus/IMM/FMT/RF-port legality directly first
        merged_moves = bm0 + bm1
        if can_pack_bundle([(m[0], m[1], m[2]) for m in merged_moves]):
            return merged_moves
        # Constant-reuse IMM-split elimination: if two distinct numeric IMMs collide,
        # substitute one with a provably live register (or a hoisted unused GPR).
        all_w = w0 | w1
        imms_set = {m[1] for m in merged_moves if m[1].startswith("IMM(")}
        if len(imms_set) > 1:
            # 1. Prefer already-live basic-block constant regs (0 prologue cost)
            val_to_regs: Dict[int, List[str]] = {}
            for rn, rv in const_regs.items():
                if rn not in all_w:
                    val_to_regs.setdefault(rv, []).append(rn)
            for im_s in sorted(imms_set):
                iv = _is_num_imm(im_s)
                if iv is None or iv not in val_to_regs:
                    continue
                for rn in val_to_regs[iv]:
                    cand = [(m[0], rn if m[1] == im_s else m[1], m[2], m[3]) for m in merged_moves]
                    if any(c[1] == c[2] for c in cand):
                        continue
                    if can_pack_bundle([(c[0], c[1], c[2]) for c in cand]):
                        return cand
            # 2. Fall back to global hoisted unused GPRs (prefer already-used hoisted constants first)
            if hoist_cand:
                ordered_imms = sorted(
                    imms_set,
                    key=lambda s: (0 if _is_num_imm(s) in hoist_used else 1, -imm_freq.get(_is_num_imm(s) or 0, 0)),
                )
                for im_s in ordered_imms:
                    iv = _is_num_imm(im_s)
                    if iv is None or iv not in hoist_cand:
                        continue
                    rn = hoist_cand[iv]
                    cand = [(m[0], rn if m[1] == im_s else m[1], m[2], m[3]) for m in merged_moves]
                    if can_pack_bundle([(c[0], c[1], c[2]) for c in cand]):
                        hoist_used[iv] = rn
                        return cand
        return None

    changed = True
    while changed:
        changed = False
        opt_b: List[Tuple[List[str], str, List[Tuple[str, str, str, Optional[str]]], bool, Set[int]]] = []
        const_regs: Dict[str, int] = {}
        i = 0
        while i < len(all_bundles):
            b = all_bundles[i]
            if is_tgt_bundle(b):
                const_regs.clear()
            if i + 1 < len(all_bundles):
                merged = _try_merge_pair(i, b, all_bundles[i + 1], opt_b, const_regs)
                if merged is not None:
                    b1 = all_bundles[i + 1]
                    _, lane0, _, _, oids0 = b
                    _, lane1, _, _, oids1 = b1
                    merged_lane = lane1 if lane0 == "1X32" else lane0
                    opt_b.append((b[0], merged_lane, merged, False, oids0 | oids1))
                    _update_const_regs(const_regs, merged)
                    i += 2
                    changed = True
                    continue
            opt_b.append(b)
            if any("GCU0.TRIG_JUMP" in m[2] or "GCU0.TRIG_CALL" in m[2] or "GCU0.TRIG_TBL_JUMP" in m[2] for m in b[2]):
                const_regs.clear()
            else:
                _update_const_regs(const_regs, b[2])
            i += 1
        all_bundles = opt_b

    # Prepend program-entry prologue bundles for any hoisted constants actually substituted.
    # Preserves all branch/call targets since original bundle labels stay on their bundles.
    if hoist_used:
        prologue: List[Tuple[List[str], str, List[Tuple[str, str, str, Optional[str]]], bool, Set[int]]] = []
        for iv, rn in sorted(hoist_used.items(), key=lambda kv: int(kv[1][1:])):
            prologue.append(([], "1X32", [("", f"IMM({iv})", rn, None)], False, set()))
        all_bundles = prologue + all_bundles

    # Rebuild orig_to_new_idx after bundle optimizations
    orig_to_new_idx = {}
    for b_idx, (_, _, _, _, oids) in enumerate(all_bundles):
        for oid in oids:
            orig_to_new_idx[oid] = b_idx

    # Resolve target references using orig_to_new_idx * 16 (via L_k labels)
    lines = [
        "# SPDX-License-Identifier: Apache-2.0",
        f"# Lowered from {tpef_path.name} via tpef_to_mahoraga.py",
    ]
    for b_idx, (lbls, lane, b_moves, is_halt, _oids) in enumerate(all_bundles):
        for lbl in lbls:
            lines.append(f"{lbl}:")
        if is_halt:
            lines.append(f"L_{b_idx}: HALT")
            continue
        if not b_moves:
            lines.append(f"L_{b_idx}: NOP")
            continue
        parts = []
        if lane != "1X32":
            parts.append(f"LANE={lane}")
        for g_str, s, d, tref in b_moves:
            if tref is not None:
                if tref in label_to_idx:
                    new_target = orig_to_new_idx.get(label_to_idx[tref], b_idx)
                    s_out = f"IMM(L_{new_target})"
                else:
                    orig_t = int(tref)
                    new_target = orig_to_new_idx.get(orig_t, b_idx)
                    s_out = f"IMM(L_{new_target})"
            else:
                s_out = s
            parts.append(f"{g_str}{s_out} -> {d}")
        lines.append(f"L_{b_idx}: {'; '.join(parts)}")

    out_s.parent.mkdir(parents=True, exist_ok=True)
    out_s.write_text("\n".join(lines) + "\n")
    print(f"[tpef_to_mahoraga] Lowered {len(instructions)} TPEF insns -> {len(all_bundles)} Mahoraga bundles -> {out_s}")

    if out_pc_map is not None:
        out_pc_map.parent.mkdir(parents=True, exist_ok=True)
        out_pc_map.write_text(json.dumps({str(k): v for k, v in sorted(orig_to_new_idx.items())}, indent=2) + "\n")
        print(f"[tpef_to_mahoraga] Wrote {len(orig_to_new_idx)} PC map entries -> {out_pc_map}")

    if out_dmem is not None:
        while len(dmem_bytes) % 4 != 0:
            dmem_bytes.append(0)
        words = []
        for i in range(0, len(dmem_bytes), 4):
            w = (dmem_bytes[i] |
                 (dmem_bytes[i + 1] << 8) |
                 (dmem_bytes[i + 2] << 16) |
                 (dmem_bytes[i + 3] << 24))
            words.append(f"{w:08x}")
        if not words:
            words = ["00000000"]
        out_dmem.parent.mkdir(parents=True, exist_ok=True)
        out_dmem.write_text("\n".join(words) + "\n")
        print(f"[tpef_to_mahoraga] Wrote {len(words)} DMEM words -> {out_dmem}")


def validate_arch_on_s(out_s: Path, arch_path: Path) -> None:
    import json as _json
    cfg = _json.loads(arch_path.read_text())
    alu_n = int(cfg.get("alu_count", cfg.get("N_ALU_SWAR", 2)))
    lsu_n = int(cfg.get("lsu_count", cfg.get("N_LSU", 2)))
    shf_n = int(cfg.get("shift_count", cfg.get("N_SHIFT_PERM", 1)))
    mul_n = int(cfg.get("mul_count", cfg.get("N_MUL_DIV", 1)))
    div_en = bool(cfg.get("div_en", cfg.get("FU_DIV_EN", True)))
    txt = out_s.read_text()
    for ln_no, raw in enumerate(txt.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.endswith(":"):
            continue
        if alu_n < 2 and "ALU1." in line:
            raise RuntimeError(f"archfile forbids ALU1 (alu_count={alu_n}) at {out_s}:{ln_no}: {line}")
        if lsu_n < 2 and "LSU1." in line:
            raise RuntimeError(f"archfile forbids LSU1 (lsu_count={lsu_n}) at {out_s}:{ln_no}: {line}")
        if shf_n == 0 and "SHIFT0." in line:
            raise RuntimeError(f"archfile forbids SHIFT0 (shift_count=0) at {out_s}:{ln_no}: {line}")
        if mul_n == 0 and "MUL0." in line:
            raise RuntimeError(f"archfile forbids MUL0 (mul_count=0) at {out_s}:{ln_no}: {line}")
        if (not div_en) and any(op in line for op in ("TRIG_DIV", "TRIG_REM")):
            raise RuntimeError(f"archfile forbids DIV/REM (div_en=false) at {out_s}:{ln_no}: {line}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Lower OpenASIP .tpef to Mahoraga v0.4 .s + DMEM .hex")
    ap.add_argument("tpef", type=Path, help="Input .tpef file")
    ap.add_argument("-a", "--adf", type=Path, default=DEFAULT_ADF, help="Path to mahoraga.adf")
    ap.add_argument("-o", "--output", type=Path, required=True, help="Output Mahoraga .s path")
    ap.add_argument("--dmem", type=Path, default=None, help="Optional output DMEM .hex path")
    ap.add_argument("--pc-map", type=Path, default=None, help="Optional output JSON mapping TPEF PC -> L_<bundle>")
    ap.add_argument("--archfile", type=Path, default=None, help="Optional arch_resolved.json to validate FU/op constraints")
    args = ap.parse_args()

    alu_lat = 2
    if args.archfile is not None:
        _ac = json.loads(args.archfile.read_text())
        alu_lat = int(_ac.get("alu_latency", _ac.get("G_ALU_LATENCY", 2)))
    lower_tpef(args.tpef, args.adf, args.output, args.dmem, args.pc_map, alu_lat=alu_lat)
    if args.archfile is not None:
        validate_arch_on_s(args.output, args.archfile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
