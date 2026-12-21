#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Mahoraga v0 - OpenASIP (.adf / .opp / .idf) Generator & Compiler Bridge
Parses ../../rtl/core/mahoraga_pkg.vhd and emits OpenASIP machine files.
"""
from __future__ import annotations
import argparse
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_VHD = REPO_ROOT / "rtl" / "core" / "mahoraga_pkg.vhd"
OUT_DIR = REPO_ROOT / "build" / "compiler"

CONST_INT_RE = re.compile(r"constant\s+(\w+)\s*:\s*(?:natural|integer)\s*:=\s*(\d+)\s*;")
CONST_BOOL_RE = re.compile(r"constant\s+(\w+)\s*:\s*boolean\s*:=\s*(true|false)\s*;", re.IGNORECASE)


def parse_mahoraga_pkg(vhd_path: Path) -> Dict[str, Any]:
    if not vhd_path.exists():
        raise FileNotFoundError(f"Cannot find {vhd_path}")
    text = vhd_path.read_text()

    cfg: Dict[str, Any] = {}
    for name, val in CONST_INT_RE.findall(text):
        cfg[name] = int(val)
    for name, val in CONST_BOOL_RE.findall(text):
        cfg[name] = val.lower() == "true"

    required = [
        "XLEN", "NUM_BUSES", "RF_NUM_REGS", "RF_READ_PORTS", "RF_WRITE_PORTS",
        "N_ALU_SWAR", "N_LSU", "N_SHIFT_PERM", "N_MUL_DIV",
        "FU_DIV_EN", "SWAR_NIBBLE_EN", "RF_INDIRECT_EN",
        "FU_AMO_EN", "FU_FPU_F_EN", "FU_FPU_D_EN",
    ]
    missing = [k for k in required if k not in cfg]
    if missing:
        raise ValueError(f"Missing constants in {vhd_path}: {missing}")
    return {k: cfg[k] for k in required}


def indent_xml(elem: ET.Element, level: int = 0) -> None:
    i = "\n" + level * "  "
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = i + "  "
        for child in elem:
            indent_xml(child, level + 1)
        if not elem.tail or not elem.tail.strip():
            elem.tail = i
    else:
        if level and (not elem.tail or not elem.tail.strip()):
            elem.tail = i


def build_opp_xml(cfg: Dict[str, Any]) -> ET.Element:
    xlen = cfg["XLEN"]
    wtype = "ULongWord" if xlen == 64 else "UIntWord"
    root = ET.Element("osal", version="0.1")
    custom_ops = [
        ("pext", 2, 1, "Mask-driven parallel bit extract"),
        ("bext", 2, 1, "Bitfield extract"),
        ("bins", 3, 1, "Bitfield insert"),
        ("swar_add8_sat", 2, 1, "4x8 saturating SWAR add"),
        ("swar_add16_sat", 2, 1, "2x16 saturating SWAR add"),
        ("swar_cmp_eq8", 2, 1, "4x8 SWAR equality compare"),
        ("zip", 2, 1, "Byte interleave"),
        ("unzip", 2, 1, "Byte de-interleave"),
        ("rol", 2, 1, "Rotate left"),
        ("ror", 2, 1, "Rotate right"),
        ("popcnt", 1, 1, "Population count"),
        ("clz", 1, 1, "Count leading zeros"),
        ("dot8", 2, 1, "4x8 signed dot product"),
        ("mac", 2, 1, "Multiply-accumulate"),
    ]
    for name, n_in, n_out, desc in custom_ops:
        op = ET.SubElement(root, "operation")
        ET.SubElement(op, "name").text = name.upper()
        ET.SubElement(op, "description").text = desc
        ET.SubElement(op, "inputs").text = str(n_in)
        ET.SubElement(op, "outputs").text = str(n_out)
        for idx in range(1, n_in + 1):
            inp = ET.SubElement(op, "in", {"element-count": "1", "element-width": str(xlen), "id": str(idx), "type": wtype})
            ET.SubElement(inp, "can-swap")
        for idx in range(1, n_out + 1):
            ET.SubElement(op, "out", {"element-count": "1", "element-width": str(xlen), "id": str(n_in + idx), "type": wtype})
    indent_xml(root)
    return root


def add_socket(root: ET.Element, name: str, direction: str, buses: List[str]) -> None:
    s = ET.SubElement(root, "socket", name=name)
    for b in buses:
        if direction == "input":
            ET.SubElement(s, "reads-from").append(ET.Element("bus", name=b))
        else:
            ET.SubElement(s, "writes-to").append(ET.Element("bus", name=b))


def build_adf_xml(cfg: Dict[str, Any]) -> ET.Element:
    xlen = cfg["XLEN"]
    num_buses = cfg["NUM_BUSES"]
    bus_names = [f"BUS{i}" for i in range(num_buses)]

    root = ET.Element("adf", version="1.19")
    ET.SubElement(root, "little-endian")

    # 1. Buses with guards, segment, and short-immediate support
    for b in bus_names:
        bus = ET.SubElement(root, "bus", name=b)
        ET.SubElement(bus, "width").text = str(xlen)
        g_true = ET.SubElement(bus, "guard")
        ET.SubElement(g_true, "always-true")
        # Native v0.5 BOOL_RF guards: B0 (simple+inv) and B1 (simple+inv)
        for b_idx in (0, 1):
            for tag in ("simple-expr", "inverted-expr"):
                g = ET.SubElement(bus, "guard")
                expr = ET.SubElement(g, tag)
                bl = ET.SubElement(expr, "bool")
                ET.SubElement(bl, "name").text = "BOOL_RF"
                ET.SubElement(bl, "index").text = str(b_idx)
        seg = ET.SubElement(bus, "segment", name="seg1")
        ET.SubElement(seg, "writes-to")
        si = ET.SubElement(bus, "short-immediate")
        ET.SubElement(si, "extension").text = "sign"
        ET.SubElement(si, "width").text = "32" if b in ("BUS0", "BUS1", "BUS4", "BUS5", "BUS6") else "21"

    # 2. Sockets (collected and emitted before function-units per ADF XSD)
    def add_sock(name: str, is_in: bool, b_list: List[str]):
        s = ET.SubElement(root, "socket", name=name)
        for bn in b_list:
            tag = "reads-from" if is_in else "writes-to"
            el = ET.SubElement(s, tag)
            ET.SubElement(el, "bus").text = bn
            ET.SubElement(el, "segment").text = "seg1"

    # Pre-declare RF_A (r0..31), RF_B (r32..63), BOOL, IMM, FU, and GCU sockets
    for p in range(2):
        add_sock(f"S_RFR{p}", False, bus_names)
    add_sock("S_RFW0", True, bus_names)
    for p in range(2, min(4, cfg["RF_READ_PORTS"])):
        add_sock(f"S_RFR{p}", False, bus_names)
    if cfg["RF_WRITE_PORTS"] >= 2:
        add_sock("S_RFW1", True, bus_names)
    add_sock("S_BOOL_R0", False, [b for b in ("BUS3", "BUS7") if b in bus_names] or [bus_names[-1]])
    add_sock("S_BOOL_W0", True, [b for b in ("BUS0", "BUS1", "BUS2", "BUS6") if b in bus_names] or [bus_names[0]])
    add_sock("S_IMM_OUT", False, bus_names)
    for i in range(cfg["N_ALU_SWAR"]):
        add_sock(f"S_ALU{i}_in1", True, bus_names)
        add_sock(f"S_ALU{i}_in2", True, bus_names)
        add_sock(f"S_ALU{i}_out1", False, bus_names)
    if cfg["N_SHIFT_PERM"] > 0:
        add_sock("S_SHIFT0_in1", True, bus_names)
        add_sock("S_SHIFT0_in2", True, bus_names)
        add_sock("S_SHIFT0_out1", False, bus_names)
    if cfg["N_MUL_DIV"] > 0:
        add_sock("S_MUL0_in1", True, bus_names)
        add_sock("S_MUL0_in2", True, bus_names)
        add_sock("S_MUL0_out1", False, bus_names)
    for i in range(cfg["N_LSU"]):
        add_sock(f"S_LSU{i}_addr", True, bus_names)
        add_sock(f"S_LSU{i}_wdata", True, bus_names)
        add_sock(f"S_LSU{i}_rdata", False, bus_names)
    add_sock("S_GCU_PC", True, bus_names)
    add_sock("S_GCU_RA_IN", True, bus_names)
    add_sock("S_GCU_RA_OUT", False, bus_names)

    # 3. Helper to add Function Units (ports -> operations -> address-space)
    def add_fu(name: str, as_name: str | None, ports: List[Tuple[str, int, bool, bool]],
               ops: List[Tuple[str, int, List[Tuple[int, str]]]]):
        fu = ET.SubElement(root, "function-unit", name=name)
        for pname, pw, _is_in, is_trig in ports:
            sname = f"S_{name}_{pname}"
            p_el = ET.SubElement(fu, "port", name=pname)
            ET.SubElement(p_el, "connects-to").text = sname
            ET.SubElement(p_el, "width").text = str(pw)
            if is_trig:
                ET.SubElement(p_el, "triggers")
                ET.SubElement(p_el, "sets-opcode")
        for opname, lat, binds in ops:
            op_el = ET.SubElement(fu, "operation")
            ET.SubElement(op_el, "name").text = opname.lower()
            for pid, pname in binds:
                ET.SubElement(op_el, "bind", name=str(pid)).text = pname
            pipe = ET.SubElement(op_el, "pipeline")
            for pid, pname in binds:
                is_out = pname in ("out1", "rdata")
                if not is_out:
                    rw = ET.SubElement(pipe, "reads", name=str(pid))
                    ET.SubElement(rw, "start-cycle").text = "0"
                    ET.SubElement(rw, "cycles").text = "1"
                else:
                    ww = ET.SubElement(pipe, "writes", name=str(pid))
                    ET.SubElement(ww, "start-cycle").text = str(max(lat - 1, 0))
                    ET.SubElement(ww, "cycles").text = "1"
        if as_name:
            ET.SubElement(fu, "address-space").text = as_name
        else:
            ET.SubElement(fu, "address-space")

    # ALU_SWAR units (G_ALU_LATENCY = 1 or 2; BOTH ALU0 and ALU1 unlocked in v0.5!)
    alu_ops_2in = ["add", "sub", "and", "ior", "xor", "eq", "gt", "gtu",
                   "swar_add8_sat", "swar_add16_sat", "swar_cmp_eq8"]
    n_adf_alu = cfg["N_ALU_SWAR"]
    alu_lat = int(cfg.get("alu_latency", cfg.get("ALU_LATENCY", 2)))
    for i in range(n_adf_alu):
        add_fu(
            f"ALU{i}", None,
            [("in1", xlen, True, False),
             ("in2", xlen, True, True),
             ("out1", xlen, False, False)],
            [(op, alu_lat, [(1, "in1"), (2, "in2"), (3, "out1")]) for op in alu_ops_2in],
        )

    # SHIFT_PERM units (2-cycle registered latency, 3-cycle for 2-stage pext)
    if cfg["N_SHIFT_PERM"] > 0:
        shf_2in = ["shl", "shr", "shru", "rol", "ror", "bext", "zip", "unzip"]
        shf_1in = ["popcnt", "clz"]
        ops = [(op, 3 if op == "pext" else 2, [(1, "in1"), (2, "in2"), (3, "out1")]) for op in shf_2in + ["pext"]]
        ops += [(op, 2, [(1, "in2"), (2, "out1")]) for op in shf_1in]
        add_fu(
            "SHIFT0", None,
            [("in1", xlen, True, False),
             ("in2", xlen, True, True),
             ("out1", xlen, False, False)],
            ops,
        )

    # MUL_DIV units (3-cycle pipelined mul/mac/dot8 in v0.5, XLEN+2 cycle iterative div/mod)
    if cfg["N_MUL_DIV"] > 0:
        div_lat = cfg["XLEN"] + 2
        mul_ops = [("mul", 3), ("mac", 3), ("dot8", 3)]
        if cfg["FU_DIV_EN"]:
            mul_ops += [("div", div_lat), ("divu", div_lat), ("mod", div_lat), ("modu", div_lat)]
        add_fu(
            "MUL0", None,
            [("in1", xlen, True, False),
             ("in2", xlen, True, True),
             ("out1", xlen, False, False)],
            [(op, lat, [(1, "in1"), (2, "in2"), (3, "out1")]) for op, lat in mul_ops],
        )

    # LSU units (3-cycle load, 2-cycle store)
    ld_ops = ["ld32", "ld16", "ldu16", "ld8", "ldu8"]
    st_ops = ["st32", "st16", "st8"]
    for i in range(cfg["N_LSU"]):
        ops = [(op, 3, [(1, "addr"), (2, "rdata")]) for op in ld_ops]
        ops += [(op, 2, [(1, "addr"), (2, "wdata")]) for op in st_ops]
        add_fu(
            f"LSU{i}", "data",
            [("addr", xlen, True, True),
             ("wdata", xlen, True, False),
             ("rdata", xlen, False, False)],
            ops,
        )

    # 4. Split Dual-Bank Register Files (RF_A r0..31 + RF_B r32..63 + 1-bit BOOL_RF)
    # Reserve r28..r31 in RF_A (4 spill regs) and r52..r63 in RF_B (r58=RA, r52..55=WAR, r56..57/59..63=save_pool)
    bank_size = cfg["RF_NUM_REGS"] // 2
    rf_a_alloc = max(bank_size - 4, 16)
    rf_b_alloc = max(bank_size - 12, 16)

    rf_a = ET.SubElement(root, "register-file", name="RF_A")
    ET.SubElement(rf_a, "type").text = "normal"
    ET.SubElement(rf_a, "size").text = str(rf_a_alloc)
    ET.SubElement(rf_a, "width").text = str(xlen)
    ET.SubElement(rf_a, "max-reads").text = "2"
    ET.SubElement(rf_a, "max-writes").text = "1"
    for p in range(2):
        port = ET.SubElement(rf_a, "port", name=f"r{p}")
        ET.SubElement(port, "connects-to").text = f"S_RFR{p}"
    port = ET.SubElement(rf_a, "port", name="w0")
    ET.SubElement(port, "connects-to").text = "S_RFW0"

    if cfg["RF_WRITE_PORTS"] >= 2 and cfg["RF_READ_PORTS"] >= 4:
        rf_b = ET.SubElement(root, "register-file", name="RF_B")
        ET.SubElement(rf_b, "type").text = "normal"
        ET.SubElement(rf_b, "size").text = str(rf_b_alloc)
        ET.SubElement(rf_b, "width").text = str(xlen)
        ET.SubElement(rf_b, "max-reads").text = "2"
        ET.SubElement(rf_b, "max-writes").text = "1"
        for p in range(2):
            port = ET.SubElement(rf_b, "port", name=f"r{p}")
            ET.SubElement(port, "connects-to").text = f"S_RFR{p + 2}"
        port = ET.SubElement(rf_b, "port", name="w0")
        ET.SubElement(port, "connects-to").text = "S_RFW1"

    brf = ET.SubElement(root, "register-file", name="BOOL_RF")
    ET.SubElement(brf, "type").text = "normal"
    ET.SubElement(brf, "size").text = "2"
    ET.SubElement(brf, "width").text = "1"
    ET.SubElement(brf, "max-reads").text = "2"
    ET.SubElement(brf, "max-writes").text = "1"
    ET.SubElement(ET.SubElement(brf, "port", name="r0"), "connects-to").text = "S_BOOL_R0"
    ET.SubElement(ET.SubElement(brf, "port", name="w0"), "connects-to").text = "S_BOOL_W0"

    # 5. Address spaces
    as_data = ET.SubElement(root, "address-space", name="data")
    ET.SubElement(as_data, "width").text = "8"
    ET.SubElement(as_data, "min-address").text = "0"
    ET.SubElement(as_data, "max-address").text = str((1 << min(xlen, 32)) - 1)
    ET.SubElement(as_data, "shared-memory").text = "true"

    as_inst = ET.SubElement(root, "address-space", name="instructions")
    ET.SubElement(as_inst, "width").text = "8"
    ET.SubElement(as_inst, "min-address").text = "0"
    ET.SubElement(as_inst, "max-address").text = "1048576"

    # 6. Global Control Unit
    gcu = ET.SubElement(root, "global-control-unit", name="GCU")
    p_pc = ET.SubElement(gcu, "port", name="pc")
    ET.SubElement(p_pc, "connects-to").text = "S_GCU_PC"
    ET.SubElement(p_pc, "width").text = str(xlen)
    ET.SubElement(p_pc, "triggers")
    ET.SubElement(p_pc, "sets-opcode")
    p_ra = ET.SubElement(gcu, "special-port", name="ra")
    ET.SubElement(p_ra, "connects-to").text = "S_GCU_RA_IN"
    ET.SubElement(p_ra, "connects-to").text = "S_GCU_RA_OUT"
    ET.SubElement(p_ra, "width").text = str(xlen)
    ET.SubElement(gcu, "return-address").text = "ra"
    for opname in ("jump", "call"):
        op_el = ET.SubElement(gcu, "ctrl-operation")
        ET.SubElement(op_el, "name").text = opname
        ET.SubElement(op_el, "bind", name="1").text = "pc"
        pipe = ET.SubElement(op_el, "pipeline")
        rw = ET.SubElement(pipe, "reads", name="1")
        ET.SubElement(rw, "start-cycle").text = "0"
        ET.SubElement(rw, "cycles").text = "1"
    ET.SubElement(gcu, "address-space").text = "instructions"
    ET.SubElement(gcu, "delay-slots").text = "1"
    ET.SubElement(gcu, "guard-latency").text = "1"

    # 7. Immediate Unit (for full XLEN constants)
    iu = ET.SubElement(root, "immediate-unit", name="IMM_UNIT")
    ET.SubElement(iu, "type").text = "normal"
    ET.SubElement(iu, "size").text = "1"
    ET.SubElement(iu, "width").text = str(xlen)
    ET.SubElement(iu, "max-reads").text = "1"
    ET.SubElement(iu, "max-writes").text = "1"
    ET.SubElement(iu, "extension").text = "sign"
    ET.SubElement(ET.SubElement(iu, "port", name="out0"), "connects-to").text = "S_IMM_OUT"

    indent_xml(root)
    return root


def build_idf_xml(cfg: Dict[str, Any]) -> ET.Element:
    root = ET.Element("idf", version="1.0")
    rf_el = ET.SubElement(root, "rf-implementation", name="RF_SHARED")
    ET.SubElement(rf_el, "hdb-file").text = "mahoraga_v0.hdb"
    ET.SubElement(rf_el, "id").text = "work.rf_shared"

    mappings = [
        *[("ALU" + str(i), "work.fu_alu_swar") for i in range(cfg["N_ALU_SWAR"])],
        *([("SHIFT0", "work.fu_shift_perm")] if cfg["N_SHIFT_PERM"] > 0 else []),
        *([("MUL0", "work.fu_mul_div")] if cfg["N_MUL_DIV"] > 0 else []),
        *[("LSU" + str(i), "work.fu_lsu") for i in range(cfg["N_LSU"])],
        ("GCU", "work.fu_gcu"),
    ]
    for unit, ent in mappings:
        fu_el = ET.SubElement(root, "fu-implementation", name=unit)
        ET.SubElement(fu_el, "hdb-file").text = "mahoraga_v0.hdb"
        ET.SubElement(fu_el, "id").text = ent
    indent_xml(root)
    return root


def normalize_arch_cfg(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Accept either VHDL-style keys (NUM_BUSES, N_ALU_SWAR, ...) or arch JSON keys (bus_count, alu_count, ...)."""
    def pick(vhd_key: str, json_key: str, default: Any) -> Any:
        if json_key in raw:
            return raw[json_key]
        if vhd_key in raw:
            return raw[vhd_key]
        return default

    rf_a_size = int(raw.get("rf_a_size", int(pick("RF_NUM_REGS", "rf_num_regs", 64)) // 2))
    rf_b_size = int(raw.get("rf_b_size", int(pick("RF_NUM_REGS", "rf_num_regs", 64)) // 2))
    rf_num = rf_a_size + rf_b_size
    bool_rf_size = int(raw.get("bool_rf_size", 2))
    bus_count = int(pick("NUM_BUSES", "bus_count", 8))
    alu_count = int(pick("N_ALU_SWAR", "alu_count", 2))
    lsu_count = int(pick("N_LSU", "lsu_count", 2))
    shift_count = int(pick("N_SHIFT_PERM", "shift_count", 1))
    mul_count = int(pick("N_MUL_DIV", "mul_count", 1))
    xlen = int(pick("XLEN", "xlen", 32))
    div_en = bool(pick("FU_DIV_EN", "div_en", True)) if mul_count > 0 else False
    rf_ind_en = bool(pick("RF_INDIRECT_EN", "rf_indirect_en", True))
    alu_lat = int(pick("G_ALU_LATENCY", "alu_latency", 2))
    if alu_lat not in (1, 2):
        raise ValueError(f"alu_latency must be 1 or 2, got {alu_lat}")
    return {
        # VHDL-style keys (backward compatible)
        "XLEN": xlen,
        "NUM_BUSES": bus_count,
        "RF_NUM_REGS": rf_num,
        "RF_READ_PORTS": int(pick("RF_READ_PORTS", "rf_read_ports", 4 if rf_b_size > 0 else 2)),
        "RF_WRITE_PORTS": int(pick("RF_WRITE_PORTS", "rf_write_ports", 2 if rf_b_size > 0 else 1)),
        "N_ALU_SWAR": alu_count,
        "N_LSU": lsu_count,
        "N_SHIFT_PERM": shift_count,
        "N_MUL_DIV": mul_count,
        "FU_DIV_EN": div_en,
        "SWAR_NIBBLE_EN": bool(pick("SWAR_NIBBLE_EN", "swar_nibble_en", False)),
        "RF_INDIRECT_EN": rf_ind_en,
        "FU_AMO_EN": bool(pick("FU_AMO_EN", "fu_amo_en", False)),
        "FU_FPU_F_EN": bool(pick("FU_FPU_F_EN", "fu_fpu_f_en", False)),
        "FU_FPU_D_EN": bool(pick("FU_FPU_D_EN", "fu_fpu_d_en", False)),
        # Unified archfile JSON keys
        "bus_count": bus_count,
        "alu_count": alu_count,
        "lsu_count": lsu_count,
        "shift_count": shift_count,
        "mul_count": mul_count,
        "xlen": xlen,
        "div_en": div_en,
        "rf_indirect_en": rf_ind_en,
        "rf_a_size": rf_a_size,
        "rf_b_size": rf_b_size,
        "bool_rf_size": bool_rf_size,
        "alu_latency": alu_lat,
    }


def generate_from_cfg(raw_cfg: Dict[str, Any], out_dir: Path, source_label: str = "arch-config") -> Dict[str, Any]:
    cfg = normalize_arch_cfg(raw_cfg)
    out_dir.mkdir(parents=True, exist_ok=True)

    opp_path = out_dir / "mahoraga.opp"
    adf_path = out_dir / "mahoraga.adf"
    idf_path = out_dir / "mahoraga.idf"
    json_path = out_dir / "mahoraga_config.json"
    arch_path = out_dir / "arch_resolved.json"

    for path, elem in [
        (opp_path, build_opp_xml(cfg)),
        (adf_path, build_adf_xml(cfg)),
        (idf_path, build_idf_xml(cfg)),
    ]:
        ET.ElementTree(elem).write(path, encoding="utf-8", xml_declaration=True)
        ET.parse(path)  # Validate XML well-formedness

    json_path.write_text(json.dumps(cfg, indent=2) + "\n")
    arch_path.write_text(json.dumps(cfg, indent=2) + "\n")
    print(f"[idf_compiler_maker] Parsed {source_label}")
    print(f"[idf_compiler_maker] Generated {opp_path}, {adf_path}, {idf_path}, {json_path}")
    return cfg


def generate_all(out_dir: Path, pkg_vhd: Path = PKG_VHD) -> Dict[str, Any]:
    cfg = parse_mahoraga_pkg(pkg_vhd)
    return generate_from_cfg(cfg, out_dir, str(pkg_vhd))


def main() -> int:
    ap = argparse.ArgumentParser(description="Mahoraga v0 OpenASIP Compiler Bridge")
    ap.add_argument("--gen-only", action="store_true", help="Generate and validate .adf/.opp/.idf/.json")
    ap.add_argument("--archfile", type=Path, default=None, help="Optional arch JSON file (bypasses VHDL scraping)")
    ap.add_argument("--pkg-vhd", type=Path, default=PKG_VHD, help="Override mahoraga_pkg.vhd path")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR, help="Override output directory")
    ap.add_argument("--compile", nargs="+", metavar="SRC", help="Compile C/C++ sources via OpenASIP tcecc")
    ap.add_argument("--rv32-compile", metavar="SRC", help="Compile bare-metal RV32I C via RISC-V GCC")
    ap.add_argument("-o", "--output", type=Path, help="Output file path or prefix")
    ap.add_argument("-O3", action="store_true", help="Enable -O3 optimization")
    ap.add_argument("--intrinsics", action="store_true", help="Define __MAHORAGA__=1 for mahoraga_intrinsics.h")
    args = ap.parse_args()

    if args.archfile is not None:
        generate_from_cfg(json.loads(args.archfile.read_text()), args.out_dir, str(args.archfile))
    else:
        generate_all(args.out_dir, args.pkg_vhd)

    if args.gen_only and not args.compile and not args.rv32_compile:
        return 0

    if args.compile:
        tcecc = shutil.which("tcecc")
        wrapper = Path(__file__).resolve().parent / "openasip_run.sh"
        if not tcecc and wrapper.exists():
            tcecc = str(wrapper)
        if not tcecc:
            print("[idf_compiler_maker] tcecc not installed on this host; skipping .tpef compilation (no fake output emitted).")
            return 1
        if not args.output:
            ap.error("--compile requires -o <out_prefix_or_tpef>")
        out_str = str(args.output)
        tpef_path = args.output if out_str.endswith(".tpef") else Path(out_str + ".tpef")
        tpef_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [tcecc]
        if tcecc == str(wrapper):
            cmd.append("tcecc")
        cmd += [
            "--little-endian",
            "-a", str(args.out_dir / "mahoraga.adf"),
            *(["-D__MAHORAGA__=1"] if args.intrinsics else []),
            "-I", str(Path(__file__).resolve().parent),
            *(["-O3"] if args.O3 else ["-O2"]),
            *[str(Path(s)) for s in args.compile],
            "-o", str(tpef_path),
        ]
        print("[idf_compiler_maker] Running:", " ".join(cmd))
        res = subprocess.run(cmd, check=False)
        if res.returncode != 0:
            return res.returncode
        if not out_str.endswith(".tpef"):
            lower_py = Path(__file__).resolve().parent / "tpef_to_mahoraga.py"
            asm_py = REPO_ROOT / "tools" / "asm" / "mahoraga_asm.py"
            s_path = Path(out_str + ".s")
            dmem_path = Path(out_str + "_dmem.hex")
            imem_path = Path(out_str + "_imem.hex")
            lres = subprocess.run(
                [sys.executable, str(lower_py), str(tpef_path), "-o", str(s_path), "--dmem", str(dmem_path)],
                check=False,
            )
            if lres.returncode != 0:
                return lres.returncode
            ares = subprocess.run(
                [sys.executable, str(asm_py), str(s_path), "-o", str(imem_path)],
                check=False,
            )
            return ares.returncode
        return 0

    if args.rv32_compile:
        rv_gcc = shutil.which("riscv32-unknown-elf-gcc") or shutil.which("riscv64-unknown-elf-gcc")
        if not rv_gcc:
            print("[idf_compiler_maker] No riscv32/64-unknown-elf-gcc found; skipping RV32 compile.")
            return 0
        if not args.output:
            ap.error("--rv32-compile requires -o <out.elf>")
        cmd = [
            rv_gcc, "-march=rv32i", "-mabi=ilp32", "-O2", "-nostdlib", "-ffreestanding",
            "-I", str(Path(__file__).resolve().parent),
            args.rv32_compile, "-lgcc", "-o", str(args.output),
        ]
        print("[idf_compiler_maker] Running:", " ".join(cmd))
        res = subprocess.run(cmd, check=False)
        return res.returncode

    return 0


if __name__ == "__main__":
    sys.exit(main())
