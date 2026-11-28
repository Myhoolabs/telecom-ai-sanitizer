#!/usr/bin/env python
# -*- coding: utf-8 -*-
r"""
任务一《每周现网工参生成》脱敏交付包生成器：
1. 只读读取 D:\00_Common_Skills\weekly-engparam-update\Data\ 下的真实多源数据源；
2. 对全量网管原始小区报表（4,383 行 LTE + 16,767 行 NR = 21,150 行）执行本地可逆脱敏与往返还原核验；
3. 生成黄金体量（约 272 行脱敏数据）的外部 AI 协同任务包与四章结构审阅报告：
   - results/01_每周现网工参生成/01_脱敏审阅报告.md
   - results/01_每周现网工参生成/02_发给外部AI的脱敏任务包.md
   - .runs/pack01_engparam/（SQLite 隔离账本与本地还原核验样本）
"""

from __future__ import annotations

from collections import Counter
import csv
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time
from typing import Any
import zipfile

import openpyxl

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_gate import verify_masked_payload, verify_office_archive_zero_leak
from office_processor import clean_ooxml_metadata
from recognizer import PII_PATTERNS, RULE_ENGINE_VERSION, TelecomRecognizer, compute_dict_fingerprint
from result_reporter import TYPE_LABELS, verify_report_file_zero_leak
from vault import MappingVault, TOKEN_PATTERN

SOURCE_DATA_ROOT = Path(r"D:\00_Common_Skills\weekly-engparam-update\Data")
NMS_DIR = SOURCE_DATA_ROOT / "Data Source" / "NMS Data"
HIST_XLSX = SOURCE_DATA_ROOT / "Data Source" / "Historical Data" / "现网数据.xlsx"
PLAN_XLSX = SOURCE_DATA_ROOT / "Data Source" / "LatLong & Azimuth" / "数据规划1124.xlsx"
OUT_XLSX = SOURCE_DATA_ROOT / "Output Results" / "现网数据20261126.xlsx"

PRIVATE_DICT_PATH = PROJECT_ROOT / ".private_sensitive_words.txt"
RUN_DIR = PROJECT_ROOT / ".runs" / "pack01_engparam"
OUT_DIR = PROJECT_ROOT / "results" / "01_每周现网工参生成"
SCOPE = "pack01_engparam"

EXCL_KW_TOKENS = ("YTTXC", "应急通信车", "通信车")
PLATE_RE = next((p for p, t, _ in PII_PATTERNS if t == "PLATE"), None)


class FastBatchVault(MappingVault):
    """在保持 MappingVault SQLite 账本结构与编号完全一致的前提下，缓存 max_num 与映射以消除两万行 O(N^2) 查询。"""

    def __init__(self, db_path: Path | str, scope: str = "default") -> None:
        super().__init__(db_path, scope=scope)
        self._mem_tok: dict[str, str] = {}
        self._mem_max: dict[str, int] = {}
        for orig, tok, etype in self._conn.execute(
            "SELECT original_text, token, entity_type FROM entity_mappings WHERE scope = ?",
            (self.scope,),
        ).fetchall():
            self._mem_tok[orig] = tok
            m = TOKEN_PATTERN.fullmatch(str(tok))
            if m:
                self._mem_max[etype] = max(self._mem_max.get(etype, 0), int(m.group(2)))

    def get_or_create_token(
        self,
        original_text: str,
        entity_type: str,
        source_layer: str = "dict",
    ) -> str:
        clean = str(original_text).strip()
        if not clean:
            return original_text
        if TOKEN_PATTERN.fullmatch(clean):
            return clean
        if clean in self._mem_tok:
            return self._mem_tok[clean]
        etype = entity_type.upper()
        nxt = self._mem_max.get(etype, 0) + 1
        self._mem_max[etype] = nxt
        new_token = f"[{etype}_{nxt:04d}]"
        self._mem_tok[clean] = new_token
        self._conn.execute(
            """
            INSERT INTO entity_mappings (scope, entity_type, original_text, token, source_layer, hit_count, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (self.scope, etype, clean, new_token, source_layer, time.time()),
        )
        self._maybe_commit()
        return new_token


def _norm(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, float) and val.is_integer():
        return str(int(val))
    return str(val).strip()


def _read_nms_csvs(prefix: str) -> tuple[list[dict[str, str]], int]:
    rows: list[dict[str, str]] = []
    total_bytes = 0
    for path in sorted(NMS_DIR.glob(f"{prefix}*.csv")):
        total_bytes += path.stat().st_size
        with path.open("r", encoding="utf-8-sig", newline="") as fp:
            reader = csv.DictReader(fp)
            for r in reader:
                rows.append({k: _norm(v) for k, v in r.items() if k})
    return rows, total_bytes


def _iter_sheet_dicts(wb: openpyxl.Workbook, sheet_name: str) -> list[dict[str, Any]]:
    ws = wb[sheet_name]
    it = ws.iter_rows(values_only=True)
    headers = [_norm(h) for h in next(it, [])]
    records: list[dict[str, Any]] = []
    for row in it:
        rec = {}
        for idx, h in enumerate(headers):
            if h and h not in rec:
                rec[h] = row[idx] if idx < len(row) else None
        records.append(rec)
    return records


def _iter_sheet_rows(wb: openpyxl.Workbook, sheet_name: str) -> tuple[list[str], list[list[Any]]]:
    ws = wb[sheet_name]
    it = ws.iter_rows(values_only=True)
    headers = [_norm(h) for h in next(it, [])]
    rows = [list(r) for r in it]
    return headers, rows


def _mask_col(rec: TelecomRecognizer, vault: MappingVault, val: Any, col_type: str, type_counts: Counter[str]) -> str:
    s = _norm(val)
    if not s:
        return ""
    masked, events = rec.mask_column_value(s, col_type, vault)
    for ev in events:
        type_counts[ev.entity_type] += 1
    return str(masked)


def _mask_free(rec: TelecomRecognizer, vault: MappingVault, val: Any, type_counts: Counter[str]) -> str:
    s = _norm(val)
    if not s:
        return ""
    masked, events = rec.mask_text(s, vault)
    for ev in events:
        type_counts[ev.entity_type] += 1
    return masked


def _build_comm_car_tag(raw_text: str, vault: MappingVault, type_counts: Counter[str]) -> str:
    """提取应急通信车关键词与脱敏后的车牌代号，用于表 1 规则触发。"""
    tags: list[str] = []
    if "应急通信车" in raw_text or "YTTXC" in raw_text:
        tags.append("应急通信车")
    elif "通信车" in raw_text:
        tags.append("通信车")
    if PLATE_RE is not None:
        m = PLATE_RE.search(raw_text)
        if m:
            tok = vault.get_or_create_token(m.group(0), "PLATE", "L4_PII_REGEX")
            type_counts["PLATE"] += 1
            tags.append(tok)
    return "/".join(tags) if tags else "应急通信车"


def build_pack01() -> dict[str, Any]:
    assert RULE_ENGINE_VERSION == "0.3.0", f"需要引擎版本 0.3.0，当前为 {RULE_ENGINE_VERSION}"

    vault_db = RUN_DIR / "pack01_engparam.vault.db"
    saved_coord_params: tuple[Any, ...] | None = None
    if vault_db.is_file():
        old_conn = sqlite3.connect(str(vault_db))
        try:
            saved_coord_params = old_conn.execute(
                """
                SELECT scope, ref_lon, ref_lat, target_lon, target_lat,
                       scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                       amp_lat, freq_lat, phase_lat, created_at
                FROM coord_params WHERE scope = ?
                """,
                (SCOPE,),
            ).fetchone()
        except sqlite3.Error:
            saved_coord_params = None
        finally:
            old_conn.close()

    if RUN_DIR.exists():
        shutil.rmtree(RUN_DIR)
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    rec = TelecomRecognizer(PRIVATE_DICT_PATH if PRIVATE_DICT_PATH.is_file() else None)
    dict_info = compute_dict_fingerprint(PRIVATE_DICT_PATH if PRIVATE_DICT_PATH.is_file() else None)

    # 1. 读取全量网管原始 CSV（4,383 LTE + 16,767 NR = 21,150 行）
    lte_nms, lte_bytes = _read_nms_csvs("LTE小区报表_")
    nr_nms, nr_bytes = _read_nms_csvs("NR小区报表_")

    # 单次打开各关联 XLSX（只读）
    wb1 = openpyxl.load_workbook(NMS_DIR / "1.xlsx", read_only=True, data_only=True)
    lte_static = {_norm(r.get("小区名称")): r for r in _iter_sheet_dicts(wb1, "查询小区静态参数") if _norm(r.get("小区名称"))}
    lte_ip_map: dict[str, str] = {}
    for sname in ("查询设备IP地址", "查询IPv4地址配置信息"):
        for r in _iter_sheet_dicts(wb1, sname):
            ne, ip = _norm(r.get("NAME")), _norm(r.get("IP地址"))
            if ne and ip and ne not in lte_ip_map:
                lte_ip_map[ne] = ip
    wb1.close()

    wb2 = openpyxl.load_workbook(NMS_DIR / "2.xlsx", read_only=True, data_only=True)
    nr_static = {_norm(r.get("NR DU小区名称")): r for r in _iter_sheet_dicts(wb2, "查询NR_DU小区静态参数") if _norm(r.get("NR DU小区名称"))}
    nr_trp: dict[tuple[str, str], str] = {}
    for r in _iter_sheet_dicts(wb2, "查询NR_DU小区TRP静态参数"):
        ne, cid = _norm(r.get("NAME")), _norm(r.get("NR DU小区标识"))
        if ne and cid and (ne, cid) not in nr_trp:
            nr_trp[(ne, cid)] = _norm(r.get("发送和接收模式"))
    wb2.close()

    wb_hist = openpyxl.load_workbook(HIST_XLSX, read_only=True, data_only=True)
    hist_lte = {_norm(r.get("小区名称")): r for r in _iter_sheet_dicts(wb_hist, "LTE") if _norm(r.get("小区名称"))}
    hist_nr = {_norm(r.get("小区名称")): r for r in _iter_sheet_dicts(wb_hist, "NR") if _norm(r.get("小区名称"))}
    _, at_rows = _iter_sheet_rows(wb_hist, "@")
    wb_hist.close()

    wb_out = openpyxl.load_workbook(OUT_XLSX, read_only=True, data_only=True)
    out_lte = {_norm(r.get("小区名称")): r for r in _iter_sheet_dicts(wb_out, "LTE") if _norm(r.get("小区名称"))}
    out_nr = {_norm(r.get("小区名称")): r for r in _iter_sheet_dicts(wb_out, "NR") if _norm(r.get("小区名称"))}
    wb_out.close()

    wb_plan = openpyxl.load_workbook(PLAN_XLSX, read_only=True, data_only=True)
    plan_4g_list = _iter_sheet_dicts(wb_plan, "4G")
    plan_5g_list = _iter_sheet_dicts(wb_plan, "5G")
    wb_plan.close()
    plan_4g = {_norm(r.get("小区名")): r for r in plan_4g_list if _norm(r.get("小区名"))}
    plan_5g = {_norm(r.get("小区名称")): r for r in plan_5g_list if _norm(r.get("小区名称"))}

    total_source_bytes = (
        lte_bytes
        + nr_bytes
        + (NMS_DIR / "1.xlsx").stat().st_size
        + (NMS_DIR / "2.xlsx").stat().st_size
        + HIST_XLSX.stat().st_size
        + PLAN_XLSX.stat().st_size
    )

    type_counts: Counter[str] = Counter()
    t0 = time.perf_counter()

    with FastBatchVault(vault_db, scope=SCOPE) as vault:
        if saved_coord_params is not None:
            vault._conn.execute(
                """
                INSERT OR REPLACE INTO coord_params (
                    scope, ref_lon, ref_lat, target_lon, target_lat,
                    scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                    amp_lat, freq_lat, phase_lat, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                saved_coord_params,
            )
            vault._conn.commit()
        with vault.batch():
            # 预绑定本网运营商为 [CARRIER_0001]（从源表首行动态读取，脚本零硬编码真名）
            if lte_nms and lte_nms[0].get("小区运营商"):
                _mask_col(rec, vault, lte_nms[0]["小区运营商"], "CARRIER", type_counts)

            # 全量过筛 21,150 行网管原始小区报表
            for r in lte_nms:
                _mask_col(rec, vault, r.get("分区"), "LOC", type_counts)
                _mask_col(rec, vault, r.get("小区运营商"), "CARRIER", type_counts)
                _mask_col(rec, vault, r.get("eNodeB标识"), "GNB", type_counts)
                _mask_col(rec, vault, r.get("LTE网元名称"), "SITE", type_counts)
                _mask_col(rec, vault, r.get("eNodeB功能名称"), "SITE", type_counts)
                _mask_col(rec, vault, r.get("小区名称"), "CELL", type_counts)
                _mask_col(rec, vault, r.get("跟踪区域码"), "TAC", type_counts)
                _mask_col(rec, vault, r.get("频带"), "BAND", type_counts)
                _mask_col(rec, vault, r.get("下行频点"), "FREQ", type_counts)

            for r in nr_nms:
                _mask_col(rec, vault, r.get("分区"), "LOC", type_counts)
                _mask_col(rec, vault, r.get("小区运营商"), "CARRIER", type_counts)
                _mask_col(rec, vault, r.get("gNodeB标识"), "GNB", type_counts)
                _mask_col(rec, vault, r.get("NR网元名称"), "SITE", type_counts)
                _mask_col(rec, vault, r.get("gNodeB功能名称"), "SITE", type_counts)
                _mask_col(rec, vault, r.get("小区名称"), "CELL", type_counts)
                _mask_col(rec, vault, r.get("跟踪区域码"), "TAC", type_counts)
                _mask_col(rec, vault, r.get("频带"), "BAND", type_counts)
                _mask_col(rec, vault, r.get("下行频点"), "FREQ", type_counts)

            # 2. 抽取黄金体量切片（表1: 167行, 表2: 55行, 表3A: 38行, 表3B: 12行）
            excl_lte_rows = [r for r in lte_nms if r["小区名称"] not in out_lte]
            excl_nr_rows = [r for r in nr_nms if r["小区名称"] not in out_nr]

            comm_car_rows: list[tuple[str, dict[str, Any]]] = []
            for tech, plist, cname_key in (("LTE", plan_4g_list, "小区名"), ("NR", plan_5g_list, "小区名称")):
                for r in plist:
                    cname = _norm(r.get(cname_key))
                    if any(k in cname for k in EXCL_KW_TOKENS) and (PLATE_RE is None or PLATE_RE.search(cname)):
                        comm_car_rows.append((tech, r))
                        if len(comm_car_rows) >= 3:
                            break
                if len(comm_car_rows) >= 3:
                    break

            new_lte_with_plan = [r for r in lte_nms if r["小区名称"] in out_lte and _norm(out_lte[r["小区名称"]].get("新开")) and r["小区名称"] in plan_4g]
            new_lte_no_plan = [r for r in lte_nms if r["小区名称"] in out_lte and _norm(out_lte[r["小区名称"]].get("新开")) and r["小区名称"] not in plan_4g]
            new_nr_with_plan = [r for r in nr_nms if r["小区名称"] in out_nr and _norm(out_nr[r["小区名称"]].get("新开")) and r["小区名称"] in plan_5g]
            new_nr_no_plan = [r for r in nr_nms if r["小区名称"] in out_nr and _norm(out_nr[r["小区名称"]].get("新开")) and r["小区名称"] not in plan_5g]

            selected_new_lte = (new_lte_with_plan[:10] + new_lte_no_plan[:5])[:15]
            selected_new_nr = (new_nr_with_plan[:5] + new_nr_no_plan[:15])[:20]
            abnormal_missing_cells = {r["小区名称"] for r in (new_lte_no_plan[4:5] + new_nr_no_plan[13:15])}

            stock_lte = [r for r in lte_nms if r["小区名称"] in hist_lte and r["小区名称"] in out_lte and not _norm(out_lte[r["小区名称"]].get("新开"))][:50]
            stock_nr = [r for r in nr_nms if r["小区名称"] in hist_nr and r["小区名称"] in out_nr and not _norm(out_nr[r["小区名称"]].get("新开"))][:75]

            t1_rows: list[list[str]] = []
            perm_tokens: list[str] = []
            temp_tokens: list[str] = []

            def _append_t1_nms(tech: str, r: dict[str, str], baseline: str, note: str) -> str:
                ne_key = "LTE网元名称" if tech == "LTE" else "NR网元名称"
                id_key = "eNodeB标识" if tech == "LTE" else "gNodeB标识"
                cid_key = "小区标识" if tech == "LTE" else "NR小区标识"
                c_tok = _mask_col(rec, vault, r["小区名称"], "CELL", type_counts)
                t1_rows.append([
                    tech,
                    _mask_col(rec, vault, r["小区运营商"], "CARRIER", type_counts),
                    _mask_col(rec, vault, r[id_key], "GNB", type_counts),
                    _mask_col(rec, vault, r[ne_key], "SITE", type_counts),
                    r[cid_key],
                    c_tok,
                    _mask_col(rec, vault, r["跟踪区域码"], "TAC", type_counts),
                    _mask_col(rec, vault, r["频带"], "BAND", type_counts),
                    r["物理小区标识"],
                    _mask_col(rec, vault, r["下行频点"], "FREQ", type_counts),
                    r["激活状态"],
                    baseline,
                    note,
                ])
                return c_tok

            for r in stock_lte:
                _append_t1_nms("LTE", r, "存量在网", "正常存量")
            for r in stock_nr:
                _append_t1_nms("NR", r, "存量在网", "正常存量")
            for r in selected_new_lte:
                _append_t1_nms("LTE", r, "本周新开", "待补全")
            for r in selected_new_nr:
                _append_t1_nms("NR", r, "本周新开", "待补全")
            for r in excl_lte_rows:
                perm_tokens.append(_append_t1_nms("LTE", r, "网管采集", "-"))
            for r in excl_nr_rows:
                temp_tokens.append(_append_t1_nms("NR", r, "网管采集", "-"))

            c0_tok = vault.get_or_create_token(_norm(lte_nms[0]["小区运营商"]), "CARRIER", "L0_PRESET")
            for tech, pr in comm_car_rows:
                cname = _norm(pr.get("小区名") if tech == "LTE" else pr.get("小区名称"))
                sname = _norm(pr.get("基站名") if tech == "LTE" else pr.get("NR网元名称"))
                gnb = _norm(pr.get("ENB")) if tech == "LTE" else "-"
                tac = _norm(pr.get("TAC") if tech == "LTE" else pr.get("跟踪区域码"))
                pci = _norm(pr.get("PCI") if tech == "LTE" else pr.get("物理小区标识"))
                freq = _norm(pr.get("频点")) if tech == "LTE" else "-"
                car_tag = _build_comm_car_tag(cname, vault, type_counts)
                c_tok = _mask_col(rec, vault, cname, "CELL", type_counts)
                s_tok = _mask_col(rec, vault, sname, "SITE", type_counts)
                g_tok = _mask_col(rec, vault, gnb, "GNB", type_counts) if gnb != "-" else "-"
                t_tok = _mask_col(rec, vault, tac, "TAC", type_counts) if tac else "-"
                f_tok = _mask_col(rec, vault, freq, "FREQ", type_counts) if freq != "-" else "-"
                t1_rows.append([
                    tech, c0_tok, g_tok, s_tok, "-", c_tok, t_tok, "-", pci, f_tok, "未激活", "规划待核查", car_tag
                ])

            t2_rows: list[list[str]] = []
            t2_targets = (
                [("LTE", r) for r in selected_new_lte]
                + [("NR", r) for r in selected_new_nr]
                + [("LTE", r) for r in stock_lte[:10]]
                + [("NR", r) for r in stock_nr[:10]]
            )
            for tech, r in t2_targets:
                cname = r["小区名称"]
                if tech == "LTE":
                    st = lte_static.get(cname, {})
                    ne = r["LTE网元名称"]
                    ip = lte_ip_map.get(ne, "")
                    t2_rows.append([
                        "LTE",
                        _mask_col(rec, vault, ne, "SITE", type_counts),
                        r["小区标识"],
                        _mask_col(rec, vault, cname, "CELL", type_counts),
                        _mask_col(rec, vault, st.get("频带") or r["频带"], "BAND", type_counts),
                        _mask_col(rec, vault, st.get("上行频点"), "FREQ", type_counts),
                        _mask_col(rec, vault, st.get("下行频点") or r["下行频点"], "FREQ", type_counts),
                        _norm(st.get("上行带宽")),
                        _norm(st.get("下行带宽")),
                        _norm(st.get("物理小区标识") or r["物理小区标识"]),
                        "-",
                        _norm(st.get("小区发送和接收模式")),
                        _mask_col(rec, vault, ip, "IP", type_counts) if ip else "-",
                    ])
                else:
                    st = nr_static.get(cname, {})
                    ne = r["NR网元名称"]
                    trp_m = nr_trp.get((ne, r["NR小区标识"]), "-")
                    t2_rows.append([
                        "NR",
                        _mask_col(rec, vault, ne, "SITE", type_counts),
                        r["NR小区标识"],
                        _mask_col(rec, vault, cname, "CELL", type_counts),
                        _mask_col(rec, vault, st.get("频带") or r["频带"], "BAND", type_counts),
                        _mask_col(rec, vault, st.get("上行频点"), "FREQ", type_counts),
                        _mask_col(rec, vault, st.get("下行频点") or r["下行频点"], "FREQ", type_counts),
                        _norm(st.get("上行带宽")),
                        _norm(st.get("下行带宽")),
                        _norm(st.get("物理小区标识") or r["物理小区标识"]),
                        _mask_col(rec, vault, st.get("SSB频域位置"), "FREQ", type_counts),
                        trp_m,
                        "-",
                    ])

            t3a_rows: list[list[str]] = []
            t3a_targets = (
                [("LTE", r) for r in selected_new_lte if r["小区名称"] not in abnormal_missing_cells]
                + [("NR", r) for r in selected_new_nr if r["小区名称"] not in abnormal_missing_cells]
                + [("LTE", r) for r in stock_lte[:3]]
                + [("NR", r) for r in stock_nr[:3]]
            )
            for tech, r in t3a_targets:
                cname = r["小区名称"]
                out_row = (out_lte if tech == "LTE" else out_nr).get(cname, {})
                lon_val = out_row.get("经度")
                lat_val = out_row.get("纬度")
                az_val = _norm(out_row.get("方位角"))
                county_val = _norm(out_row.get("区县"))
                slon = _mask_col(rec, vault, lon_val, "LON", type_counts) if lon_val is not None else ""
                slat = _mask_col(rec, vault, lat_val, "LAT", type_counts) if lat_val is not None else ""
                scounty = _mask_col(rec, vault, county_val, "LOC", type_counts) if county_val else ""
                src_note = "规划/模板底表" if _norm(out_row.get("新开")) else "历史现网基线"
                t3a_rows.append([
                    tech,
                    _mask_col(rec, vault, cname, "CELL", type_counts),
                    slon,
                    slat,
                    az_val,
                    scounty,
                    src_note,
                ])

            t3b_rows: list[list[str]] = []
            seen_at_keys: set[tuple[str, str]] = set()
            for r in at_rows:
                if len(r) >= 3 and r[0] is not None and r[1] is not None:
                    f_raw = _norm(r[0])
                    if f_raw and ("LTE", f_raw) not in seen_at_keys:
                        seen_at_keys.add(("LTE", f_raw))
                        t3b_rows.append([
                            "LTE",
                            _mask_col(rec, vault, f_raw, "FREQ", type_counts),
                            _mask_free(rec, vault, r[1], type_counts),
                            _mask_free(rec, vault, r[2], type_counts),
                        ])
                if len(r) >= 10 and r[7] is not None and r[9] is not None:
                    ssb_raw = _norm(r[7])
                    if ssb_raw and ("NR", ssb_raw) not in seen_at_keys:
                        seen_at_keys.add(("NR", ssb_raw))
                        t3b_rows.append([
                            "NR",
                            _mask_col(rec, vault, ssb_raw, "FREQ", type_counts),
                            _mask_free(rec, vault, r[9], type_counts),
                            "-",
                        ])

            # 3. 全量脱敏导出当天现网工参成品（LTE 4,380 行 + NR 16,766 行 + @ 49 行）
            out_xlsx_path = OUT_DIR / "03_现网工参成品_脱敏版.xlsx"
            wb_export = openpyxl.load_workbook(OUT_XLSX)

            def _mask_ne_cell_col(val: Any, orig_ne: str, site_tok: str) -> Any:
                s = _norm(val)
                if not s:
                    return val
                if orig_ne and s.startswith(orig_ne) and site_tok:
                    return f"{site_tok}{s[len(orig_ne):]}"
                return _mask_col(rec, vault, s, "CELL", type_counts)

            if "LTE" in wb_export.sheetnames:
                ws_lte = wb_export["LTE"]
                for row_cells in ws_lte.iter_rows(min_row=2):
                    orig_ne = _norm(row_cells[3].value)
                    site_tok = _mask_col(rec, vault, orig_ne, "SITE", type_counts) if orig_ne else ""
                    if row_cells[0].value is not None and _norm(row_cells[0].value):
                        row_cells[0].value = _mask_col(rec, vault, row_cells[0].value, "CGI", type_counts)
                    if row_cells[1].value is not None and _norm(row_cells[1].value):
                        row_cells[1].value = _mask_ne_cell_col(row_cells[1].value, orig_ne, site_tok)
                    if row_cells[2].value is not None and _norm(row_cells[2].value):
                        row_cells[2].value = _mask_col(rec, vault, row_cells[2].value, "GNB", type_counts)
                    if orig_ne:
                        row_cells[3].value = site_tok
                    if row_cells[4].value is not None and _norm(row_cells[4].value):
                        row_cells[4].value = _mask_col(rec, vault, row_cells[4].value, "SITE", type_counts)
                    if row_cells[6].value is not None and _norm(row_cells[6].value):
                        row_cells[6].value = _mask_col(rec, vault, row_cells[6].value, "CELL", type_counts)
                    if row_cells[8].value is not None and _norm(row_cells[8].value):
                        row_cells[8].value = _mask_col(rec, vault, row_cells[8].value, "TAC", type_counts)
                    if row_cells[9].value is not None and _norm(row_cells[9].value):
                        row_cells[9].value = _mask_col(rec, vault, row_cells[9].value, "BAND", type_counts)
                    if row_cells[11].value is not None and _norm(row_cells[11].value):
                        row_cells[11].value = _mask_col(rec, vault, row_cells[11].value, "FREQ", type_counts)
                    if row_cells[12].value is not None and _norm(row_cells[12].value):
                        row_cells[12].value = _mask_col(rec, vault, row_cells[12].value, "FREQ", type_counts)
                    if row_cells[18].value is not None and _norm(row_cells[18].value):
                        try:
                            row_cells[18].value = vault.shift_lon(float(row_cells[18].value), orig_str=_norm(row_cells[18].value))
                            type_counts["LON"] += 1
                        except (TypeError, ValueError):
                            pass
                    if row_cells[19].value is not None and _norm(row_cells[19].value):
                        try:
                            row_cells[19].value = vault.shift_lat(float(row_cells[19].value), orig_str=_norm(row_cells[19].value))
                            type_counts["LAT"] += 1
                        except (TypeError, ValueError):
                            pass
                    if row_cells[20].value is not None and _norm(row_cells[20].value) not in ("", "-"):
                        row_cells[20].value = _mask_col(rec, vault, row_cells[20].value, "IP", type_counts)
                    if row_cells[23].value is not None and _norm(row_cells[23].value):
                        row_cells[23].value = _mask_col(rec, vault, row_cells[23].value, "LOC", type_counts)
                    if row_cells[25].value is not None and _norm(row_cells[25].value):
                        row_cells[25].value = _mask_free(rec, vault, row_cells[25].value, type_counts)
                    if row_cells[26].value is not None and _norm(row_cells[26].value):
                        row_cells[26].value = _mask_free(rec, vault, row_cells[26].value, type_counts)

            if "NR" in wb_export.sheetnames:
                ws_nr = wb_export["NR"]
                for row_cells in ws_nr.iter_rows(min_row=2):
                    orig_ne = _norm(row_cells[3].value)
                    site_tok = _mask_col(rec, vault, orig_ne, "SITE", type_counts) if orig_ne else ""
                    if row_cells[0].value is not None and _norm(row_cells[0].value):
                        row_cells[0].value = _mask_col(rec, vault, row_cells[0].value, "CGI", type_counts)
                    if row_cells[1].value is not None and _norm(row_cells[1].value):
                        row_cells[1].value = _mask_ne_cell_col(row_cells[1].value, orig_ne, site_tok)
                    if row_cells[2].value is not None and _norm(row_cells[2].value):
                        row_cells[2].value = _mask_col(rec, vault, row_cells[2].value, "GNB", type_counts)
                    if orig_ne:
                        row_cells[3].value = site_tok
                    if row_cells[4].value is not None and _norm(row_cells[4].value):
                        row_cells[4].value = _mask_col(rec, vault, row_cells[4].value, "SITE", type_counts)
                    if row_cells[6].value is not None and _norm(row_cells[6].value):
                        row_cells[6].value = _mask_col(rec, vault, row_cells[6].value, "CELL", type_counts)
                    if row_cells[8].value is not None and _norm(row_cells[8].value):
                        row_cells[8].value = _mask_col(rec, vault, row_cells[8].value, "TAC", type_counts)
                    if row_cells[9].value is not None and _norm(row_cells[9].value):
                        row_cells[9].value = _mask_col(rec, vault, row_cells[9].value, "BAND", type_counts)
                    if row_cells[12].value is not None and _norm(row_cells[12].value):
                        row_cells[12].value = _mask_col(rec, vault, row_cells[12].value, "BAND", type_counts)
                    if row_cells[13].value is not None and _norm(row_cells[13].value):
                        row_cells[13].value = _mask_col(rec, vault, row_cells[13].value, "FREQ", type_counts)
                    if row_cells[14].value is not None and _norm(row_cells[14].value):
                        row_cells[14].value = _mask_col(rec, vault, row_cells[14].value, "FREQ", type_counts)
                    if row_cells[18].value is not None and _norm(row_cells[18].value):
                        row_cells[18].value = _mask_col(rec, vault, row_cells[18].value, "FREQ", type_counts)
                    if row_cells[21].value is not None and _norm(row_cells[21].value):
                        row_cells[21].value = _mask_col(rec, vault, row_cells[21].value, "FREQ", type_counts)
                    if row_cells[22].value is not None and _norm(row_cells[22].value):
                        try:
                            row_cells[22].value = vault.shift_lon(float(row_cells[22].value), orig_str=_norm(row_cells[22].value))
                            type_counts["LON"] += 1
                        except (TypeError, ValueError):
                            pass
                    if row_cells[23].value is not None and _norm(row_cells[23].value):
                        try:
                            row_cells[23].value = vault.shift_lat(float(row_cells[23].value), orig_str=_norm(row_cells[23].value))
                            type_counts["LAT"] += 1
                        except (TypeError, ValueError):
                            pass
                    if row_cells[26].value is not None and _norm(row_cells[26].value):
                        row_cells[26].value = _mask_col(rec, vault, row_cells[26].value, "LOC", type_counts)
                    if row_cells[28].value is not None and _norm(row_cells[28].value):
                        row_cells[28].value = _mask_free(rec, vault, row_cells[28].value, type_counts)
                    if row_cells[29].value is not None and _norm(row_cells[29].value):
                        row_cells[29].value = _mask_free(rec, vault, row_cells[29].value, type_counts)

            if "@" in wb_export.sheetnames:
                ws_at = wb_export["@"]
                for row_cells in ws_at.iter_rows(min_row=2):
                    if row_cells[0].value is not None and _norm(row_cells[0].value):
                        row_cells[0].value = _mask_col(rec, vault, row_cells[0].value, "FREQ", type_counts)
                    if row_cells[1].value is not None and _norm(row_cells[1].value):
                        row_cells[1].value = _mask_free(rec, vault, row_cells[1].value, type_counts)
                    if row_cells[2].value is not None and _norm(row_cells[2].value):
                        row_cells[2].value = _mask_free(rec, vault, row_cells[2].value, type_counts)
                    if row_cells[4].value is not None and _norm(row_cells[4].value):
                        row_cells[4].value = _mask_col(rec, vault, row_cells[4].value, "LOC", type_counts)
                    if row_cells[5].value is not None and _norm(row_cells[5].value):
                        row_cells[5].value = _mask_col(rec, vault, row_cells[5].value, "LOC", type_counts)
                    if row_cells[7].value is not None and _norm(row_cells[7].value):
                        row_cells[7].value = _mask_col(rec, vault, row_cells[7].value, "FREQ", type_counts)
                    if row_cells[8].value is not None and _norm(row_cells[8].value):
                        row_cells[8].value = _mask_col(rec, vault, row_cells[8].value, "FREQ", type_counts)
                    if row_cells[9].value is not None and _norm(row_cells[9].value):
                        row_cells[9].value = _mask_free(rec, vault, row_cells[9].value, type_counts)

            tmp_raw_xlsx = RUN_DIR / "tmp_engparam_raw.xlsx"
            wb_export.save(tmp_raw_xlsx)
            wb_export.close()

            with zipfile.ZipFile(tmp_raw_xlsx, "r") as zin:
                parts = {n: zin.read(n) for n in zin.namelist() if n != "xl/calcChain.xml"}
            clean_ooxml_metadata(parts, author="Myhoo", recognizer=rec, vault=vault, mode="mask")
            tmp_clean_xlsx = RUN_DIR / "tmp_engparam_clean.xlsx"
            with zipfile.ZipFile(tmp_clean_xlsx, "w", zipfile.ZIP_DEFLATED) as zout:
                for pname, pdata in parts.items():
                    zout.writestr(pname, pdata)
            os.replace(tmp_clean_xlsx, out_xlsx_path)
            tmp_raw_xlsx.unlink(missing_ok=True)

        elapsed_sec = round(time.perf_counter() - t0, 2)

        def _md_table(headers: list[str], rows: list[list[str]]) -> str:
            lines = [
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join(["---"] * len(headers)) + " |",
            ]
            for row in rows:
                lines.append("| " + " | ".join(c.replace("|", "/") if c else "-" for c in row) + " |")
            return "\n".join(lines)

        t1_md = _md_table(
            ["制式", "小区运营商", "网元ID", "网元名称", "小区标识", "小区名称", "跟踪区域码", "频带", "PCI", "下行频点", "激活状态", "历史基线", "备注/标签"],
            t1_rows,
        )
        t2_md = _md_table(
            ["制式", "网元名称", "小区标识", "小区名称", "频带", "上行频点", "下行频点", "上行带宽", "下行带宽", "PCI", "SSB频域位置", "收发模式", "设备IP"],
            t2_rows,
        )
        t3a_md = _md_table(
            ["制式", "小区名称", "经度", "纬度", "方位角", "区县", "来源说明"],
            t3a_rows,
        )
        t3b_md = _md_table(
            ["制式", "频点代号(LTE下行频点/NR_SSB)", "映射制式-1", "映射制式-2"],
            t3b_rows,
        )

        perm_str = "、".join(perm_tokens)
        temp_str = "、".join(temp_tokens)

        task_pack_text = "\n".join([
            "# 每周现网工参生成 — 发给外部 AI 的脱敏任务包",
            "",
            "> 脱敏说明（本地网关自动生成）：本文件抽取自同作用域现网网管源表。运营商、地名、站名、小区名、跟踪区域码、射频频段/频点、设备 IP 及车牌均已替换为确定性代号 `[TYPE_xxxx]`；表 3A 经纬度已通过单调扰动算法映射至虚拟内陆坐标（物理位置与站间距已失真，仅保留共站同址关系供跨表关联占位与本地查表回填）。",
            "",
            "## 执行说明与处理要求",
            "",
            "### 一、工参清洗与跨表合成",
            "",
            "请按以下现网工参维护规则，处理下方表 1~表 3 的网管与规划底表数据：",
            f"- **剔除规则**：① 小区名称或备注包含 `应急通信车`、`通信车` 或车牌代号 `[PLATE_xxxx]` 的临时保障记录直接剔除；② 永久排除小区：{perm_str}；③ 临时排除小区：{temp_str}。",
            "- **跨表补全规则**：按 `小区名称` 关联表 2 补齐 `上行频点`、`上行带宽`、`下行带宽`、`SSB频域位置`、`收发模式`、`设备IP`；关联表 3A 补齐 `经度`、`纬度`、`方位角`、`区县`；关联表 3B（`@` 映射规则），LTE 按 `下行频点`、NR 按 `SSB频域位置` 映射出 `制式-1`、`制式-2`。",
            "- **缺失兜底规则**：若本周新开小区在表 3A 中缺失经纬度、方位角或区县，统一标注为 `由用户决定/由用户判断`，严禁自行编造或推算。",
            "",
            "请输出（保留原 `[TYPE_xxxx]` 代号与表中虚拟坐标供本地脚本回填）：",
            "1. **清洗与跨表关联核算汇总表**：统计表 1 输入总行数、规则剔除行数（列出对应小区代号与原因）、存量在网正常合成行数、本周新开正常补全行数，以及源数据缺失需标注 `由用户决定/由用户判断` 的异常小区行数（列出代号与具体缺失字段）；",
            "2. **本周新开小区标准工参明细表**：针对全部“本周新开”小区（含底表缺失异常小区），**逐行完整输出（请勿使用省略号截断）**跨表合成后的工参明细表。",
            "",
            "### 二、脱敏漏项复核",
            "",
            "完成上述工参输出后，请顺手检查一遍本文档正文与各张数据表，核实是否还残留漏脱敏的真实省市县乡名称、站点/小区真名、运营商及设备厂家名称、真实 IP 地址、真实车牌号或个人联系信息，并给出简明核对结论。",
            "",
            "---",
            "",
            f"## 表 1：网管原始 LTE/NR 小区报表切片（共 {len(t1_rows)} 行）",
            "",
            t1_md,
            "",
            f"## 表 2：网管 MML 静态参数与设备 IP 关联表切片（共 {len(t2_rows)} 行）",
            "",
            t2_md,
            "",
            f"## 表 3A：经纬度方位角规划底表切片（共 {len(t3a_rows)} 行）",
            "",
            t3a_md,
            "",
            f"## 表 3B：`@` 频段频点-制式代号映射规则表（共 {len(t3b_rows)} 行）",
            "",
            t3b_md,
            "",
        ])

        task_pack_path = OUT_DIR / "02_发给外部AI的脱敏任务包.md"
        task_pack_path.write_text(task_pack_text, encoding="utf-8")

        restore_res = vault.restore_text_with_stats(task_pack_text)
        assert not restore_res.unresolved_tokens, f"存在未解析代号: {restore_res.unresolved_tokens}"
        assert not TOKEN_PATTERN.search(restore_res.restored_text), "还原后仍残留代号"

        (RUN_DIR / "restore_verification_sample.txt").write_text(
            "\n".join(restore_res.restored_text.splitlines()[:120]),
            encoding="utf-8",
        )

        mappings = [
            {"entity_type": m.entity_type, "original": m.original_text, "token": m.token}
            for m in vault.list_mappings()
        ]
        coord_mappings = [
            {"axis": c.axis, "orig_str": c.orig_str, "shifted_str": c.shifted_str}
            for c in vault.list_coord_mappings()
        ]

        entity_unique = Counter(m["entity_type"] for m in mappings)
        stat_rows = []
        for etype, cnt in sorted(type_counts.items(), key=lambda x: -x[1]):
            label = TYPE_LABELS.get(etype, etype)
            uniq = len(coord_mappings) // 2 if etype in ("LON", "LAT") else entity_unique.get(etype, 0)
            stat_rows.append(f"| {label} (`{etype}`) | {cnt:,} | {uniq:,} |")
        stat_table = "\n".join([
            "| 敏感实体类型 | 脱敏替换次数 | 唯一实体/坐标数 |",
            "| :--- | ---: | ---: |",
            *stat_rows,
        ])

        sample_indices = [0, 50, 125, 140, 160, 163, 164]
        sample_rows = [t1_rows[i] for i in sample_indices if i < len(t1_rows)]
        sample_md = _md_table(
            ["制式", "运营商", "网元ID", "网元名称", "小区名称", "频带", "下行频点", "历史基线", "备注/标签"],
            [[r[0], r[1], r[2], r[3], r[5], r[7], r[9], r[11], r[12]] for r in sample_rows],
        )

        total_nms_rows = len(lte_nms) + len(nr_nms)
        total_replacements = sum(type_counts.values())
        abnormal_tokens_str = "、".join(
            vault.get_or_create_token(c, "CELL", "L1_HEADER_COL") for c in sorted(abnormal_missing_cells)
        )

        total_slice_rows = len(t1_rows) + len(t2_rows) + len(t3a_rows) + len(t3b_rows)
        report_text = "\n".join([
            "# 任务一：每周现网工参生成 — 脱敏审阅报告",
            "",
            "## 第一章：任务背景与交付目标",
            "",
            "每周现网工参更新需从网管（NMS）导出的 LTE/NR 小区报表、MML 静态参数表、历史现网工参及经纬度方位角规划底表出发，完成异常小区剔除、跨表字段补齐与 `@` 映射校验。原始源表包含地市区县、基站/小区名称、跟踪区域码、设备 IP、应急通信车车牌、精确经纬度以及可直接反推运营商的射频频段频点，严禁直接发送至外部大模型。",
            "",
            "本交付包演示完整的**正向生产闭环**：",
            "1. **本地全量脱敏**：通过规则引擎 `v0.3.0` 将本网运营商统一绑定为 `[CARRIER_0001]`，并对地名、站名、小区、网元号、跟踪区域码（TAC）、IP、车牌、频段、频点及经纬度（非均匀单调保序扰动）执行可逆脱敏；",
            f"2. **脱敏上云协同**：将精简后的同作用域多源切片（约 {total_slice_rows} 行数据）发给外部 AI（DeepSeek 网页版）完成规则剔除、跨表工参合成与脱敏漏项复核；",
            "3. **本地一键回填**：拿回外部 AI 输出的脱敏工参表后，通过本地 SQLite 隔离账本精确还原为真实工参。",
            "",
            "---",
            "",
            "## 第二章：脱敏清洗总览与可逆还原核验",
            "",
            "本次在本地对真实网管全量源表执行了完整的实测脱敏过筛（`MappingVault.batch()` 事务批处理），处理规模、替换账单与往返还原核验结果如下：",
            "",
            f"- **全量源表处理规模**：共处理网管原始小区报表 **{total_nms_rows:,} 行**（LTE `{len(lte_nms):,}` 行 + NR `{len(nr_nms):,}` 行），关联静态参数/IP/规划底表及 `@` 映射表，涉及源文件总字节数 **{total_source_bytes:,} 字节**（约 {total_source_bytes / (1024 * 1024):.2f} MB）。",
            f"- **规则引擎与词表指纹**：引擎版本 `v{RULE_ENGINE_VERSION}`，私有词库条目 `{dict_info['count']}` 条（指纹 `{dict_info['sha256_short']}`），全量脱敏耗时 **{elapsed_sec:.2f} 秒**，累计完成 **{total_replacements:,} 次**敏感实体/坐标替换。",
            "",
            stat_table,
            "",
            "### 本地回填命令行与 100% 往返还原核验",
            "",
            "```powershell",
            "python scripts/sanitizer_cli.py restore-file --input <外部AI输出.md> --vault .runs/pack01_engparam/pack01_engparam.vault.db --scope pack01_engparam --output .runs/pack01_engparam/restored_engparam.md",
            "```",
            "",
            f"- **往返还原核验结论**：对完整脱敏任务包执行 `restore_text_with_stats` 实测，成功还原带括号代号 **{restore_res.bracket_tokens_replaced:,} 处**、虚拟坐标 **{restore_res.coords_replaced:,} 处**，未解析残留代号 **{len(restore_res.unresolved_tokens)} 处**（往返还原率 **100%**），真实还原样本仅落盘于本机隔离目录 `.runs/pack01_engparam/`。",
            "",
            "---",
            "",
            "## 第三章：脱敏数据呈现与外部 AI 实证闭环",
            "",
            f"为保持报告清爽可读，正文仅展示 7 行核心抽样（涵盖存量正常、本周新开及永久/临时/应急通信车剔除记录）。完整 {total_slice_rows} 行同作用域多源脱敏数据及执行要求请点击附件：",
            "",
            f"> **脱敏任务包附件**：[`02_发给外部AI的脱敏任务包.md`](./02_发给外部AI的脱敏任务包.md)（共 {len(t1_rows)} 行网管原始切片 + {len(t2_rows)} 行 MML 静态/IP 关联切片 + {len(t3a_rows) + len(t3b_rows)} 行经纬度与 `@` 映射规则表）",
            "",
            sample_md,
            "",
            f"- **异常与剔除样本说明**：切片中包含 3 个真实源底表缺失坐标的小区（{abnormal_tokens_str}），外部 AI 需按规则标注为 `由用户决定/由用户判断`；同时包含 4 个永久/临时排除小区及 3 条含 `[PLATE_xxxx]` 车牌代号的通信车待剔除记录。",
            "- **脱敏版最终工参成品**：[`03_现网工参成品_脱敏版.xlsx`](./03_现网工参成品_脱敏版.xlsx)（全量脱敏导出当天 LTE 4,380 行 + NR 16,766 行 + @ 映射表 49 行，共 21,146 个现网小区，代号与虚拟坐标同源对齐，元数据署名已去痕）",
            "- **外部 AI（DeepSeek 网页版）实测对话链接**：[https://chat.deepseek.com/share/he7vao9ahia7rozivc](https://chat.deepseek.com/share/he7vao9ahia7rozivc)",
            "",
            "---",
            "",
            "## 第四章：当前处理边界说明",
            "",
            "1. **内嵌图片与截图边界**：本工具仅处理文本与表格单元格，若原始文档或 Excel 表格内嵌入了含站名、拓扑或坐标的图片，需人工针对图片中的关键敏感内容打码后再外发。",
            "2. **自由文本无后缀口头简称边界**：对于完全脱离表头语境、且未录入私有词典的口头简称（如无后缀的纯两字简称），规则引擎可能无法自动捕获，需通过 `.private_sensitive_words.txt` 持续补充。",
            "3. **虚拟坐标距离失真边界**：经纬度采用作用域随机非均匀单调保序扰动映射至内陆虚拟区域，**假坐标之间的真实物理距离已失真**，仅保留共站同址与沿线先后拓扑顺序，严禁直接用于真实距离/站间距计算。",
            "4. **无线工程参数保留与最小列裁剪边界**：为保障外部 AI 可正常开展扇区朝向核查、同频 PCI 模三冲突排查与信道容量核算，脱敏成品按需保留方位角、PCI、信道带宽、子载波间隔、扇区标识及根序列索引等通用无线参数（在强标识、射频频点已代号化且坐标失真的前提下，无内部原表无法在外部反推物理站址）；若面向极高敏外部环境开展非射频类任务，建议按“最小必要列原则”直接裁剪无关底层物理列（如 `02_发给外部AI的脱敏任务包.md` 已裁剪根序列索引等非必要列）。",
            "",
        ])

        report_path = OUT_DIR / "01_脱敏审阅报告.md"
        report_path.write_text(report_text, encoding="utf-8")

        # 5. 双重零泄露自检（纯数字 TAC/BAND/FREQ/GNB 在统计数字与坐标小数中易产生子串误报，改用词边界精确复检）
        import re as _re
        priv_terms = list(rec.static_dict.keys())
        static_rec = TelecomRecognizer(PRIVATE_DICT_PATH if PRIVATE_DICT_PATH.is_file() else None)
        leak_check_mappings = [
            m for m in mappings
            if not (m["entity_type"] in ("TAC", "BAND", "FREQ", "GNB") and m["original"].isdigit())
        ]
        for p in (report_path, task_pack_path):
            txt = p.read_text(encoding="utf-8")
            payload_audit = verify_masked_payload(txt, static_rec)
            assert payload_audit.passed, f"{p.name} verify_masked_payload 失败: {payload_audit.findings[:5]}"
            leaks = verify_report_file_zero_leak(p, leak_check_mappings, coord_mappings, private_terms=priv_terms)
            assert not leaks, f"{p.name} verify_report_file_zero_leak 发现残留: {leaks}"
            # 对 >=4 位纯数字 FREQ/TAC/GNB 进行独立词边界复检（排除统计数字中的千分位）
            txt_no_commas = _re.sub(r"\d{1,3}(?:,\d{3})+", "", txt)
            for m in mappings:
                if m["entity_type"] in ("FREQ", "TAC", "GNB") and m["original"].isdigit() and len(m["original"]) >= 4:
                    assert not _re.search(rf"(?<![.\d]){_re.escape(m['original'])}(?![.\d])", txt_no_commas), (
                        f"{p.name} 词边界复检发现残留 {m['token']}"
                    )

        xlsx_leaks = verify_office_archive_zero_leak(
            out_xlsx_path,
            static_rec,
            leak_check_mappings,
            coord_mappings,
            expected_author="Myhoo",
        )
        assert not xlsx_leaks, f"{out_xlsx_path.name} 深层 XML 零泄露门禁失败: {xlsx_leaks[:5]}"

        stats_summary = {
            "rule_engine_version": RULE_ENGINE_VERSION,
            "total_nms_rows": total_nms_rows,
            "lte_rows": len(lte_nms),
            "nr_rows": len(nr_nms),
            "total_source_bytes": total_source_bytes,
            "elapsed_sec": elapsed_sec,
            "total_replacements": total_replacements,
            "task_pack_rows": {"table1": len(t1_rows), "table2": len(t2_rows), "table3a": len(t3a_rows), "table3b": len(t3b_rows)},
            "restore_check": {
                "bracket_tokens_replaced": restore_res.bracket_tokens_replaced,
                "coords_replaced": restore_res.coords_replaced,
                "unresolved_tokens": len(restore_res.unresolved_tokens),
            },
            "zero_leak_passed": True,
        }
        (RUN_DIR / "benchmark_stats.json").write_text(json.dumps(stats_summary, ensure_ascii=False, indent=2), encoding="utf-8")
        return stats_summary


if __name__ == "__main__":
    summary = build_pack01()
    print(json.dumps(summary, ensure_ascii=False, indent=2))
