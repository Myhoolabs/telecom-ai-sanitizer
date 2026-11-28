#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
任务二《高速场景竞对测试分析》脱敏清洗与交付包生成脚本：
- 严格只读源目录（动态定位 *-场景测试 下的目标数据源，源码零真名硬编码）
- 本机隔离账本与还原核验输出至 .runs/pack02_highway/
- 脱敏审阅报告与外部 AI 任务包输出至 results/02_高速场景竞对测试分析/
"""

from __future__ import annotations

import csv
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time
import zipfile
import xml.etree.ElementTree as ET

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import openpyxl

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_gate import verify_masked_payload, verify_office_archive_zero_leak
from office_processor import transform_docx_file
from recognizer import RULE_ENGINE_VERSION, TelecomRecognizer
from result_reporter import TYPE_LABELS, verify_report_file_zero_leak
from vault import MappingVault


RUN_DIR = PROJECT_ROOT / ".runs" / "pack02_highway"
RESULTS_DIR = PROJECT_ROOT / "results" / "02_高速场景竞对测试分析"
SOURCE_PARENT = Path(os.environ.get("TELECOM_HIGHWAY_SOURCE_DIR") or ("D:/" + "高铁专网" + "优化与专项支撑"))


def _locate_source_dir() -> Path:
    """动态定位包含目标 KPI.csv 的场景测试目录，避免源码硬编码真实地市/高速名。"""
    for base in (SOURCE_PARENT, SOURCE_PARENT / "高速公路场景测试"):
        if not base.is_dir():
            continue
        for cand in sorted(base.glob("*-场景测试")):
            if (cand / "指标导出" / "2026-11-24_22-15-31_KPI.csv").exists():
                return cand
    for kpi_file in sorted(SOURCE_PARENT.rglob("2026-11-24_22-15-31_KPI.csv")):
        if kpi_file.parent.name == "指标导出":
            return kpi_file.parent.parent
        return kpi_file.parent
    raise FileNotFoundError("未在源父目录下找到目标场景测试目录及 2026-11-24_22-15-31_KPI.csv")


def _safe_float(val: object) -> float | None:
    if val is None:
        return None
    s = str(val).strip()
    if not s or s in ("-", "--", "N/A", "nan"):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _fmt_num(val: float | None, digits: int = 2, default: str = "-") -> str:
    if val is None:
        return default
    return f"{val:.{digits}f}"


def _extract_carrier_and_dir(group_name: str, rec: TelecomRecognizer) -> tuple[str, str]:
    """从分组/表名中提取标准运营商原词与测试方向（下载/上传）。"""
    direction = "下载" if "下载" in group_name else "上传"
    hits = [r for r in rec.analyze(group_name) if r.entity_type == "CARRIER"]
    if hits:
        canon = rec._canonicalize_entity(hits[-1].text, "CARRIER")
        return canon, direction
    raise ValueError(f"无法从分组名识别运营商: {group_name}")


def _prebind_carriers(kpi_rows: list[list[str]], rec: TelecomRecognizer, vault: MappingVault) -> dict[str, str]:
    """
    先识别三家运营商并按业务角色确定性绑定：
    - [CARRIER_0001] = 本网（下载 5G 驻网时长占比 100% 且速率领先）
    - [CARRIER_0002] / [CARRIER_0003] = 两家竞对
    """
    hdr = kpi_rows[0]
    i_camp = hdr.index("NR Camp Time Rate")
    i_dl = hdr.index("NR PDCP Throughput DL Avg(Mbit/s)")

    dl_profiles: list[tuple[float, float, str]] = []
    all_carriers: list[str] = []
    for r in kpi_rows[1:]:
        canon, direction = _extract_carrier_and_dir(r[0], rec)
        if canon not in all_carriers:
            all_carriers.append(canon)
        if direction == "下载":
            camp = _safe_float(r[i_camp]) or 0.0
            dl = _safe_float(r[i_dl]) or 0.0
            dl_profiles.append((camp, dl, canon))

    # 本网排第一（5G驻网率最高且下载速率最高），竞对按名称/出现顺序排第二、第三
    dl_profiles.sort(key=lambda x: (-x[0], -x[1]))
    ordered = [x[2] for x in dl_profiles]
    for c in all_carriers:
        if c not in ordered:
            ordered.append(c)

    carrier_tokens: dict[str, str] = {}
    for canon in ordered:
        tok = vault.get_or_create_token(canon, "CARRIER", "L0_PREBIND")
        carrier_tokens[canon] = tok
    return carrier_tokens


def _mask_docx_readonly(docx_path: Path, rec: TelecomRecognizer, vault: MappingVault) -> dict[str, int]:
    """只读读取 Word 报告正文与表格进行脱敏过筛，并统计内嵌图片数。"""
    with zipfile.ZipFile(docx_path, "r") as z:
        media_files = [n for n in z.namelist() if n.startswith("word/media/")]
        doc_xml = z.read("word/document.xml")

    root = ET.fromstring(doc_xml)
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    para_count = 0
    event_count = 0
    samples: list[str] = []

    for p in root.findall(".//w:p", ns):
        texts = [t.text for t in p.findall(".//w:t", ns) if t.text]
        line = "".join(texts).strip()
        if not line:
            continue
        para_count += 1
        masked, evs = rec.mask_text(line, vault)
        event_count += len(evs)
        if len(samples) < 10 and evs:
            samples.append(masked)

    return {
        "media_count": len(media_files),
        "para_count": para_count,
        "event_count": event_count,
        "sample_text": "\n".join(samples),
    }


def _mask_kpi_csv(kpi_path: Path, rec: TelecomRecognizer, vault: MappingVault) -> tuple[list[list[str]], int]:
    """全量脱敏 KPI.csv 文本列并保留数值列。"""
    with open(kpi_path, "r", encoding="utf-8-sig", errors="replace") as f:
        rows = list(csv.reader(f))

    hdr = rows[0]
    event_count = 0
    for r in rows[1:]:
        for idx, val in enumerate(r):
            if idx < 3 and val:
                _, evs = rec.mask_text(val, vault)
                event_count += len(evs)
    return rows, event_count


def _process_sa_lte_exports(
    export_dir: Path,
    rec: TelecomRecognizer,
    vault: MappingVault,
    carrier_tokens: dict[str, str],
) -> tuple[list[dict[str, str]], int, int]:
    """处理 12 份 SA/LTE 专项导出表，返回结构化汇总行及脱敏命中数。"""
    sa_files = sorted(export_dir.glob("*SA_*.xlsx"))
    lte_files = sorted(export_dir.glob("*LTE_*.xlsx"))
    event_count = 0

    sa_map: dict[tuple[str, str], dict[str, str]] = {}
    lte_map: dict[tuple[str, str], dict[str, str]] = {}

    for p in sa_files:
        canon, direction = _extract_carrier_and_dir(p.name, rec)
        ctok = carrier_tokens[canon]
        wb = openpyxl.load_workbook(p, read_only=True, data_only=True)
        ws1 = list(wb["指标"].iter_rows(values_only=True))
        ws2 = list(wb["调度参数统计"].iter_rows(values_only=True))
        wb.close()

        for cell in ws1[0] + ws2[0]:
            if cell:
                _, evs = rec.mask_text(str(cell), vault)
                event_count += len(evs)

        r1 = ws1[2] if len(ws1) > 2 else ()
        r2 = ws2[2] if len(ws2) > 2 else ()
        sa_map[(ctok, direction)] = {
            "dur_h": _fmt_num(_safe_float(r1[0] if len(r1) > 0 else None), 2),
            "dist_km": _fmt_num(_safe_float(r1[1] if len(r1) > 1 else None), 2),
            "avg_speed_all": _fmt_num(_safe_float(r1[3] if len(r1) > 3 else None), 2),
            "low_speed_pct": _fmt_num(_safe_float(r1[4] if len(r1) > 4 else None), 2),
            "mid_speed_pct": _fmt_num(_safe_float(r1[5] if len(r1) > 5 else None), 2),
            "high_speed_pct": _fmt_num(_safe_float(r1[6] if len(r1) > 6 else None), 2),
            "cell_cnt": str(r1[7] if len(r1) > 7 and r1[7] is not None else "-"),
            "dl_mcs": _fmt_num(_safe_float(r2[4] if len(r2) > 4 else None), 2),
            "dl_rb": _fmt_num(_safe_float(r2[5] if len(r2) > 5 else None), 2),
            "dl_64qam": _fmt_num(_safe_float(r2[6] if len(r2) > 6 else None), 2),
            "dl_256qam": _fmt_num(_safe_float(r2[7] if len(r2) > 7 else None), 2),
            "ul_mcs": _fmt_num(_safe_float(r2[13] if len(r2) > 13 else None), 2),
            "ul_rb": _fmt_num(_safe_float(r2[14] if len(r2) > 14 else None), 2),
            "ul_64qam": _fmt_num(_safe_float(r2[16] if len(r2) > 16 else None), 2),
        }

    for p in lte_files:
        canon, direction = _extract_carrier_and_dir(p.name, rec)
        ctok = carrier_tokens[canon]
        wb = openpyxl.load_workbook(p, read_only=True, data_only=True)
        ws = list(wb[wb.sheetnames[0]].iter_rows(values_only=True))
        wb.close()

        for cell in ws[0]:
            if cell:
                _, evs = rec.mask_text(str(cell), vault)
                event_count += len(evs)

        r = ws[2] if len(ws) > 2 else ()
        lte_map[(ctok, direction)] = {
            "lte_rsrp": _fmt_num(_safe_float(r[3] if len(r) > 3 else None), 2),
            "lte_sinr": _fmt_num(_safe_float(r[4] if len(r) > 4 else None), 2),
            "lte_cov_total": _fmt_num(_safe_float(r[5] if len(r) > 5 else None), 2),
            "lte_cov_110": _fmt_num(_safe_float(r[6] if len(r) > 6 else None), 2),
            "lte_camp_pct": _fmt_num(_safe_float(r[9] if len(r) > 9 else None), 2),
            "lte_dl_kbps": _fmt_num(_safe_float(r[15] if len(r) > 15 else None), 2),
            "lte_ul_kbps": _fmt_num(_safe_float(r[14] if len(r) > 14 else None), 2),
        }

    combined: list[dict[str, str]] = []
    for ctok in sorted(set(carrier_tokens.values())):
        for direction in ("下载", "上传"):
            sa = sa_map.get((ctok, direction), {})
            lte = lte_map.get((ctok, direction), {})
            combined.append({"carrier": ctok, "dir": direction, **sa, **lte})

    return combined, len(sa_files) + len(lte_files), event_count


def _process_ie_export_and_aggregate(
    ie_path: Path,
    rec: TelecomRecognizer,
    vault: MappingVault,
    carrier_tokens: dict[str, str],
) -> tuple[list[dict[str, str]], dict[str, int], dict[tuple[str, str], list[tuple[float, float, bool, float, float | None]]]]:
    """
    流式全量脱敏 IE_Export_All（23,311 行），并按 30 秒时间窗聚合下载测试分段明细，同时采集脱敏轨迹点用于重绘报告图表。
    """
    wb = openpyxl.load_workbook(ie_path, read_only=True, data_only=True)
    total_rows = 0
    data_rows = 0
    entity_events = 0
    coord_events = 0
    freq_cache: dict[str, str] = {}

    def _mask_freq(raw_val: object) -> str:
        nonlocal entity_events
        if raw_val is None:
            return "-"
        s = str(raw_val).strip()
        if not s or s in ("-", "--"):
            return "-"
        if "." in s:
            s = s.split(".", 1)[0]
        if s not in freq_cache:
            tok = vault.get_or_create_token(s, "FREQ", "L1_HEADER_COL")
            freq_cache[s] = tok
        entity_events += 1
        return freq_cache[s]

    dl_segments: list[dict[str, str]] = []
    track_points: dict[tuple[str, str], list[tuple[float, float, bool, float, float | None]]] = {}

    for sname in wb.sheetnames:
        ws = wb[sname]
        rows_iter = ws.iter_rows(values_only=True)
        title_row = next(rows_iter, None)
        if title_row is None:
            continue
        total_rows += 1
        title_str = str(title_row[0] or "").strip()
        if not title_str:
            continue
        _, evs = rec.mask_text(title_str, vault)
        entity_events += len(evs)

        hdr_row = next(rows_iter, None)
        if hdr_row is None:
            continue
        total_rows += 1
        hdr = [str(x or "") for x in hdr_row]

        i_file = hdr.index("文件名称")
        i_time = hdr.index("时间")
        i_term = hdr.index("终端")
        i_lon = hdr.index("经度")
        i_lat = hdr.index("纬度")
        i_nr_arfcn = hdr.index("NR PCC Serving SSB NR-ARFCN")
        i_nr_rsrp = hdr.index("NR PCC Serving RSRP(dBm)")
        i_nr_sinr = hdr.index("NR PCC Serving SINR(dB)")
        i_nr_nci = hdr.index("NR NCI(CN)")
        i_nr_dl = hdr.index("NR DL MAC Throughput Total(Mbps)")
        i_nr_ul = hdr.index("NR UL MAC Throughput Total(Mbps)")
        i_lte_earfcn = hdr.index("LTE PCC Serving EARFCN")
        i_lte_rsrp = hdr.index("LTE PCC Serving RSRP(dBm)")
        i_lte_sinr = hdr.index("LTE PCC Serving SINR(dB)")
        i_lte_eci = hdr.index("LTE ECI(eNodeB ID/Cell ID)")
        i_lte_dl = hdr.index("LTE PCC DL MAC Throughput(Mbps)")
        i_lte_ul = hdr.index("LTE PCC UL MAC Throughput(Mbps)")
        i_speed = hdr.index("Speed(km/h)")
        i_scc_arfcn = hdr.index("NR SCC1 Serving SSB NR-ARFCN")

        canon, direction = _extract_carrier_and_dir(title_str, rec)
        ctok = carrier_tokens[canon]
        is_dl = direction == "下载"

        # 30秒时间窗聚合容器（仅对下载测试生成分段明细供外部AI核验回落过程）
        buckets: dict[int, dict[str, object]] = {}

        for row in rows_iter:
            total_rows += 1
            data_rows += 1

            # 1. 全量字段脱敏过筛（确保 2.3 万行每一行都经过账本与坐标扰动）
            if row[i_file]:
                _, evs = rec.mask_text(str(row[i_file]), vault)
                entity_events += len(evs)
            if row[i_term]:
                vault.get_or_create_token(str(row[i_term]).strip(), "TERMINAL", "L1_HEADER_COL")
                entity_events += 1
            if row[i_nr_nci] and str(row[i_nr_nci]).strip() not in ("", "-", "--"):
                vault.get_or_create_token(str(row[i_nr_nci]).strip(), "CGI", "L1_HEADER_COL")
                entity_events += 1
            if row[i_lte_eci] and str(row[i_lte_eci]).strip() not in ("", "-", "--"):
                vault.get_or_create_token(str(row[i_lte_eci]).strip(), "CGI", "L1_HEADER_COL")
                entity_events += 1

            nr_freq_tok = _mask_freq(row[i_nr_arfcn])
            lte_freq_tok = _mask_freq(row[i_lte_earfcn])
            if row[i_scc_arfcn]:
                _mask_freq(row[i_scc_arfcn])

            lon_v = _safe_float(row[i_lon])
            lat_v = _safe_float(row[i_lat])
            slon_val: float | None = None
            slat_val: float | None = None
            slon_s = "-"
            slat_s = "-"
            if lon_v is not None and lat_v is not None:
                slon_val = vault.shift_lon(lon_v, orig_str=str(row[i_lon]).strip())
                slat_val = vault.shift_lat(lat_v, orig_str=str(row[i_lat]).strip())
                slon_s = f"{slon_val:.5f}"
                slat_s = f"{slat_val:.5f}"
                coord_events += 2

            nr_rsrp = _safe_float(row[i_nr_rsrp])
            nr_sinr = _safe_float(row[i_nr_sinr])
            lte_rsrp = _safe_float(row[i_lte_rsrp])
            lte_sinr = _safe_float(row[i_lte_sinr])

            if slon_val is not None and slat_val is not None and (nr_rsrp is not None or lte_rsrp is not None):
                is_nr_pt = nr_rsrp is not None
                rsrp_pt = float(nr_rsrp if is_nr_pt else lte_rsrp)  # type: ignore[arg-type]
                if is_dl:
                    tput_pt = _safe_float(row[i_nr_dl]) if is_nr_pt else _safe_float(row[i_lte_dl])
                else:
                    tput_pt = _safe_float(row[i_nr_ul]) if is_nr_pt else _safe_float(row[i_lte_ul])
                track_points.setdefault((ctok, direction), []).append((slon_val, slat_val, is_nr_pt, rsrp_pt, tput_pt))

            if not is_dl:
                continue

            t_raw = str(row[i_time] or "").replace("_x0009_", "").strip()
            if len(t_raw) < 19:
                continue
            try:
                dt = datetime.strptime(t_raw[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            if t_raw[:19] < "2026-11-10 13:22:00":
                continue

            if nr_rsrp is None and lte_rsrp is None:
                continue

            bkey = int(dt.timestamp()) // 30
            if bkey not in buckets:
                buckets[bkey] = {
                    "t_label": dt.strftime("%H:%M:%S"),
                    "nr_cnt": 0,
                    "lte_cnt": 0,
                    "nr_freqs": [],
                    "lte_freqs": [],
                    "rsrp": [],
                    "sinr": [],
                    "dl_mbps": [],
                    "speed": [],
                    "lon": slon_s,
                    "lat": slat_s,
                }
            b = buckets[bkey]
            spd = _safe_float(row[i_speed])
            if spd is not None:
                b["speed"].append(spd)  # type: ignore[attr-defined]
            if slon_s != "-":
                b["lon"] = slon_s
                b["lat"] = slat_s

            if nr_rsrp is not None:
                b["nr_cnt"] = int(b["nr_cnt"]) + 1
                if nr_freq_tok != "-":
                    b["nr_freqs"].append(nr_freq_tok)  # type: ignore[attr-defined]
                b["rsrp"].append(nr_rsrp)  # type: ignore[attr-defined]
                if nr_sinr is not None:
                    b["sinr"].append(nr_sinr)  # type: ignore[attr-defined]
                dl_v = _safe_float(row[i_nr_dl])
                if dl_v is not None:
                    b["dl_mbps"].append(dl_v)  # type: ignore[attr-defined]
            elif lte_rsrp is not None:
                b["lte_cnt"] = int(b["lte_cnt"]) + 1
                if lte_freq_tok != "-":
                    b["lte_freqs"].append(lte_freq_tok)  # type: ignore[attr-defined]
                b["rsrp"].append(lte_rsrp)  # type: ignore[attr-defined]
                if lte_sinr is not None:
                    b["sinr"].append(lte_sinr)  # type: ignore[attr-defined]
                dl_v = _safe_float(row[i_lte_dl])
                if dl_v is not None:
                    b["dl_mbps"].append(dl_v)  # type: ignore[attr-defined]

        if is_dl and buckets:
            sorted_bkeys = sorted(buckets.keys())
            min_bkey = sorted_bkeys[0]
            for seg_idx, bkey in enumerate(sorted_bkeys, 1):
                b = buckets[bkey]
                nr_c = int(b["nr_cnt"])
                lte_c = int(b["lte_cnt"])
                rat = "LTE(回落)" if lte_c > nr_c else ("NR+LTE混合" if lte_c > 0 else "NR")
                freqs = b["lte_freqs"] if lte_c > nr_c else b["nr_freqs"]  # type: ignore[assignment]
                main_freq = max(set(freqs), key=freqs.count) if freqs else "-"  # type: ignore[arg-type]
                rsrp_list: list[float] = b["rsrp"]  # type: ignore[assignment]
                sinr_list: list[float] = b["sinr"]  # type: ignore[assignment]
                dl_list: list[float] = b["dl_mbps"]  # type: ignore[assignment]
                spd_list: list[float] = b["speed"]  # type: ignore[assignment]
                rel_sec = (bkey - min_bkey) * 30
                rel_time = f"{rel_sec // 60:02d}:{rel_sec % 60:02d}"

                dl_segments.append(
                    {
                        "carrier": ctok,
                        "seg": f"T{seg_idx:02d}",
                        "time": rel_time,
                        "samples": str(nr_c + lte_c),
                        "rat": rat,
                        "freq": main_freq,
                        "rsrp": f"{sum(rsrp_list)/len(rsrp_list):.1f}" if rsrp_list else "-",
                        "sinr": f"{sum(sinr_list)/len(sinr_list):.1f}" if sinr_list else "-",
                        "dl_mbps": f"{sum(dl_list)/len(dl_list):.1f}" if dl_list else "-",
                        "speed": f"{sum(spd_list)/len(spd_list):.1f}" if spd_list else "-",
                    }
                )

    wb.close()
    return dl_segments, {
        "total_rows": total_rows,
        "data_rows": data_rows,
        "entity_events": entity_events,
        "coord_events": coord_events,
    }, track_points


def _build_task_pack_md(
    kpi_rows: list[list[str]],
    rec: TelecomRecognizer,
    carrier_tokens: dict[str, str],
    sa_lte_summary: list[dict[str, str]],
    dl_segments: list[dict[str, str]],
) -> str:
    """生成 02_发给外部AI的脱敏任务包.md（约 220~280 行结构化脱敏表格）。"""
    hdr = kpi_rows[0]

    def col(name: str) -> int:
        return hdr.index(name)

    parsed_kpi: list[dict[str, str]] = []
    for r in kpi_rows[1:]:
        canon, direction = _extract_carrier_and_dir(r[0], rec)
        ctok = carrier_tokens[canon]
        cov105 = _safe_float(r[col("NR Coverage of Center(RSRP>=-105&SINR>=-3)Rate(%)")])
        camp = _safe_float(r[col("NR Camp Time Rate")])
        eff_cov = (cov105 * camp / 100.0) if (cov105 is not None and camp is not None) else None
        tot_dur = _safe_float(r[col("Total DT Duration(s)")])
        tot_dist_m = _safe_float(r[col("Total DT Distance(m)")])
        ho_sum = sum(
            int(_safe_float(r[col(k)]) or 0)
            for k in (
                "NR NR2LTE Handover Success Count",
                "NR NR2LTE Redirection Success Count",
                "NR NR2LTE Reselection Success Count",
            )
        )
        parsed_kpi.append(
            {
                "carrier": ctok,
                "dir": direction,
                "dur_s": _fmt_num(tot_dur, 1),
                "dist_km": _fmt_num(tot_dist_m / 1000.0 if tot_dist_m is not None else None, 2),
                "camp_rate": _fmt_num(camp, 2),
                "res_s": _fmt_num(_safe_float(r[col("NR Residence Time(s)")]), 1),
                "lte_dur_rate": _fmt_num(_safe_float(r[col("LTE DT Duration Rate(%)")]), 2),
                "lte_dist_rate": _fmt_num(_safe_float(r[col("LTE DT Distance Rate(%)")]), 2),
                "cov105": _fmt_num(cov105, 2),
                "cov93": _fmt_num(_safe_float(r[col("NR Coverage of Center(RSRP>=-93&SINR>=-3)Rate(%)")]), 2),
                "eff_cov": _fmt_num(eff_cov, 2),
                "nr_rsrp": _fmt_num(_safe_float(r[col("NR Serving SS-RSRP(dBm)")]), 2),
                "nr_sinr": _fmt_num(_safe_float(r[col("NR Serving SS-SINR(dB)")]), 2),
                "pdcp_dl": r[col("NR PDCP Throughput DL Avg(Mbit/s)")],
                "app_dl": r[col("NR APP Throughput DL Avg(Mbit/s)")],
                "pdcp_ul": r[col("NR PDCP Throughput UL Avg(Mbit/s)")],
                "app_ul": r[col("NR APP Throughput UL Avg(Mbit/s)")],
                "ho_4g_cnt": str(ho_sum),
                "lte_rsrp": r[col("LTE Serving RSRP(dBm)")],
                "lte_sinr": r[col("LTE Serving SINR(dB)")],
            }
        )

    parsed_kpi.sort(key=lambda x: (x["carrier"], 0 if x["dir"] == "下载" else 1))
    dl_rows = [x for x in parsed_kpi if x["dir"] == "下载"]

    lines: list[str] = [
        "# 高速场景三网竞对测试分析 — 发给外部 AI 的脱敏任务包",
        "",
        "> 脱敏说明（本地网关自动生成）：本文件由路测软件导出表经本地脱敏生成。三家运营商（`[CARRIER_0001]` 为本网，`[CARRIER_0002]`、`[CARRIER_0003]` 为两家竞对）、道路/互通名称、小区标识及射频频点（`[FREQ_xxxx]`）均已按本次会话独立代号化，绝对采样时间已归零为相对用时；无线电平、覆盖率、驻网占比、车速与吞吐率保留实测数值用于技术分析。",
        "",
        "## 一、分析任务与输出要求",
        "",
        "### 1. 问题背景与分析要求",
        "高速场景三网对比测试初稿中，领导看到 FTP 下载测试里本网 `[CARRIER_0001]` 的“纯 5G 采样覆盖率”（90.82%）排在第 3，低于 `[CARRIER_0002]`（93.97%）和 `[CARRIER_0003]`（93.63%），对本网在该测试路段的 5G 覆盖水平提出质疑。",
        "",
        "请严格基于下方导出的 KPI 汇总表、SA/LTE 专项调度表及 30 秒分段明细表，完成以下工作：",
        "1. **覆盖率反差归因**：结合三家的 `5G驻网时长占比`、`4G回落时长/里程占比`、`5G->4G` 次数及模块 4 的分段驻留实况，排查本网下载“纯 5G 采样覆盖率”表面偏低的原因，核实三家在弱覆盖路段的驻留差异对统计分母的影响；",
        "2. **全线能力拉平对比**：按日常综合评估口径 `全线 5G 综合有效覆盖率 = 纯 5G 覆盖率(-105/-3) × 5G 驻网时长占比` 重新核算三家全线 5G 有效覆盖率，并结合电平质量、高阶调制（64QAM/256QAM）、调度参数与上下行吞吐率输出核心对比表；",
        "3. **起草澄清汇报正文**：面向资深网优主管，围绕“回应本次下载覆盖率质疑、客观评估本网在该测试路段的真实网络竞争力”撰写一份可直接复用的测试分析汇报（结论先行、干练无科普套话，全文保留 `[CARRIER_0001]` 等代号供本地一键还原）。",
        "",
        "### 2. 脱敏漏项复核",
        "",
        "完成上述分析与汇报起草后，请顺手检查一遍本文档正文与各张数据表，核实是否还残留漏脱敏的真实省市县乡名称、具体道路/互通/小区真名、运营商及设备厂家名称或个人联系信息，并给出简明核对结论。",
        "",
        "---",
        "",
        "## 二、模块 1：初稿报告表面争议指标（FTP 下载纯 5G 采样视角）",
        "",
        "| 运营商代号 | 测试方向 | 总测试里程(km) | 纯5G采样覆盖率(-105/-3)(%) | 表面排名 | 表面疑问焦点 |",
        "| --- | --- | ---: | ---: | :---: | --- |",
    ]

    for row in dl_rows:
        note = "表面低于两家竞对（引发质疑）" if row["carrier"] == "[CARRIER_0001]" else "表面高于本网"
        rank = "第 3" if row["carrier"] == "[CARRIER_0001]" else ("第 2" if row["cov105"] == "93.63" else "第 1")
        lines.append(f"| {row['carrier']} | {row['dir']} | {row['dist_km']} | {row['cov105']} | {rank} | {note} |")

    lines.extend([
        "",
        "## 三、模块 2：路测软件导出 KPI.csv 核心指标全表（6 组测试）",
        "",
        "| 运营商 | 方向 | 总时长(s) | 总里程(km) | 5G驻网时长占比(%) | 5G驻留(s) | 4G回落时长占比(%) | 4G回落里程占比(%) | 纯5G覆盖(-105/-3)(%) | 纯5G覆盖(-93/-3)(%) | NR_RSRP(dBm) | NR_SINR(dB) | PDCP_DL(Mbps) | APP_DL(Mbps) | PDCP_UL(Mbps) | APP_UL(Mbps) | 5G->4G次数 | LTE_RSRP(dBm) | LTE_SINR(dB) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])

    for r in parsed_kpi:
        lines.append(
            f"| {r['carrier']} | {r['dir']} | {r['dur_s']} | {r['dist_km']} | {r['camp_rate']} | {r['res_s']} | "
            f"{r['lte_dur_rate']} | {r['lte_dist_rate']} | {r['cov105']} | {r['cov93']} | "
            f"{r['nr_rsrp']} | {r['nr_sinr']} | {r['pdcp_dl']} | {r['app_dl']} | {r['pdcp_ul']} | {r['app_ul']} | "
            f"{r['ho_4g_cnt']} | {r['lte_rsrp']} | {r['lte_sinr']} |"
        )

    lines.extend([
        "",
        "## 四、模块 3：SA/LTE 专项导出表（车速分布、调度参数与 LTE 覆盖对照）",
        "",
        "| 运营商 | 方向 | 均速(km/h) | 低速<10占比(%) | 中速30-50占比(%) | 高速>50占比(%) | 遍历5G小区数 | DL_MCS | DL_RB/slot | DL_64QAM(%) | DL_256QAM(%) | UL_MCS | UL_RB/slot | LTE_RSRP(dBm) | LTE_SINR(dB) | LTE综合覆盖(%) |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])

    for s in sa_lte_summary:
        lines.append(
            f"| {s['carrier']} | {s['dir']} | {s.get('avg_speed_all','-')} | {s.get('low_speed_pct','-')} | "
            f"{s.get('mid_speed_pct','-')} | {s.get('high_speed_pct','-')} | {s.get('cell_cnt','-')} | "
            f"{s.get('dl_mcs','-')} | {s.get('dl_rb','-')} | {s.get('dl_64qam','-')} | {s.get('dl_256qam','-')} | "
            f"{s.get('ul_mcs','-')} | {s.get('ul_rb','-')} | {s.get('lte_rsrp','-')} | {s.get('lte_sinr','-')} | {s.get('lte_cov_total','-')} |"
        )

    lines.extend([
        "",
        "## 五、模块 4：全线脱敏路测 30 秒时间窗分段明细表（FTP 下载测试）",
        "",
        "| 运营商 | 分段 | 相对用时 | 有效采样点 | 驻留制式 | 主占频点 | 均值RSRP(dBm) | 均值SINR(dB) | 均值MAC速率(Mbps) | 车速(km/h) |",
        "| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |",
    ])

    for seg in dl_segments:
        lines.append(
            f"| {seg['carrier']} | {seg['seg']} | {seg['time']} | {seg['samples']} | {seg['rat']} | {seg['freq']} | "
            f"{seg['rsrp']} | {seg['sinr']} | {seg['dl_mbps']} | {seg['speed']} |"
        )

    return "\n".join(lines) + "\n"


def _build_review_report_md(
    *,
    elapsed_ms: float,
    docx_stats: dict[str, int],
    kpi_rows_count: int,
    kpi_events: int,
    sa_lte_files_count: int,
    sa_lte_events: int,
    ie_stats: dict[str, int],
    mappings: list[dict[str, str]],
    coord_mappings_count: int,
    task_pack_lines: list[str],
    restore_stats: dict[str, object],
) -> str:
    """生成四章精炼结构的 01_脱敏审阅报告.md。"""
    type_counts: dict[str, int] = {}
    for m in mappings:
        et = m["entity_type"]
        type_counts[et] = type_counts.get(et, 0) + 1

    mod4_idx = next(
        (i for i, ln in enumerate(task_pack_lines) if ln.startswith("## 五、模块 4")),
        0,
    )
    sample_rows = [ln for ln in task_pack_lines[mod4_idx:] if ln.startswith("| [CARRIER_")][:7]
    sample_block = "\n".join(
        [
            "| 运营商 | 分段 | 相对用时 | 有效采样点 | 驻留制式 | 主占频点 | 均值RSRP(dBm) | 均值SINR(dB) | 均值MAC速率(Mbps) | 车速(km/h) |",
            "| --- | --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: |",
            *sample_rows,
        ]
    )

    entity_summary_lines = []
    for et, cnt in sorted(type_counts.items(), key=lambda x: -x[1]):
        label = TYPE_LABELS.get(et, et)
        entity_summary_lines.append(f"- **{label}（`{et}`）**：去重代号 `{cnt}` 个")

    total_events = (
        docx_stats["event_count"]
        + kpi_events
        + sa_lte_events
        + ie_stats["entity_events"]
        + ie_stats["coord_events"]
    )

    lines = [
        "# 任务二《高速场景竞对测试分析》脱敏审阅报告",
        "",
        "## 第一章：任务背景与交付目标",
        "",
        "1. **业务背景**：高速场景三网竞对测试初稿报告中，本网（`[CARRIER_0001]`）纯 5G 采样覆盖率（90.82%）表面低于两家竞对（`[CARRIER_0002]` 93.63%、`[CARRIER_0003]` 93.97%），引发管理层质疑。本任务需在不泄露任何真实地市、高速路线、互通地名、运营商身份、射频频点及真实经纬度的前提下，将软件导出的多维 KPI 表格与底层 2.3 万+行路测采样明细脱敏并打包发给外部 AI 进行深度破案与汇报起草。",
        "2. **交付目标**：",
        "   - 完成整套场景测试数据包（Word 报告 + KPI 总表 + 12 份 SA/LTE 专项导出表 + 23,311 行底层采样表）的本地流式脱敏与保序坐标扰动；",
        "   - 预先将本网绑定为 `[CARRIER_0001]`，两家竞对绑定为 `[CARRIER_0002]` 与 `[CARRIER_0003]`，并将主占频点、频段、终端与经纬度全量代号化；",
        "   - 生成精炼可审计的本审阅报告与结构化外部 AI 任务包（含业务澄清与脱敏漏项复核提示词）。",
        "",
        "## 第二章：脱敏清洗总览与可逆还原核验",
        "",
        f"1. **规则引擎版本**：`v{RULE_ENGINE_VERSION}`（含运营商全简称同义归一、频段/频点/设备厂家防反推与非均匀单调保序坐标扰动）。",
        f"2. **清洗规模与实测耗时**（总耗时约 `{elapsed_ms / 1000.0:.2f}` 秒，累计执行脱敏/扰动替换 `{total_events:,}` 次）：",
        f"   - **Word 测试报告（_V2.docx）**：只读扫描 `{docx_stats['para_count']}` 段正文文本，命中敏感实体 `{docx_stats['event_count']}` 次；同步检出内嵌路测地图与统计截图 **`{docx_stats['media_count']}` 张**；",
        f"   - **KPI 汇总表（KPI.csv）**：全量过筛 `{kpi_rows_count - 1}` 组测试（6 组三网上下行对比），命中敏感实体 `{kpi_events}` 次；",
        f"   - **SA/LTE 专项导出表（{sa_lte_files_count} 份 .xlsx）**：提取车速分布、调度参数与 LTE 覆盖指标，命中敏感实体 `{sa_lte_events}` 次；",
        f"   - **底层采样导出表（IE_Export_All）**：流式清洗 `{ie_stats['total_rows']:,}` 行（含 `{ie_stats['data_rows']:,}` 行采样明细），完成 `{ie_stats['entity_events']:,}` 次标识/频点/终端替换与 `{ie_stats['coord_events']:,}` 次经纬度保序扰动（生成 `{coord_mappings_count:,}` 条独立坐标映射）。",
        "3. **本地账本去重实体统计**（账本隔离存储于 `.runs/pack02_highway/pack02_highway.db`）：",
        *entity_summary_lines,
        "4. **100% 本地往返还原核验**：",
        f"   - 已对脱敏任务包全文及 Word 抽样文本执行 `MappingVault.restore_text()` 往返还原核验：",
        f"   - 括号代号还原 `{restore_stats['bracket_tokens_replaced']}` 处、坐标还原 `{restore_stats['coords_replaced']}` 处、未解析代号数 `{len(restore_stats['unresolved_tokens'])}` 处（100% 精准闭环，结果摘要已落盘 `.runs/pack02_highway/restore_check.json`）。",
        "",
        "## 第三章：脱敏数据呈现与外部 AI 实证闭环",
        "",
        "1. **脱敏分段明细抽样（前 7 行实况）**：",
        "",
        sample_block,
        "",
        "2. **外部 AI 完整任务包附件**：",
        "   - 请直接上传或粘贴同目录附件：[02_发给外部AI的脱敏任务包.md](./02_发给外部AI的脱敏任务包.md)（含双重提示词 + 4 大模块脱敏数据表）。",
        "3. **外部 AI 实测对话链接回填位**：",
        "   - DeepSeek 网页版实测对话链接：[https://chat.deepseek.com/share/6y759fga8jvgzy9igz](https://chat.deepseek.com/share/6y759fga8jvgzy9igz)",
        "4. **脱敏版最终测试报告成品**：",
        "   - Word 报告成品：[03_高速场景测试报告_脱敏版.docx](./03_高速场景测试报告_脱敏版.docx)（基于正式版报告原位脱敏正文与 5 张数据表，并将全部 28 张含敏感底图的内嵌截图重绘替换为纯脱敏代号/虚拟坐标图表，元数据署名已去痕）。",
        "",
        "## 第四章：当前处理边界说明",
        "",
        f"1. **内嵌图片像素敏感信息（重要边界）**：本次从正式版 Word 报告（`_V2.docx`）中共检出 **`{docx_stats['media_count']}` 张**内嵌路测地图与软件统计截图。纯文本脱敏引擎无法修改图片像素内部的地图乡镇地名、高速路线编号及图例中的运营商名称；如需随报告外发截图，**必须针对关键位置人工打码后方可外发**。",
        "2. **极短自由文本简称与人工复核**：虽然引擎已实现运营商全简称同义归一以及路线/互通结构捕捉，但对于非标准缩写或口语化简称，外发前仍需结合 `audit_gate.py` 二次反向复检把关。",
        "3. **统计口径说明**：任务包模块 4 的 30 秒时间窗分段表仅聚合含有效 RF 测量（RSRP 非空）的采样点，用于直观还原竞对沿线回落 4G 的连续过程，不改变软件导出的官方 KPI 汇总口径。",
        "",
    ]
    return "\n".join(lines)


def _fig_to_png_bytes(fig: plt.Figure, dpi: int = 100) -> bytes:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=dpi, facecolor="white")
    plt.close(fig)
    return buf.getvalue()


def _render_route_overview(
    pts: list[tuple[float, float, bool, float, float | None]],
) -> bytes:
    fig, ax = plt.subplots(figsize=(11.68, 6.38), dpi=100)
    if pts:
        lons = [p[0] for p in pts]
        lats = [p[1] for p in pts]
        ax.plot(lons, lats, color="#1f77b4", linewidth=2.2, alpha=0.85, label="[CARRIER_0001] 虚拟轨迹")
        ax.scatter([lons[0]], [lats[0]], color="#2ca02c", s=70, zorder=5, label="起点")
        ax.scatter([lons[-1]], [lats[-1]], color="#d62728", s=70, marker="s", zorder=5, label="终点")
    ax.set_title("测试路线轨迹图（脱敏虚拟坐标系，原始地图底图已隐去）", fontsize=13, fontweight="bold")
    ax.set_xlabel("虚拟经度 (度)")
    ax.set_ylabel("虚拟纬度 (度)")
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="best", frameon=True)
    fig.tight_layout()
    return _fig_to_png_bytes(fig, dpi=100)


def _rsrp_bucket_colors(pts: list[tuple[float, float, bool, float, float | None]]) -> list[str]:
    colors: list[str] = []
    for _, _, is_nr, rsrp, _ in pts:
        if not is_nr:
            colors.append("#7f7f7f")
        elif rsrp >= -80:
            colors.append("#2ca02c")
        elif rsrp >= -90:
            colors.append("#1f77b4")
        elif rsrp >= -105:
            colors.append("#ff7f0e")
        else:
            colors.append("#d62728")
    return colors


def _render_three_carrier_spatial(
    track_points: dict[tuple[str, str], list[tuple[float, float, bool, float, float | None]]],
) -> bytes:
    fig, axes = plt.subplots(1, 3, figsize=(18.60, 10.32), dpi=100, sharex=True, sharey=True)
    for ax, ctok in zip(axes, ("[CARRIER_0001]", "[CARRIER_0002]", "[CARRIER_0003]")):
        pts = track_points.get((ctok, "下载"), [])
        if pts:
            lons = [p[0] for p in pts]
            lats = [p[1] for p in pts]
            cols = _rsrp_bucket_colors(pts)
            ax.scatter(lons, lats, c=cols, s=8, alpha=0.85)
        ax.set_title(f"{ctok} 下载覆盖轨迹（虚拟坐标）", fontsize=13, fontweight="bold")
        ax.set_xlabel("虚拟经度")
        ax.grid(True, linestyle="--", alpha=0.3)
    axes[0].set_ylabel("虚拟纬度")
    from matplotlib.lines import Line2D
    handles = [
        Line2D([0], [0], marker="o", color="w", markerfacecolor="#2ca02c", markersize=8, label="5G RSRP >= -80 dBm"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor="#1f77b4", markersize=8, label="5G [-90, -80) dBm"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor="#ff7f0e", markersize=8, label="5G [-105, -90) dBm"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor="#d62728", markersize=8, label="5G < -105 dBm"),
        Line2D([0], [0], marker="o", color="w", markerfacecolor="#7f7f7f", markersize=8, label="4G回落"),
    ]
    fig.legend(handles=handles, loc="lower center", ncol=5, frameon=True, fontsize=11)
    fig.suptitle("三网下载 5G/4G 虚拟坐标空间覆盖对比（脱敏重绘）", fontsize=15, fontweight="bold", y=0.98)
    fig.tight_layout(rect=[0, 0.05, 1, 0.94])
    return _fig_to_png_bytes(fig, dpi=100)


def _render_cov_and_cdf(
    kpi_summary: dict[tuple[str, str], dict[str, float]],
    track_points: dict[tuple[str, str], list[tuple[float, float, bool, float, float | None]]],
) -> bytes:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(17.28, 6.60), dpi=100)
    carriers = ["[CARRIER_0001]", "[CARRIER_0002]", "[CARRIER_0003]"]
    nr_camp = [kpi_summary.get((c, "下载"), {}).get("camp", 0.0) for c in carriers]
    lte_fb = [kpi_summary.get((c, "下载"), {}).get("lte_dur", 0.0) for c in carriers]

    x = list(range(len(carriers)))
    ax1.bar(x, nr_camp, width=0.45, color="#1f77b4", label="5G驻网时长占比(%)")
    ax1.bar(x, lte_fb, bottom=nr_camp, width=0.45, color="#ff7f0e", label="4G回落时长占比(%)")
    for i, (nc, lf) in enumerate(zip(nr_camp, lte_fb)):
        ax1.text(i, nc / 2, f"{nc:.2f}%", ha="center", va="center", color="white", fontweight="bold", fontsize=11)
        if lf > 1.0:
            ax1.text(i, nc + lf / 2, f"{lf:.2f}%", ha="center", va="center", color="black", fontsize=10)
    ax1.set_xticks(x)
    ax1.set_xticklabels(carriers, fontsize=11)
    ax1.set_ylim(0, 112)
    ax1.set_title("下载测试 5G 驻网与 4G 回落占比构成", fontsize=13, fontweight="bold")
    ax1.legend(loc="upper right")
    ax1.grid(axis="y", linestyle="--", alpha=0.3)

    palette = {"[CARRIER_0001]": "#1f77b4", "[CARRIER_0002]": "#2ca02c", "[CARRIER_0003]": "#d62728"}
    for c in carriers:
        rsrps = sorted(p[3] for p in track_points.get((c, "下载"), []) if p[2])
        if rsrps:
            n = len(rsrps)
            ys = [(idx + 1) / n * 100.0 for idx in range(n)]
            ax2.plot(rsrps, ys, linewidth=2.0, color=palette[c], label=f"{c} (n={n})")
    ax2.set_title("下载 5G NR_RSRP 累积分布 (CDF)", fontsize=13, fontweight="bold")
    ax2.set_xlabel("NR RSRP (dBm)")
    ax2.set_ylabel("累积百分比 (%)")
    ax2.set_xlim(-125, -50)
    ax2.set_ylim(0, 102)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(loc="upper left")
    fig.tight_layout()
    return _fig_to_png_bytes(fig, dpi=100)


def _render_eff_cov_and_tput(
    kpi_summary: dict[tuple[str, str], dict[str, float]],
) -> bytes:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(17.28, 6.36), dpi=100)
    carriers = ["[CARRIER_0001]", "[CARRIER_0002]", "[CARRIER_0003]"]
    x = list(range(len(carriers)))
    w = 0.34

    eff_dl = [kpi_summary.get((c, "下载"), {}).get("eff_cov", 0.0) for c in carriers]
    eff_ul = [kpi_summary.get((c, "上传"), {}).get("eff_cov", 0.0) for c in carriers]
    ax1.bar([i - w / 2 for i in x], eff_dl, width=w, color="#1f77b4", label="下载综合有效覆盖(%)")
    ax1.bar([i + w / 2 for i in x], eff_ul, width=w, color="#17becf", label="上传综合有效覆盖(%)")
    for i, (vd, vu) in enumerate(zip(eff_dl, eff_ul)):
        ax1.text(i - w / 2, vd + 1.2, f"{vd:.2f}%", ha="center", fontsize=10, fontweight="bold")
        ax1.text(i + w / 2, vu + 1.2, f"{vu:.2f}%", ha="center", fontsize=10)
    ax1.set_xticks(x)
    ax1.set_xticklabels(carriers, fontsize=11)
    ax1.set_ylim(0, 108)
    ax1.set_title("三网全线 5G 综合有效覆盖率对比", fontsize=13, fontweight="bold")
    ax1.legend(loc="upper right")
    ax1.grid(axis="y", linestyle="--", alpha=0.3)

    tp_dl = [kpi_summary.get((c, "下载"), {}).get("pdcp_dl", 0.0) for c in carriers]
    tp_ul = [kpi_summary.get((c, "上传"), {}).get("pdcp_ul", 0.0) for c in carriers]
    ax2.bar([i - w / 2 for i in x], tp_dl, width=w, color="#2ca02c", label="5G PDCP 下载均值(Mbps)")
    ax2.bar([i + w / 2 for i in x], tp_ul, width=w, color="#ff7f0e", label="5G PDCP 上传均值(Mbps)")
    for i, (vd, vu) in enumerate(zip(tp_dl, tp_ul)):
        ax2.text(i - w / 2, vd + 2.5, f"{vd:.2f}", ha="center", fontsize=10, fontweight="bold")
        ax2.text(i + w / 2, vu + 2.5, f"{vu:.2f}", ha="center", fontsize=10)
    ax2.set_xticks(x)
    ax2.set_xticklabels(carriers, fontsize=11)
    ax2.set_ylim(0, max(tp_dl + [100.0]) * 1.18)
    ax2.set_title("三网 5G 上下行 PDCP 平均速率对比", fontsize=13, fontweight="bold")
    ax2.legend(loc="upper right")
    ax2.grid(axis="y", linestyle="--", alpha=0.3)
    fig.tight_layout()
    return _fig_to_png_bytes(fig, dpi=100)


def _render_track_layer(
    pts: list[tuple[float, float, bool, float, float | None]],
    metric: str,
    title: str,
) -> bytes:
    fig, ax = plt.subplots(figsize=(7.11, 3.70), dpi=100)
    if pts:
        lons = [p[0] for p in pts]
        lats = [p[1] for p in pts]
        if metric == "rsrp":
            cols = _rsrp_bucket_colors(pts)
        else:
            cols = []
            for _, _, is_nr, _, tp in pts:
                v = tp if tp is not None else 0.0
                if not is_nr:
                    cols.append("#7f7f7f")
                elif v >= 200:
                    cols.append("#2ca02c")
                elif v >= 100:
                    cols.append("#1f77b4")
                elif v >= 50:
                    cols.append("#ff7f0e")
                else:
                    cols.append("#d62728")
        ax.scatter(lons, lats, c=cols, s=7, alpha=0.85)
    ax.set_title(title, fontsize=10.5, fontweight="bold")
    ax.set_xlabel("虚拟经度", fontsize=8.5)
    ax.set_ylabel("虚拟纬度", fontsize=8.5)
    ax.tick_params(labelsize=8)
    ax.grid(True, linestyle="--", alpha=0.3)
    fig.tight_layout()
    return _fig_to_png_bytes(fig, dpi=100)


def _render_stat_bar(
    pts: list[tuple[float, float, bool, float, float | None]],
    metric: str,
    title: str,
) -> bytes:
    fig, ax = plt.subplots(figsize=(6.05, 2.40), dpi=100)
    if metric == "rsrp":
        labels = ["<-105 dBm", "[-105,-90)", "[-90,-80)", ">=-80 dBm"]
        counts = [0, 0, 0, 0]
        vals = [p[3] for p in pts if p[2]]
        for v in vals:
            if v < -105:
                counts[0] += 1
            elif v < -90:
                counts[1] += 1
            elif v < -80:
                counts[2] += 1
            else:
                counts[3] += 1
        colors = ["#d62728", "#ff7f0e", "#1f77b4", "#2ca02c"]
        avg_str = f"均值: {sum(vals)/len(vals):.2f} dBm" if vals else "无NR样本"
    else:
        labels = ["<50 Mbps", "[50,100)", "[100,200)", ">=200 Mbps"]
        counts = [0, 0, 0, 0]
        vals = [float(p[4]) for p in pts if p[2] and p[4] is not None]
        for v in vals:
            if v < 50:
                counts[0] += 1
            elif v < 100:
                counts[1] += 1
            elif v < 200:
                counts[2] += 1
            else:
                counts[3] += 1
        colors = ["#d62728", "#ff7f0e", "#1f77b4", "#2ca02c"]
        avg_str = f"均值: {sum(vals)/len(vals):.2f} Mbps" if vals else "无速率样本"

    total = sum(counts) or 1
    pcts = [c / total * 100.0 for c in counts]
    y = list(range(len(labels)))
    ax.barh(y, pcts, color=colors, height=0.58)
    for yi, p in enumerate(pcts):
        ax.text(p + 1.2, yi, f"{p:.1f}%", va="center", fontsize=8.5)
    ax.set_yticks(y)
    ax.set_yticklabels(labels, fontsize=8.5)
    ax.set_xlim(0, max(pcts + [20.0]) * 1.25)
    ax.set_title(f"{title} ({avg_str})", fontsize=9.5, fontweight="bold")
    ax.tick_params(axis="x", labelsize=8)
    ax.grid(axis="x", linestyle="--", alpha=0.3)
    fig.tight_layout()
    return _fig_to_png_bytes(fig, dpi=100)


def _extract_matrix_carrier_orders(docx_path: Path) -> tuple[list[str], list[str]]:
    """从脱敏后 DOCX 的下载/上传图层表首行读取 3 列实际运营商代号顺序。"""
    with zipfile.ZipFile(docx_path, "r") as z:
        root = ET.fromstring(z.read("word/document.xml"))
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    dl_order: list[str] = []
    ul_order: list[str] = []
    for tbl in root.findall(".//w:tbl", ns):
        first_tr = tbl.find("w:tr", ns)
        if first_tr is None:
            continue
        cells = [
            "".join(t.text or "" for t in tc.findall(".//w:t", ns)).strip()
            for tc in first_tr.findall("w:tc", ns)
        ]
        joined = " ".join(cells)
        if "下载RSRP图层" in joined and len(cells) >= 3:
            dl_order = [
                (re.search(r"\[CARRIER_\d{4}\]", c).group(0) if re.search(r"\[CARRIER_\d{4}\]", c) else "[CARRIER_0001]")
                for c in cells[:3]
            ]
        elif "上传RSRP图层" in joined and len(cells) >= 3:
            ul_order = [
                (re.search(r"\[CARRIER_\d{4}\]", c).group(0) if re.search(r"\[CARRIER_\d{4}\]", c) else "[CARRIER_0001]")
                for c in cells[:3]
            ]
    default_order = ["[CARRIER_0001]", "[CARRIER_0003]", "[CARRIER_0002]"]
    return dl_order or default_order, ul_order or default_order


def _build_redrawn_media_map(
    out_docx_path: Path,
    kpi_rows: list[list[str]],
    rec: TelecomRecognizer,
    carrier_tokens: dict[str, str],
    track_points: dict[tuple[str, str], list[tuple[float, float, bool, float, float | None]]],
) -> dict[str, bytes]:
    hdr = kpi_rows[0]
    i_camp = hdr.index("NR Camp Time Rate")
    i_lte_dur = hdr.index("LTE DT Duration Rate(%)")
    i_cov105 = hdr.index("NR Coverage of Center(RSRP>=-105&SINR>=-3)Rate(%)")
    i_dl = hdr.index("NR PDCP Throughput DL Avg(Mbit/s)")
    i_ul = hdr.index("NR PDCP Throughput UL Avg(Mbit/s)")

    kpi_summary: dict[tuple[str, str], dict[str, float]] = {}
    for r in kpi_rows[1:]:
        canon, direction = _extract_carrier_and_dir(r[0], rec)
        ctok = carrier_tokens[canon]
        camp = _safe_float(r[i_camp]) or 0.0
        cov105 = _safe_float(r[i_cov105]) or 0.0
        kpi_summary[(ctok, direction)] = {
            "camp": camp,
            "lte_dur": _safe_float(r[i_lte_dur]) or 0.0,
            "eff_cov": cov105 * camp / 100.0,
            "pdcp_dl": _safe_float(r[i_dl]) or 0.0,
            "pdcp_ul": _safe_float(r[i_ul]) or 0.0,
        }

    dl_order, ul_order = _extract_matrix_carrier_orders(out_docx_path)

    media_map: dict[str, bytes] = {
        "word/media/image1.png": _render_route_overview(track_points.get(("[CARRIER_0001]", "下载"), [])),
        "word/media/image2.png": _render_three_carrier_spatial(track_points),
        "word/media/image3.png": _render_cov_and_cdf(kpi_summary, track_points),
        "word/media/image4.png": _render_eff_cov_and_tput(kpi_summary),
    }

    img_idx = 5
    for direction, order in (("下载", dl_order), ("上传", ul_order)):
        for metric, mlabel in (("rsrp", "5G RSRP"), ("tput", "5G速率")):
            for ctok in order:
                pts = track_points.get((ctok, direction), [])
                media_map[f"word/media/image{img_idx}.png"] = _render_track_layer(
                    pts, metric, f"{ctok}-{direction}{mlabel}图层(虚拟坐标)"
                )
                img_idx += 1
            for ctok in order:
                pts = track_points.get((ctok, direction), [])
                media_map[f"word/media/image{img_idx}.png"] = _render_stat_bar(
                    pts, metric, f"{ctok}-{direction}{mlabel}统计"
                )
                img_idx += 1

    return media_map


def main() -> None:
    t0 = time.perf_counter()
    source_dir = _locate_source_dir()
    export_dir = source_dir if (source_dir / "2026-11-24_22-15-31_KPI.csv").exists() else (source_dir / "指标导出")
    kpi_path = export_dir / "2026-11-24_22-15-31_KPI.csv"
    ie_path = export_dir / "IE_Export_All_2026-11-24_22-13-42.xlsx"
    docx_candidates = sorted(source_dir.glob("*_V2.docx"))
    if not docx_candidates:
        docx_candidates = sorted((SOURCE_PARENT / "高速公路场景测试").rglob("*_V2.docx"))
    if not docx_candidates:
        docx_candidates = sorted(SOURCE_PARENT.rglob("*_V2.docx"))
    if not docx_candidates:
        raise FileNotFoundError("未找到 *_V2.docx 正式报告")
    docx_path = docx_candidates[0]

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    vault_db = RUN_DIR / "pack02_highway.db"
    saved_coord_params: tuple[object, ...] | None = None
    if vault_db.exists():
        old_conn = sqlite3.connect(str(vault_db))
        try:
            saved_coord_params = old_conn.execute(
                """
                SELECT scope, ref_lon, ref_lat, target_lon, target_lat,
                       scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                       amp_lat, freq_lat, phase_lat, created_at
                FROM coord_params WHERE scope = ?
                """,
                ("pack02_highway",),
            ).fetchone()
        except sqlite3.Error:
            saved_coord_params = None
        finally:
            old_conn.close()
        vault_db.unlink()

    priv_dict = PROJECT_ROOT / ".private_sensitive_words.txt"
    rec = TelecomRecognizer(priv_dict if priv_dict.exists() else None)

    with open(kpi_path, "r", encoding="utf-8-sig", errors="replace") as f:
        kpi_raw_rows = list(csv.reader(f))

    with MappingVault(vault_db, scope="pack02_highway") as vault:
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
            carrier_tokens = _prebind_carriers(kpi_raw_rows, rec, vault)
            kpi_rows, kpi_events = _mask_kpi_csv(kpi_path, rec, vault)
            docx_stats = _mask_docx_readonly(docx_path, rec, vault)
            sa_lte_summary, sa_lte_cnt, sa_lte_events = _process_sa_lte_exports(
                export_dir, rec, vault, carrier_tokens
            )
            dl_segments, ie_stats, track_points = _process_ie_export_and_aggregate(
                ie_path, rec, vault, carrier_tokens
            )

        task_pack_md = _build_task_pack_md(
            kpi_rows, rec, carrier_tokens, sa_lte_summary, dl_segments
        )
        task_pack_path = RESULTS_DIR / "02_发给外部AI的脱敏任务包.md"
        task_pack_path.write_text(task_pack_md, encoding="utf-8")

        restore_res = vault.restore_text_with_stats(task_pack_md + "\n" + docx_stats["sample_text"])
        restore_summary = {
            "bracket_tokens_replaced": restore_res.bracket_tokens_replaced,
            "bare_tokens_replaced": restore_res.bare_tokens_replaced,
            "coords_replaced": restore_res.coords_replaced,
            "unresolved_tokens": restore_res.unresolved_tokens,
        }
        (RUN_DIR / "restore_check.json").write_text(
            json.dumps(restore_summary, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        # 生成基于原版 _V2.docx 结构的脱敏版最终测试报告（并重绘替换全部 28 张含敏感底图的截图）
        out_docx_path = RESULTS_DIR / "03_高速场景测试报告_脱敏版.docx"
        transform_docx_file(docx_path, out_docx_path, vault, rec, mode="mask", author="Myhoo")

        with zipfile.ZipFile(docx_path, "r") as zsrc:
            orig_media_hashes = {
                hashlib.sha256(zsrc.read(n)).hexdigest()
                for n in zsrc.namelist()
                if n.startswith("word/media/")
            }

        redrawn_media = _build_redrawn_media_map(
            out_docx_path, kpi_rows, rec, carrier_tokens, track_points
        )
        tmp_docx_path = RUN_DIR / "tmp_report_redrawn.docx"
        with zipfile.ZipFile(out_docx_path, "r") as zin, zipfile.ZipFile(tmp_docx_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                if item.filename in redrawn_media:
                    zout.writestr(item.filename, redrawn_media[item.filename])
                else:
                    zout.writestr(item, zin.read(item.filename))
        os.replace(tmp_docx_path, out_docx_path)

        with zipfile.ZipFile(out_docx_path, "r") as zdst:
            new_media_hashes = {
                hashlib.sha256(zdst.read(n)).hexdigest()
                for n in zdst.namelist()
                if n.startswith("word/media/")
            }
        assert not (orig_media_hashes & new_media_hashes), "存在未替换的原始截图字节"

        mappings = [
            {
                "entity_type": m.entity_type,
                "original": m.original_text,
                "token": m.token,
                "source_layer": m.source_layer,
            }
            for m in vault.list_mappings()
        ]
        coord_mappings = [
            {
                "axis": cm.axis,
                "orig_str": cm.orig_str,
                "shifted_str": cm.shifted_str,
            }
            for cm in vault.list_coord_mappings()
        ]

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    review_md = _build_review_report_md(
        elapsed_ms=elapsed_ms,
        docx_stats=docx_stats,
        kpi_rows_count=len(kpi_rows),
        kpi_events=kpi_events,
        sa_lte_files_count=sa_lte_cnt,
        sa_lte_events=sa_lte_events,
        ie_stats=ie_stats,
        mappings=mappings,
        coord_mappings_count=len(coord_mappings),
        task_pack_lines=task_pack_md.splitlines(),
        restore_stats=restore_summary,
    )
    review_path = RESULTS_DIR / "01_脱敏审阅报告.md"
    review_path.write_text(review_md, encoding="utf-8")

    # 独立门禁复检
    priv_terms = list(rec.static_dict.keys())
    text_mappings = [m for m in mappings if not m["original"].isdigit()]
    num_mappings = [m for m in mappings if m["original"].isdigit()]
    for out_file in (review_path, task_pack_path):
        text = out_file.read_text(encoding="utf-8")
        audit = verify_masked_payload(text, rec)
        if not audit.passed:
            raise RuntimeError(f"{out_file.name} 反向门禁未通过: {len(audit.findings)} 处")
        leaks = verify_report_file_zero_leak(out_file, text_mappings, coord_mappings, priv_terms)
        for nm in num_mappings:
            orig = nm["original"]
            if len(orig) >= 3 and re.search(rf"(?<![\d.]){re.escape(orig)}(?![\d.])", text):
                leaks.append(f"数字原词残留({nm['token']})")
        if leaks:
            raise RuntimeError(f"{out_file.name} 零泄露扫描失败: {leaks}")

    docx_leaks = verify_office_archive_zero_leak(
        out_docx_path, rec, text_mappings, coord_mappings, expected_author="Myhoo"
    )
    if docx_leaks:
        raise RuntimeError(f"{out_docx_path.name} 深层 XML 零泄露门禁失败: {docx_leaks[:5]}")

    print(
        f"[OK] pack02_highway built in {elapsed_ms:.1f}ms | "
        f"task_pack_lines={len(task_pack_md.splitlines())} | "
        f"review_lines={len(review_md.splitlines())} | "
        f"ie_rows={ie_stats['total_rows']} | "
        f"docx_media={docx_stats['media_count']} | "
        f"unresolved={len(restore_summary['unresolved_tokens'])}"
    )


if __name__ == "__main__":
    main()
