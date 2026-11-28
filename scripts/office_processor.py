#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Office OOXML (.docx / .xlsx) 与文本 (.csv / .md / .txt / .eml) 原位脱敏、还原及元数据去痕引擎。
"""

from __future__ import annotations

import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import io
import os
from pathlib import Path
import re
import uuid
import zipfile

from lxml import etree as E
import openpyxl

from audit_gate import PayloadAuditResult, verify_masked_payload
from recognizer import MaskEvent, TelecomRecognizer
from vault import MappingVault


W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
XL_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

AUTOMATION_TRACE_RE = re.compile(
    r"generated|python-docx|openpyxl|reportlab|hermes|codex|antigravity|agent",
    re.IGNORECASE,
)


@dataclass
class ReadMaskedResult:
    source_path: str
    file_type: str
    raw_preview: str
    masked_text: str
    events: list[MaskEvent]
    audit: PayloadAuditResult
    coord_points: list[tuple[str, float, float]]
    sheets_count: int = 1
    rows_count: int = 0
    source_bytes: int = 0
    masked_bytes: int = 0
    total_source_rows: int = 0
    processed_rows: int = 0
    truncated: bool = False
    sheet_summaries: list[dict[str, object]] = field(default_factory=list)
    embedded_images_count: int = 0
    retained_features: list[str] = field(default_factory=list)


def clean_ooxml_metadata(
    parts: dict[str, bytes],
    author: str | None = None,
    recognizer: TelecomRecognizer | None = None,
    vault: MappingVault | None = None,
    mode: str = "mask",
) -> list[str]:
    """清理 docProps/core.xml 与 docProps/app.xml 中的自动化标识，脱敏/还原标题等属性并统一作者署名。"""
    changed_parts: list[str] = []
    core_name = "docProps/core.xml"
    if core_name in parts:
        core = E.fromstring(parts[core_name])
        dc = "{http://purl.org/dc/elements/1.1/}"
        cp = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
        dt = "{http://purl.org/dc/terms/}"
        if author:
            for tag in (dc + "creator", cp + "lastModifiedBy"):
                node = core.find(tag)
                if node is None:
                    node = E.SubElement(core, tag)
                node.text = author
        modified = core.find(dt + "modified")
        if modified is None:
            modified = E.SubElement(core, dt + "modified")
        modified.set(
            "{http://www.w3.org/2001/XMLSchema-instance}type",
            E.QName("http://purl.org/dc/terms/", "W3CDTF"),
        )
        modified.text = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        for tag in (dc + "description", cp + "keywords", dc + "title", dc + "subject"):
            n = core.find(tag)
            if n is not None and (n.text or "").strip():
                if AUTOMATION_TRACE_RE.search(n.text or ""):
                    n.text = ""
                elif recognizer is not None and vault is not None:
                    if mode == "mask":
                        n.text, _ = recognizer.mask_text(n.text or "", vault)
                    else:
                        n.text = vault.restore_text(n.text or "")
        parts[core_name] = E.tostring(core, xml_declaration=True, encoding="UTF-8", standalone=True)
        changed_parts.append(core_name)

    app_name = "docProps/app.xml"
    if app_name in parts:
        app = E.fromstring(parts[app_name])
        ep = "{http://schemas.openxmlformats.org/officeDocument/2006/extended-properties}"
        app_node = app.find(ep + "Application")
        app_changed = False
        if app_node is not None and AUTOMATION_TRACE_RE.search(app_node.text or ""):
            app_node.text = "Microsoft Office"
            app_changed = True
        for tag in (ep + "Company", ep + "Manager"):
            n = app.find(tag)
            if n is not None and (n.text or "").strip():
                if AUTOMATION_TRACE_RE.search(n.text or ""):
                    n.text = ""
                    app_changed = True
                elif recognizer is not None and vault is not None:
                    if mode == "mask":
                        n.text, _ = recognizer.mask_text(n.text or "", vault)
                    else:
                        n.text = vault.restore_text(n.text or "")
                    app_changed = True
        if app_changed:
            parts[app_name] = E.tostring(app, xml_declaration=True, encoding="UTF-8", standalone=True)
            changed_parts.append(app_name)

    return changed_parts


def _replace_docx_paragraph_span(p: E._Element, old: str, new: str) -> int:
    """跨 <w:t> 精准局部替换算法，保留 <w:br/> 与原有格式节点。"""
    if not old or old == new:
        return 0
    nodes = list(p.iter(W_NS + "t"))
    full = "".join(n.text or "" for n in nodes)
    positions = [m.start() for m in re.finditer(re.escape(old), full)]
    if not positions:
        return 0
    replaced = 0
    for pos in reversed(positions):
        nodes = list(p.iter(W_NS + "t"))
        offset = 0
        start = None
        end = None
        for i, n in enumerate(nodes):
            ln = len(n.text or "")
            if start is None and offset + ln > pos:
                start = (i, pos - offset)
            if offset + ln >= pos + len(old):
                end = (i, pos + len(old) - offset)
                break
            offset += ln
        if start is None or end is None:
            continue
        a, ai = start
        b, bi = end
        if a == b:
            nodes[a].text = (nodes[a].text or "")[:ai] + new + (nodes[a].text or "")[bi:]
        else:
            nodes[a].text = (nodes[a].text or "")[:ai] + new
            for i in range(a + 1, b):
                nodes[i].text = ""
            nodes[b].text = (nodes[b].text or "")[bi:]
        nodes[a].set(XML_SPACE, "preserve")
        replaced += 1
    return replaced


def _apply_docx_paragraph_transform(
    p: E._Element,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    mode: str,
) -> tuple[int, list[MaskEvent]]:
    """对单个 DOCX 段落做最小局部 span 替换，不破坏段落内的换行符与图片节点。"""
    txt = "".join(t.text or "" for t in p.iter(W_NS + "t"))
    if not txt.strip():
        return 0, []
    if mode == "mask":
        new_txt, evs = recognizer.mask_text(txt, vault)
        if new_txt == txt:
            return 0, []
        changed = 0
        seen_pairs: set[tuple[str, str]] = set()
        for ev in sorted(evs, key=lambda e: len(e.original), reverse=True):
            pair = (ev.original, ev.token)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            changed += _replace_docx_paragraph_span(p, ev.original, ev.token)
        return (1 if changed else 0), evs

    # restore 模式：通过 vault.restore_text_with_stats 精确还原整段中的代号与登记坐标
    from vault import TOKEN_PATTERN
    changed = 0
    tokens_found = {m.group(0) for m in TOKEN_PATTERN.finditer(txt)}
    for tok in sorted(tokens_found, key=len, reverse=True):
        orig = vault.get_original(tok)
        if orig:
            changed += _replace_docx_paragraph_span(p, tok, orig)
    for cm in vault.list_coord_mappings():
        if cm.shifted_str in txt:
            changed += _replace_docx_paragraph_span(p, cm.shifted_str, cm.orig_str)
    return (1 if changed else 0), []


def read_docx_masked(
    path: Path,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    max_paragraphs: int = 300,
) -> ReadMaskedResult:
    """读取 .docx 段落与表格内容并完成四道防线脱敏及二次反向安检。"""
    source_bytes = path.stat().st_size
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        embedded_images = sum(1 for n in names if n.startswith("word/media/"))
        root = E.fromstring(z.read("word/document.xml"))

    raw_lines: list[str] = []
    masked_lines: list[str] = []
    all_events: list[MaskEvent] = []
    coord_points: list[tuple[str, float, float]] = []

    non_empty_paras = [
        "".join(t.text or "" for t in p.iter(W_NS + "t"))
        for p in root.iter(W_NS + "p")
    ]
    non_empty_paras = [t for t in non_empty_paras if t.strip()]
    total_paras = len(non_empty_paras)
    limit = total_paras if (max_paragraphs is None or max_paragraphs <= 0) else max_paragraphs
    selected_paras = non_empty_paras[:limit]

    for txt in selected_paras:
        raw_lines.append(txt)
        m_txt, evs = recognizer.mask_text(txt, vault)
        masked_lines.append(m_txt)
        all_events.extend(evs)

    raw_text = "\n".join(raw_lines)
    masked_text = "\n".join(masked_lines)
    audit = verify_masked_payload(masked_text, recognizer)
    retained = ["正文中的通信制式与指标描述（如 NR、RRU/BBU 等通用技术术语）"] if masked_text else []
    return ReadMaskedResult(
        source_path=str(path),
        file_type="docx",
        raw_preview=raw_text,
        masked_text=masked_text,
        events=all_events,
        audit=audit,
        coord_points=coord_points,
        sheets_count=1,
        rows_count=len(selected_paras),
        source_bytes=source_bytes,
        masked_bytes=len(masked_text.encode("utf-8")),
        total_source_rows=total_paras,
        processed_rows=len(selected_paras),
        truncated=(total_paras > len(selected_paras)),
        embedded_images_count=embedded_images,
        retained_features=retained,
    )


def transform_docx_file(
    source: Path,
    output: Path,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    mode: str = "mask",
    author: str | None = None,
) -> dict[str, object]:
    """原位脱敏（mode='mask'）或还原（mode='restore'）整个 .docx。"""
    if source.resolve() == output.resolve():
        raise ValueError("输出路径不能覆盖源文件，请使用独立副本路径。")

    with zipfile.ZipFile(source) as z:
        parts = {n: z.read(n) for n in z.namelist()}

    changed_paragraphs = 0
    all_events: list[MaskEvent] = []
    xml_targets = [n for n in parts if re.fullmatch(r"word/(?:document|header\d*|footer\d*)\.xml", n)]

    for xml_name in xml_targets:
        root = E.fromstring(parts[xml_name])
        for p in root.iter(W_NS + "p"):
            c_cnt, evs = _apply_docx_paragraph_transform(p, vault, recognizer, mode)
            changed_paragraphs += c_cnt
            all_events.extend(evs)
        parts[xml_name] = E.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

    meta_cleaned = clean_ooxml_metadata(parts, author=author, recognizer=recognizer, vault=vault, mode=mode)
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(f".tmp-{uuid.uuid4().hex}.docx")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as out_z:
            for name, data in parts.items():
                out_z.writestr(name, data)
        with zipfile.ZipFile(tmp) as chk:
            if chk.testzip() is not None:
                raise ValueError("生成的 DOCX ZIP 包校验失败。")
        os.replace(tmp, output)
    finally:
        if tmp.exists():
            tmp.unlink()

    return {
        "source": str(source),
        "output": str(output),
        "mode": mode,
        "changed_paragraphs": changed_paragraphs,
        "events_count": len(all_events),
        "meta_cleaned": meta_cleaned,
        "author": author or "",
    }


def _extract_xlsx_sheets(
    path: Path,
    sheet_name: str | None = None,
    max_rows: int | None = 0,
) -> tuple[list[tuple[str, list[list[object]], int]], int]:
    """
    提取指定工作表或全部非空工作表内容。
    当 max_rows 为 None 或 <= 0 时读取全量非空行；同时返回每个表的真实非空总行数与内嵌图片数。
    """
    with zipfile.ZipFile(path) as z:
        embedded_images = sum(1 for n in z.namelist() if n.startswith("xl/media/"))

    wb = openpyxl.load_workbook(path, data_only=True, read_only=True)
    try:
        if sheet_name:
            names = [sheet_name] if sheet_name in wb.sheetnames else [wb.sheetnames[0]]
        else:
            names = list(wb.sheetnames)
        collected: list[tuple[str, list[list[object]], int]] = []
        unlimited = max_rows is None or max_rows <= 0
        for sname in names:
            ws = wb[sname]
            rows: list[list[object]] = []
            total_non_empty = 0
            for row in ws.iter_rows(values_only=True):
                if any(v is not None and str(v).strip() != "" for v in row):
                    total_non_empty += 1
                    if unlimited or len(rows) < int(max_rows):
                        rows.append(list(row))
            if total_non_empty > 0:
                collected.append((sname, rows, total_non_empty))
        return collected, embedded_images
    finally:
        wb.close()


def _detect_header_types(row_vals: list[object], recognizer: TelecomRecognizer) -> list[str | None] | None:
    """探测某行是否为（主表或表中有表）表头行，命中 >= 2 个表头特征且无长句即判定为表头。"""
    strs = [str(v or "").strip() for v in row_vals]
    if any(len(s) > 35 for s in strs):
        return None
    col_types = [recognizer.classify_header(s) for s in strs]
    hits = sum(1 for ct in col_types if ct is not None)
    if hits >= 2:
        return col_types
    return None


def _summarize_retained_features(unmasked_headers: list[str], sample_values: dict[str, set[str]]) -> list[str]:
    """汇总未脱敏列中保留的典型无线业务特征，提醒潜在运营商/制式推断风险。"""
    notes: list[str] = []
    if unmasked_headers:
        notes.append("保留未脱敏业务列：" + "、".join(unmasked_headers))
    if any("厂家" in h or "厂商" in h for h in unmasked_headers):
        vals = sorted({v for h, vs in sample_values.items() if ("厂家" in h or "厂商" in h) for v in vs if v})
        if vals:
            notes.append(f"设备厂家字段原样保留（本次出现：{'、'.join(vals[:5])}）")
    if any("SSB" in h.upper() or "频段" in h or "频点" in h for h in unmasked_headers):
        vals = sorted({v for h, vs in sample_values.items() if ("SSB" in h.upper() or "频段" in h or "频点" in h) for v in vs if v})
        if vals:
            notes.append(f"频段/频点参数原样保留（本次出现：{'、'.join(vals[:8])}，网优同行可据此推断运营商及 700M/2.6G 等制式频段）")
    return notes


def read_xlsx_masked(
    path: Path,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    sheet_name: str | None = None,
    max_rows: int | None = 0,
) -> ReadMaskedResult:
    """读取 .xlsx 全工作表（或指定表），支持复合表头动态探测、整列接管与二次反向安检。"""
    source_bytes = path.stat().st_size
    sheets_data, embedded_images = _extract_xlsx_sheets(path, sheet_name, max_rows)
    if not sheets_data:
        return ReadMaskedResult(
            str(path), "xlsx", "", "", [], PayloadAuditResult(True, []), [],
            0, 0, source_bytes, 0, 0, 0, False, [], embedded_images, [],
        )

    # 第一遍：跨所有工作表动态探测表头并完成会话词典自学习
    sheet_row_types: dict[str, list[list[str | None]]] = {}
    unmasked_header_order: list[str] = []
    unmasked_samples: dict[str, set[str]] = {}

    for sname, rows, _ in sheets_data:
        active_types: list[str | None] = [None] * len(rows[0])
        active_headers: list[str] = [""] * len(rows[0])
        row_types_list: list[list[str | None]] = []
        for r_idx, r_vals in enumerate(rows):
            detected = _detect_header_types(r_vals, recognizer)
            if detected is not None:
                active_types = detected
                active_headers = [str(v or "").strip() for v in r_vals]
                for h_name, ct in zip(active_headers, active_types):
                    if h_name and ct is None and h_name not in unmasked_header_order:
                        unmasked_header_order.append(h_name)
                row_types_list.append([])  # 标记为表头行
                continue
            if r_idx == 0:
                row0_types = [recognizer.classify_header(str(h or "").strip()) for h in r_vals]
                if any(ct is not None for ct in row0_types):
                    active_types = row0_types
                    active_headers = [str(v or "").strip() for v in r_vals]
                    for h_name, ct in zip(active_headers, active_types):
                        if h_name and ct is None and h_name not in unmasked_header_order:
                            unmasked_header_order.append(h_name)
                    row_types_list.append([])
                    continue
            row_types_list.append(active_types)
            for c_idx, val in enumerate(r_vals):
                if c_idx < len(active_types):
                    ct = active_types[c_idx]
                    if ct in ("SITE", "CELL", "LOC", "PERSON", "LINE", "TICKET"):
                        if val is not None and str(val).strip():
                            recognizer.learn_term(str(val).strip(), ct)
                    elif ct is None and c_idx < len(active_headers) and active_headers[c_idx]:
                        sval = str(val or "").strip()
                        if sval:
                            bucket = unmasked_samples.setdefault(active_headers[c_idx], set())
                            if len(bucket) < 12:
                                bucket.add(sval)
        sheet_row_types[sname] = row_types_list

    raw_md_lines: list[str] = []
    masked_md_lines: list[str] = []
    all_events: list[MaskEvent] = []
    coord_points: list[tuple[str, float, float]] = []
    sheet_summaries: list[dict[str, object]] = []
    total_source_rows = 0
    processed_rows = 0
    truncated = False

    for sname, rows, total_in_sheet in sheets_data:
        masked_sname, sname_evs = recognizer.mask_text(sname, vault)
        all_events.extend(sname_evs)
        raw_md_lines.append(f"### 工作表: {sname}")
        masked_md_lines.append(f"### 工作表: {masked_sname}")

        row_types_list = sheet_row_types[sname]
        max_cols = max(len(r) for r in rows)
        header_rows_in_sheet = sum(1 for rt in row_types_list if not rt)
        data_rows_in_sheet = len(rows) - header_rows_in_sheet
        total_source_rows += total_in_sheet
        processed_rows += len(rows)
        if total_in_sheet > len(rows):
            truncated = True

        sheet_summaries.append({
            "sheet_name": masked_sname,
            "total_rows": total_in_sheet,
            "processed_rows": len(rows),
            "header_rows": header_rows_in_sheet,
            "data_rows": data_rows_in_sheet,
            "truncated": total_in_sheet > len(rows),
        })

        for r_idx, r_vals in enumerate(rows):
            padded = list(r_vals) + [None] * max(0, max_cols - len(r_vals))
            active_types = row_types_list[r_idx]

            if not active_types:
                hdr_cells = [str(v if v is not None else "").replace("\n", " ") for v in padded]
                raw_md_lines.append("| " + " | ".join(hdr_cells) + " |")
                raw_md_lines.append("| " + " | ".join(["---"] * max_cols) + " |")
                masked_md_lines.append("| " + " | ".join(hdr_cells) + " |")
                masked_md_lines.append("| " + " | ".join(["---"] * max_cols) + " |")
                continue

            raw_cells = [str(v if v is not None else "").replace("\n", " ") for v in padded]
            raw_md_lines.append("| " + " | ".join(raw_cells) + " |")

            lon_idx = next((i for i, ct in enumerate(active_types) if ct == "LON"), None)
            lat_idx = next((i for i, ct in enumerate(active_types) if ct == "LAT"), None)
            site_idx = next((i for i, ct in enumerate(active_types) if ct in ("SITE", "CELL")), None)
            if lon_idx is not None and lat_idx is not None:
                try:
                    lon_v = float(str(padded[lon_idx]).strip())
                    lat_v = float(str(padded[lat_idx]).strip())
                    lbl = str(padded[site_idx]).strip() if site_idx is not None and padded[site_idx] else f"{sname}_R{r_idx+1}"
                    coord_points.append((lbl, lon_v, lat_v))
                except (TypeError, ValueError):
                    pass

            masked_cells: list[str] = []
            for c_idx, val in enumerate(padded):
                ct = active_types[c_idx] if c_idx < len(active_types) else None
                if ct is not None:
                    m_val, evs = recognizer.mask_column_value(val, ct, vault)
                    all_events.extend(evs)
                    masked_cells.append(str(m_val if m_val is not None else "").replace("\n", " "))
                else:
                    m_txt, evs = recognizer.mask_text(str(val if val is not None else ""), vault)
                    all_events.extend(evs)
                    masked_cells.append(m_txt.replace("\n", " "))
            masked_md_lines.append("| " + " | ".join(masked_cells) + " |")

        raw_md_lines.append("")
        masked_md_lines.append("")

    raw_text = "\n".join(raw_md_lines).strip()
    masked_text = "\n".join(masked_md_lines).strip()
    audit = verify_masked_payload(masked_text, recognizer)
    retained = _summarize_retained_features(unmasked_header_order, unmasked_samples)

    return ReadMaskedResult(
        source_path=str(path),
        file_type="xlsx",
        raw_preview=raw_text,
        masked_text=masked_text,
        events=all_events,
        audit=audit,
        coord_points=coord_points,
        sheets_count=len(sheets_data),
        rows_count=processed_rows,
        source_bytes=source_bytes,
        masked_bytes=len(masked_text.encode("utf-8")),
        total_source_rows=total_source_rows,
        processed_rows=processed_rows,
        truncated=truncated,
        sheet_summaries=sheet_summaries,
        embedded_images_count=embedded_images,
        retained_features=retained,
    )


def transform_xlsx_file(
    source: Path,
    output: Path,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    mode: str = "mask",
    author: str | None = None,
) -> dict[str, object]:
    """通过底层 OOXML 替换 .xlsx 文本与经纬度，保留样式/公式/批注，并清理元数据署名。"""
    if source.resolve() == output.resolve():
        raise ValueError("输出路径不能覆盖源文件，请使用独立副本路径。")

    with zipfile.ZipFile(source) as z:
        parts = {n: z.read(n) for n in z.namelist()}

    wb_ro = openpyxl.load_workbook(source, data_only=True, read_only=True)
    lon_cols_by_sheet: dict[str, set[int]] = {}
    lat_cols_by_sheet: dict[str, set[int]] = {}
    try:
        for sname in wb_ro.sheetnames:
            ws = wb_ro[sname]
            first_row = next(ws.iter_rows(min_row=1, max_row=1, values_only=True), None)
            if not first_row:
                continue
            headers = [str(h or "").strip() for h in first_row]
            col_types = [recognizer.classify_header(h) for h in headers]
            lon_cols_by_sheet[sname] = {i + 1 for i, ct in enumerate(col_types) if ct == "LON"}
            lat_cols_by_sheet[sname] = {i + 1 for i, ct in enumerate(col_types) if ct == "LAT"}
            if mode == "mask":
                for row in ws.iter_rows(min_row=2, values_only=True):
                    for idx, val in enumerate(row):
                        if idx < len(col_types) and col_types[idx] in ("SITE", "CELL", "LOC", "PERSON", "LINE", "TICKET"):
                            if val is not None and str(val).strip():
                                recognizer.learn_term(str(val).strip(), col_types[idx])
    finally:
        wb_ro.close()

    changed_cells = 0
    all_events: list[MaskEvent] = []

    if "xl/sharedStrings.xml" in parts:
        sst = E.fromstring(parts["xl/sharedStrings.xml"])
        for si in sst.findall(XL_NS + "si"):
            t_nodes = list(si.iter(XL_NS + "t"))
            if not t_nodes:
                continue
            full_text = "".join(t.text or "" for t in t_nodes)
            if not full_text.strip():
                continue
            if mode == "mask":
                new_text, evs = recognizer.mask_text(full_text, vault)
                all_events.extend(evs)
            else:
                new_text = vault.restore_text(full_text)
            if new_text != full_text:
                t_nodes[0].text = new_text
                t_nodes[0].set(XML_SPACE, "preserve")
                for t in t_nodes[1:]:
                    t.text = ""
                changed_cells += 1
        parts["xl/sharedStrings.xml"] = E.tostring(sst, xml_declaration=True, encoding="UTF-8", standalone=True)

    sheet_names = list(lon_cols_by_sheet.keys())
    sheet_xmls = sorted([n for n in parts if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)])
    for s_idx, xml_name in enumerate(sheet_xmls):
        root = E.fromstring(parts[xml_name])
        modified_sheet = False
        lon_cols = lon_cols_by_sheet.get(sheet_names[s_idx], set()) if s_idx < len(sheet_names) else set()
        lat_cols = lat_cols_by_sheet.get(sheet_names[s_idx], set()) if s_idx < len(sheet_names) else set()
        for c in root.iter(XL_NS + "c"):
            ref = c.get("r", "")
            col_match = re.match(r"([A-Z]+)(\d+)", ref)
            if not col_match:
                continue
            col_letters, row_num = col_match.group(1), int(col_match.group(2))
            col_num = _col_letter_to_num(col_letters)
            ctype = c.get("t")
            if ctype == "inlineStr":
                t_nodes = list(c.iter(XL_NS + "t"))
                full_text = "".join(t.text or "" for t in t_nodes)
                if full_text.strip():
                    if mode == "mask":
                        new_text, evs = recognizer.mask_text(full_text, vault)
                        all_events.extend(evs)
                    else:
                        new_text = vault.restore_text(full_text)
                    if new_text != full_text and t_nodes:
                        t_nodes[0].text = new_text
                        t_nodes[0].set(XML_SPACE, "preserve")
                        for t in t_nodes[1:]:
                            t.text = ""
                        changed_cells += 1
                        modified_sheet = True
            elif row_num >= 2 and (col_num in lon_cols or col_num in lat_cols) and c.find(XL_NS + "f") is None:
                v_node = c.find(XL_NS + "v")
                if v_node is not None and v_node.text:
                    try:
                        raw_txt = v_node.text.strip()
                        val = float(raw_txt)
                        if col_num in lon_cols:
                            new_val = vault.shift_lon(val, orig_str=raw_txt) if mode == "mask" else vault.unshift_lon(val)
                        else:
                            new_val = vault.shift_lat(val, orig_str=raw_txt) if mode == "mask" else vault.unshift_lat(val)
                        v_node.text = str(new_val)
                        changed_cells += 1
                        modified_sheet = True
                    except ValueError:
                        pass
        if modified_sheet:
            parts[xml_name] = E.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

    meta_cleaned = clean_ooxml_metadata(parts, author=author, recognizer=recognizer, vault=vault, mode=mode)
    output.parent.mkdir(parents=True, exist_ok=True)
    tmp = output.with_name(f".tmp-{uuid.uuid4().hex}.xlsx")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as out_z:
            for name, data in parts.items():
                out_z.writestr(name, data)
        with zipfile.ZipFile(tmp) as chk:
            if chk.testzip() is not None:
                raise ValueError("生成的 XLSX ZIP 包校验失败。")
        os.replace(tmp, output)
    finally:
        if tmp.exists():
            tmp.unlink()

    return {
        "source": str(source),
        "output": str(output),
        "mode": mode,
        "changed_cells": changed_cells,
        "events_count": len(all_events),
        "meta_cleaned": meta_cleaned,
        "author": author or "",
    }


def _col_letter_to_num(letters: str) -> int:
    num = 0
    for ch in letters:
        num = num * 26 + (ord(ch.upper()) - ord("A") + 1)
    return num


def read_text_masked(
    path: Path,
    vault: MappingVault,
    recognizer: TelecomRecognizer,
    max_lines: int = 400,
) -> ReadMaskedResult:
    """读取 .csv / .md / .txt / .eml 并执行脱敏与二次反向安检。"""
    source_bytes = path.stat().st_size
    ext = path.suffix.lower().lstrip(".")
    raw = path.read_text(encoding="utf-8", errors="replace")
    all_lines = raw.splitlines()
    total_lines = len(all_lines)
    limit = total_lines if (max_lines is None or max_lines <= 0) else max_lines
    lines = all_lines[:limit]
    raw_preview = "\n".join(lines)

    if ext == "csv":
        reader = list(csv.reader(io.StringIO(raw_preview)))
        if reader:
            headers = reader[0]
            col_types = [recognizer.classify_header(h) for h in headers]
            for r in reader[1:]:
                for i, val in enumerate(r):
                    if i < len(col_types) and col_types[i] in ("SITE", "CELL", "LOC", "PERSON", "LINE", "TICKET"):
                        recognizer.learn_term(val, col_types[i])
            out_buf = io.StringIO()
            writer = csv.writer(out_buf, lineterminator="\n")
            writer.writerow(headers)
            events: list[MaskEvent] = []
            for r in reader[1:]:
                m_row: list[str] = []
                for i, val in enumerate(r):
                    ct = col_types[i] if i < len(col_types) else None
                    if ct:
                        mv, evs = recognizer.mask_column_value(val, ct, vault)
                        events.extend(evs)
                        m_row.append(str(mv if mv is not None else ""))
                    else:
                        mt, evs = recognizer.mask_text(val, vault)
                        events.extend(evs)
                        m_row.append(mt)
                writer.writerow(m_row)
            masked_text = out_buf.getvalue().rstrip("\n")
            audit = verify_masked_payload(masked_text, recognizer)
            return ReadMaskedResult(
                str(path), "csv", raw_preview, masked_text, events, audit, [],
                1, len(reader), source_bytes, len(masked_text.encode("utf-8")),
                total_lines, len(lines), total_lines > len(lines),
            )

    masked_text, events = recognizer.mask_text(raw_preview, vault)
    audit = verify_masked_payload(masked_text, recognizer)
    return ReadMaskedResult(
        str(path), ext or "txt", raw_preview, masked_text, events, audit, [],
        1, len(lines), source_bytes, len(masked_text.encode("utf-8")),
        total_lines, len(lines), total_lines > len(lines),
    )
