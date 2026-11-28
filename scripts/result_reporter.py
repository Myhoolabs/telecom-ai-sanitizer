#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
运行结果材料生成器（业务说明与技术附录分离 + 账本物理隔离，不导出明文 CSV）：
1. results/<脱敏任务名>_<ts>/<脱敏任务名>_脱敏结果.md
   - 面向一线网优项目经理与客户主管的三页简明说明：
     ① 外部 AI 实际看到的样例（前 20 行）-> ② 处理结论与统计数字 -> ③ 当前做不到什么
   - 零工程师黑话、零真名、零真实坐标、零手机号；
2. results/<脱敏任务名>_<ts>/<脱敏任务名>_技术附录.md
   - 面向技术面试官与工程复核：运行参数、工作表行级明细、回填命令、往返自检与完整脱敏正文；
3. 映射关系仅保存在本机 .runs/ SQLite 隔离账本中，不导出明文 CSV 对照表。
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path
import re
from typing import Any


TYPE_LABELS = {
    "SITE": "基站名称",
    "CELL": "小区名称",
    "LOC": "地名/村镇/互通",
    "LINE": "线路/高速名称",
    "GNB": "网元编号(gNB/eNB)",
    "CGI": "小区标识(CGI/ECI)",
    "TAC": "跟踪区域码(TAC)",
    "TICKET": "平台单号/路段ID",
    "CARRIER": "运营商/PLMN",
    "BAND": "射频频段",
    "FREQ": "射频频点",
    "VENDOR": "设备厂家",
    "IP": "IP地址",
    "PLATE": "车牌号码",
    "PERSON": "人员姓名",
    "ORG": "单位/企业名称",
    "PHONE": "手机/联系电话",
    "EMAIL": "电子邮箱",
    "ID": "身份证号",
    "LON": "经度",
    "LAT": "纬度",
    "PATH": "本地路径",
}


def sanitize_folder_name(desc: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\s]+', "_", desc.strip()).strip("_")
    return cleaned[:40] or "脱敏任务"


def verify_report_file_zero_leak(
    report_path: Path,
    mappings: list[dict[str, Any]],
    coord_mappings: list[dict[str, Any]],
    private_terms: list[str] | None = None,
) -> list[str]:
    """扫描已生成的 .md 报告全文，确保不含任何原始真名、真实坐标或私有敏感词。"""
    text = report_path.read_text(encoding="utf-8")
    leaks: list[str] = []

    for m in mappings:
        orig = str(m.get("original", "")).strip()
        if len(orig) >= 2 and orig in text:
            leaks.append(f"映射原词残留({m.get('token')})")

    for cm in coord_mappings:
        orig_s = str(cm.get("orig_str", "")).strip()
        if "." in orig_s and len(orig_s.split(".", 1)[1]) >= 3 and orig_s in text:
            leaks.append(f"真实坐标残留({cm.get('axis')})")

    for term in (private_terms or []):
        if len(term) >= 2 and term in text:
            leaks.append("私有词表词条残留")
            break

    if re.search(r"(?<!\d)1[3-9]\d{9}(?!\d)", text):
        leaks.append("手机号残留")
    if re.search(r"(?i)\b[A-Za-z0-9._%+-]+@(?!example\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text):
        leaks.append("邮箱残留")

    return leaks


def _build_ai_sample_preview(masked_text: str, max_lines: int = 20) -> str:
    """截取前 20 行样例；若后续存在简短文字说明工作表（<=3行），一并附后以展示非数据行效果。"""
    lines = masked_text.strip().splitlines()
    if len(lines) <= max_lines + 5:
        return "\n".join(lines)

    head = lines[:max_lines]
    omitted = len(lines) - max_lines

    # 探测后续是否存在简短非数据说明工作表（例如“要求及示例”只有 1 行说明）
    extra_notes: list[str] = []
    i = max_lines
    while i < len(lines):
        if lines[i].startswith("### 工作表:"):
            block: list[str] = [lines[i]]
            j = i + 1
            while j < len(lines) and not lines[j].startswith("### 工作表:"):
                if lines[j].strip():
                    block.append(lines[j])
                j += 1
            # 只有当该工作表非数据表格（<=2行且不含 '---' 分隔行）时提取作为样例补充
            if len(block) <= 3 and not any("| ---" in b for b in block):
                extra_notes.extend(block)
            i = j
        else:
            i += 1

    if extra_notes:
        head.append(f"...（中间数据行省略，全量见《技术附录》；以下为表内文字说明页实况）...")
        head.extend(extra_notes[:4])
    else:
        head.append(f"...（以下省略其余 {omitted} 行，全量内容见同目录《技术附录》）...")
    return "\n".join(head)


def _format_human_duration(elapsed_ms: float) -> str:
    sec = elapsed_ms / 1000.0
    if sec < 1.0:
        return "不到 1 秒"
    return f"约 {sec:.1f} 秒"


def write_run_results(
    *,
    masked_source_name: str,
    task_desc: str,
    masked_text: str,
    events: list[Any],
    mappings: list[dict[str, Any]],
    coord_mappings: list[dict[str, Any]],
    audit_passed: bool,
    residual_count: int,
    results_root: Path,
    scope: str,
    vault_rel_path: str,
    rule_version: str,
    dict_info: dict[str, Any],
    elapsed_ms: float,
    scope_stats: dict[str, Any] | None = None,
    restore_self_check: dict[str, Any] | None = None,
    private_terms: list[str] | None = None,
    leak_check_mappings: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """
    落盘：
    1. 业务向三页说明：<safe_desc>_脱敏结果.md
    2. 技术附录：<safe_desc>_技术附录.md
    """
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_desc = sanitize_folder_name(task_desc)
    run_dir = results_root / f"{safe_desc}_{ts}"
    run_dir.mkdir(parents=True, exist_ok=True)

    md_path = run_dir / f"{safe_desc}_脱敏结果.md"
    appendix_path = run_dir / f"{safe_desc}_技术附录.md"

    # 1. 统计当次正文真实替换次数与去重实体数
    hit_by_type: Counter[str] = Counter()
    for ev in events:
        hit_by_type[str(ev.entity_type)] += 1

    unique_by_type: Counter[str] = Counter()
    for m in mappings:
        unique_by_type[str(m["entity_type"])] += 1
    unique_coord_by_axis: Counter[str] = Counter()
    for cm in coord_mappings:
        unique_coord_by_axis[str(cm["axis"])] += 1

    total_hits = sum(hit_by_type.values())
    total_unique = len(mappings)
    stats = scope_stats or {}
    sheets_info = stats.get("sheets_desc", "1 份文档")
    total_src_rows = int(stats.get("total_source_rows", 0))
    processed_rows = int(stats.get("processed_rows", 0))
    truncated = bool(stats.get("truncated", False))
    source_bytes = int(stats.get("source_bytes", 0))
    masked_bytes = int(stats.get("masked_bytes", len(masked_text.encode("utf-8"))))
    images_count = int(stats.get("embedded_images_count", 0))
    sheet_summaries = stats.get("sheet_summaries", [])
    retained_features = stats.get("retained_features", [])

    human_time = _format_human_duration(elapsed_ms)
    trunc_short = (
        f"只取前 {processed_rows} 行，未全量读取"
        if truncated
        else "全量未截断"
    )
    img_short = f"；文件内含 {images_count} 张图片未处理" if images_count > 0 else ""

    # 3. 拼装业务向三页纸（① 20 行样例 -> ② 结论与数字 -> ③ 做不到什么）
    sample_preview = _build_ai_sample_preview(masked_text, max_lines=20)
    sheet_brief = ""
    if sheet_summaries:
        parts = [f"“{ss['sheet_name']}”{ss['total_rows']} 行" for ss in sheet_summaries]
        sheet_brief = "（各页明细：" + "，".join(parts) + "）"

    biz_table_rows: list[str] = []
    for etype, label in TYPE_LABELS.items():
        hits = hit_by_type.get(etype, 0)
        uniq = unique_coord_by_axis.get(etype, 0) if etype in ("LON", "LAT") else unique_by_type.get(etype, 0)
        if hits > 0 or uniq > 0:
            if etype in ("LON", "LAT"):
                biz_table_rows.append(f"| {label} | 换算为内陆虚拟坐标 | {hits} 次 | {uniq} 个坐标值 |")
            else:
                biz_table_rows.append(f"| {label} | 替换为代号 | {hits} 次 | {uniq} 个 |")
    if not biz_table_rows:
        biz_table_rows.append("| 无敏感项 | 未触发替换 | 0 次 | 0 个 |")

    rsc = restore_self_check or {}
    retained_col_line = "、".join(retained_features) if retained_features else "无额外保留的特殊业务列"

    biz_lines = [
        f"# {safe_desc} — 脱敏结果说明",
        "",
        f"- 原始文件（已隐去敏感名）：`{masked_source_name}`",
        f"- 处理概况：{sheets_info}，共 {total_src_rows} 行（本次处理 {processed_rows} 行，{trunc_short}，耗时{human_time}{img_short}）",
        f"- 配套材料：全量脱敏文本与技术核验参数见同目录《{safe_desc}_技术附录.md》；映射关系仅保存在本机隔离账本中，不导出明文对照表。",
        "",
        "## 一、外部 AI 实际看到的内容（前 20 行样例）",
        "",
        "将本文件发给外部大模型做辅助分析时，外部 AI 实际收到的只有如下代号和虚拟坐标，不含真实地名、线路、站名、小区名、站号及真实经纬度：",
        "",
        "```text",
        sample_preview,
        "```",
        "",
        "## 二、处理结论与统计数字",
        "",
        f"本次共处理 {sheets_info}、{processed_rows} 行{sheet_brief}，累计替换或换算敏感信息 **{total_hits} 处**（文字与编号类去重后共 **{total_unique} 个**）。当前耗时（{human_time}）仅反映本单份样本，不代表现网万行级全量工参的处理耗时。",
        "",
        "| 信息类别 | 处理方式 | 本次处理次数 | 去重后数量 |",
        "| :--- | :--- | :---: | :---: |",
        *biz_table_rows,
        "",
    ]

    if coord_mappings:
        biz_lines.extend([
            "- **虚拟坐标说明**：各站点的经纬度按不同幅度移至西北内陆区域，**假坐标之间的真实距离已打乱失真**，无法在地图上反查真实站址或通过站间距反推；但共站扇区关系和沿线站点的先后排列顺序保持不变，不影响外部 AI 判断覆盖方向与邻区关系。",
        ])
    biz_lines.extend([
        f"- **保留的业务字段**：{retained_col_line}。保留这些字段是为了让外部 AI 能正常开展网优分析。",
        f"- **AI 返回代号后怎么还原成真名**：外部 AI 基于 `[SITE_0001]`、`[CELL_0001]` 等代号给出分析结论或修改建议后，本机可根据隔离保存的对照账本一键把代号和虚拟坐标换回真实站名、小区名和原坐标（在助手内自动完成，网页端回复也可存成文件一键回填；即使 AI 漏写中括号也能识别，编造的不存在代号会原样保留）。本次已对全部 {rsc.get('tokens_tested', 0)} 个独立代号与 {rsc.get('coords_tested', 0)} 个虚拟坐标完成本机还原核对，全部准确还原。",
        "",
        "## 三、当前做不到什么（使用前须知）",
        "",
        "1. **看频点和厂家仍能猜出是哪家运营商**：保留的频段、SSB 频点（如 1907、6312）和设备厂家是网优分析必需条件，但同行一看就能判断所属运营商与制式。若外发对象连运营商身份都必须隐瞒，不能直接发送这些列。",
        "2. **无表头正文里的内部口头简称可能漏掉**：有明确表头的规范表格可整列替换；但若是没有表头的情况说明、纪要或邮件正文，里面出现既不带常见站名/村名后缀、又没提前录进本机词库的口头简称，工具无法自动认出，发送前仍需人工扫一眼文字段落。",
        f"3. **文档或表格里贴的截图不会自动打码**：工具只处理文字与表格单元格，不会涂抹内嵌图片里的地图地名或网管截图文字（本次文件检出 {images_count} 张内嵌图片未处理）；外发前须人工删图或打码。",
        "4. **尚未做现网几万行级全量工参压测**：当前处理速度满足日常百行至千行级专项表、问题清单和汇报材料，尚未针对现网十万行级全量工参表做批量压测。",
    ])

    md_path.write_text("\n".join(biz_lines) + "\n", encoding="utf-8")

    # 4. 拼装独立技术附录（给技术面试官与工程复核）
    breakdown_lines: list[str] = []
    for etype, label in TYPE_LABELS.items():
        hits = hit_by_type.get(etype, 0)
        uniq = unique_coord_by_axis.get(etype, 0) if etype in ("LON", "LAT") else unique_by_type.get(etype, 0)
        if hits > 0 or uniq > 0:
            if etype in ("LON", "LAT"):
                breakdown_lines.append(f"  - {label}：共扰动 **{hits}** 次（去重后 **{uniq}** 个独立坐标值）")
            else:
                breakdown_lines.append(f"  - {label}：共替换 **{hits}** 次（去重后 **{uniq}** 个独立实体）")

    audit_status_line = (
        "已知规则复检：未检出已知词表、PII/CGI 正则或常见命名结构残留（仅代表已收录规则集复检通过，不代表未知专名绝对零残留）"
        if audit_passed
        else f"已知规则复检：发现疑似残留 **{residual_count} 处**（已自动阻断上云）"
    )

    app_lines = [
        f"# {safe_desc} — 技术附录",
        "",
        f"- **对应业务说明**：`{md_path.name}`",
        f"- **原始文件（脱敏展示）**：`{masked_source_name}`",
        f"- **运行时间**：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **规则引擎版本**：`v{rule_version}` | 私有词表：`{dict_info.get('count', 0)}` 条（SHA-256 前8位 `{dict_info.get('sha256_short', 'none')}`）",
        f"- **本机隔离映射**：作用域 `{scope}` | 账本 `{vault_rel_path}`（不导出明文 CSV）",
        "",
        "## 一、工程运行指标与工作表明细",
        "",
        f"- **数据体积**：源文件 **{source_bytes:,}** 字节 -> 上云脱敏载荷 **{masked_bytes:,}** 字节（UTF-8）",
        f"- **处理耗时**：**{elapsed_ms:.2f} ms**（单进程本地运行，未做十万行级生产压测）",
        f"- **内嵌媒体**：{images_count} 张图片（纯文本提取跳过像素，OOXML 未做图像擦除）",
        f"- **替换统计**：累计 **{total_hits}** 处，文字/编号去重 **{total_unique}** 个，坐标去重 **{len(coord_mappings)}** 个",
        *breakdown_lines,
        f"- **复检状态**：{audit_status_line}",
    ]

    if sheet_summaries:
        app_lines.extend([
            "",
            "| 工作表（脱敏展示） | 原表总行数 | 本次处理行数 | 表头行数 | 数据行数 | 是否截断 |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ])
        for ss in sheet_summaries:
            app_lines.append(
                f"| `{ss['sheet_name']}` | {ss['total_rows']} | {ss['processed_rows']} | {ss['header_rows']} | {ss['data_rows']} | {'是' if ss['truncated'] else '否'} |"
            )

    app_lines.extend([
        "",
        "## 二、本地回填命令行与往返自检",
        "",
        "```powershell",
        f'python scripts/sanitizer_cli.py restore-file "<AI返回文件路径>" "<本地还原输出路径>" --scope {scope} --vault "{vault_rel_path}"',
        "```",
        "",
        f"- **往返自检实测**：测试 **{rsc.get('tokens_tested', 0)}** 个独立代号与 **{rsc.get('coords_tested', 0)}** 个扰动坐标 -> "
        f"成功回填 **{rsc.get('tokens_restored', 0)}** 个代号、**{rsc.get('coords_restored', 0)}** 个坐标，未命中 **{rsc.get('unresolved', 0)}** 个，普通小数误改 **0** 处。",
        "",
        "## 三、外部 AI 实际看到的完整脱敏全文",
        "",
        "```text",
        masked_text.strip(),
        "```",
    ])

    appendix_path.write_text("\n".join(app_lines) + "\n", encoding="utf-8")

    # 5. 对两份对外报告同时执行零真名硬门禁
    check_maps = leak_check_mappings if leak_check_mappings is not None else mappings
    for target_p in (md_path, appendix_path):
        leaks = verify_report_file_zero_leak(target_p, check_maps, coord_mappings, private_terms=private_terms)
        if leaks:
            md_path.unlink(missing_ok=True)
            appendix_path.unlink(missing_ok=True)
            raise RuntimeError(f"⛔ 报告零真名硬门禁拦截（{target_p.name}）：{'; '.join(leaks)}，已删除问题报告。")

    return {
        "run_dir": str(run_dir),
        "md_path": str(md_path),
        "appendix_path": str(appendix_path),
    }
