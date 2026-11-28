#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
telecom-ai-sanitizer 统一编排接口与 CLI 入口。
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from audit_gate import verify_repository
from office_processor import (
    ReadMaskedResult,
    read_docx_masked,
    read_text_masked,
    read_xlsx_masked,
    transform_docx_file,
    transform_xlsx_file,
)
from recognizer import RULE_ENGINE_VERSION, TelecomRecognizer, compute_dict_fingerprint
from result_reporter import write_run_results
from vault import MappingVault


DEFAULT_DICT_PATH = PROJECT_ROOT / ".private_sensitive_words.txt"
DEFAULT_VAULT_PATH = PROJECT_ROOT / ".runs" / "default_vault.db"
DEFAULT_RESULTS_ROOT = PROJECT_ROOT / "results"


def read_for_llm(
    file_path: Path | str,
    *,
    task_desc: str | None = None,
    vault_path: Path = DEFAULT_VAULT_PATH,
    scope: str = "default",
    dict_path: Path = DEFAULT_DICT_PATH,
    results_root: Path = DEFAULT_RESULTS_ROOT,
    max_rows: int = 0,
    sheet_name: str | None = None,
) -> dict[str, object]:
    """读取业务文件，执行四道防线脱敏、二次安检与回填自检，并落盘零真名 .md 报告。"""
    path = Path(file_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"文件不存在: {path}")

    t0 = time.perf_counter()
    rec = TelecomRecognizer(dict_path)
    dict_info = compute_dict_fingerprint(dict_path)

    with MappingVault(vault_path, scope=scope) as vault:
        with vault.batch():
            ext = path.suffix.lower()
            if ext == ".docx":
                res: ReadMaskedResult = read_docx_masked(path, vault, rec)
            elif ext == ".xlsx":
                res = read_xlsx_masked(path, vault, rec, sheet_name=sheet_name, max_rows=max_rows)
            else:
                res = read_text_masked(path, vault, rec)

            mappings = [
                {
                    "token": m.token,
                    "entity_type": m.entity_type,
                    "original": m.original_text,
                    "source_layer": m.source_layer,
                    "hit_count": m.hit_count,
                }
                for m in vault.list_mappings()
            ]
            coord_mappings = [
                {
                    "axis": cm.axis,
                    "orig_str": cm.orig_str,
                    "shifted_str": cm.shifted_str,
                    "hit_count": cm.hit_count,
                }
                for cm in vault.list_coord_mappings()
            ]

            # 先对正文映射做完计数，再脱敏展示用文件名，避免文件名命中拉高正文 hit_count
            masked_source_name, _ = rec.mask_text(path.name, vault, shift_inline_lon=False)
            raw_desc = (task_desc or f"{path.stem}_脱敏读取").strip()
            masked_desc, _ = rec.mask_text(raw_desc, vault, shift_inline_lon=False)
            leak_check_mappings = [
                {"token": m.token, "original": m.original_text}
                for m in vault.list_mappings()
            ]

        # 执行当次全量代号与坐标的本地往返还原自检（外加一个普通小数防误改对照）
        sample_probe_lines = [m["token"] for m in mappings] + [cm["shifted_str"] for cm in coord_mappings]
        probe_text = "\n".join(sample_probe_lines) + "\n对照小数:28.471000"
        restore_stats = vault.restore_text_with_stats(probe_text)
        restore_self_check = {
            "tokens_tested": len(mappings),
            "coords_tested": len(coord_mappings),
            "tokens_restored": restore_stats.bracket_tokens_replaced,
            "coords_restored": restore_stats.coords_replaced,
            "unresolved": len(restore_stats.unresolved_tokens),
            "control_decimal_intact": ("28.471000" in restore_stats.restored_text),
        }

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    try:
        vault_rel_path = str(Path(vault_path).resolve().relative_to(PROJECT_ROOT))
    except ValueError:
        vault_rel_path = str(vault_path)

    scope_stats = {
        "sheets_desc": f"{res.sheets_count} 个工作表" if res.file_type == "xlsx" else "1 份文档",
        "total_source_rows": res.total_source_rows,
        "processed_rows": res.processed_rows,
        "truncated": res.truncated,
        "source_bytes": res.source_bytes,
        "masked_bytes": res.masked_bytes,
        "embedded_images_count": res.embedded_images_count,
        "sheet_summaries": res.sheet_summaries,
        "retained_features": res.retained_features,
    }
    report_files = write_run_results(
        masked_source_name=masked_source_name,
        task_desc=masked_desc,
        masked_text=res.masked_text,
        events=res.events,
        mappings=mappings,
        coord_mappings=coord_mappings,
        audit_passed=res.audit.passed,
        residual_count=len(res.audit.findings),
        results_root=results_root,
        scope=scope,
        vault_rel_path=vault_rel_path,
        rule_version=RULE_ENGINE_VERSION,
        dict_info=dict_info,
        elapsed_ms=elapsed_ms,
        scope_stats=scope_stats,
        restore_self_check=restore_self_check,
        private_terms=list(rec.static_dict.keys()),
        leak_check_mappings=leak_check_mappings,
    )

    if not res.audit.passed:
        sample_errs = "; ".join(f"{f.rule}:{f.matched}" for f in res.audit.findings[:5])
        raise RuntimeError(
            f"⛔ 二次反向安检拦截：发现 {len(res.audit.findings)} 处疑似残留 [{sample_errs}]，"
            f"已硬阻断上云！详情见：{report_files['md_path']}"
        )

    type_counts = Counter(ev.entity_type for ev in res.events)
    receipt = (
        f"🛡️ [脱敏复检通过] 替换基站/小区 {type_counts.get('SITE', 0) + type_counts.get('CELL', 0)} 处 | "
        f"地名 {type_counts.get('LOC', 0)} 处 | 线路/编号 {type_counts.get('LINE', 0) + type_counts.get('GNB', 0) + type_counts.get('CGI', 0) + type_counts.get('TICKET', 0)} 处 | "
        f"人员/联系 {type_counts.get('PERSON', 0) + type_counts.get('PHONE', 0) + type_counts.get('EMAIL', 0)} 处 | "
        f"坐标扰动 {type_counts.get('LON', 0) + type_counts.get('LAT', 0)} 处 | 已知规则残留: 0 处 | "
        f"📄 报告: {report_files['md_path']}"
    )

    return {
        "receipt": receipt,
        "masked_text": res.masked_text,
        "run_dir": report_files["run_dir"],
        "md_path": report_files["md_path"],
        "appendix_path": report_files["appendix_path"],
        "events_count": len(res.events),
        "unique_entities": len(mappings),
        "unique_coords": len(coord_mappings),
        "elapsed_ms": round(elapsed_ms, 2),
        "audit_passed": True,
    }


def restore_and_finalize(
    source_path: Path | str,
    output_path: Path | str,
    *,
    vault_path: Path = DEFAULT_VAULT_PATH,
    scope: str = "default",
    dict_path: Path = DEFAULT_DICT_PATH,
    author: str | None = None,
    text_payload: str | None = None,
) -> dict[str, object]:
    """将脱敏号牌与假坐标精准还原为真实名称写入目标副本，并清理 OOXML 自动化元数据。"""
    src = Path(source_path).resolve()
    out = Path(output_path).resolve()
    rec = TelecomRecognizer(dict_path)

    with MappingVault(vault_path, scope=scope) as vault:
        if text_payload is not None:
            stats = vault.restore_text_with_stats(text_payload)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(stats.restored_text, encoding="utf-8")
            return {
                "source": str(src),
                "output": str(out),
                "mode": "text_restore",
                "restored_chars": len(stats.restored_text),
                "bracket_tokens_replaced": stats.bracket_tokens_replaced,
                "bare_tokens_replaced": stats.bare_tokens_replaced,
                "coords_replaced": stats.coords_replaced,
                "unresolved_tokens": stats.unresolved_tokens,
            }

        ext = src.suffix.lower()
        if ext == ".docx":
            return transform_docx_file(src, out, vault, rec, mode="restore", author=author)
        if ext == ".xlsx":
            return transform_xlsx_file(src, out, vault, rec, mode="restore", author=author)

        raw = src.read_text(encoding="utf-8", errors="replace")
        stats = vault.restore_text_with_stats(raw)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(stats.restored_text, encoding="utf-8")
        return {
            "source": str(src),
            "output": str(out),
            "mode": "restore",
            "restored_chars": len(stats.restored_text),
            "bracket_tokens_replaced": stats.bracket_tokens_replaced,
            "bare_tokens_replaced": stats.bare_tokens_replaced,
            "coords_replaced": stats.coords_replaced,
            "unresolved_tokens": stats.unresolved_tokens,
        }


def mask_file(
    source_path: Path | str,
    output_path: Path | str,
    *,
    vault_path: Path = DEFAULT_VAULT_PATH,
    scope: str = "default",
    dict_path: Path = DEFAULT_DICT_PATH,
    author: str | None = None,
) -> dict[str, object]:
    """生成保留原有排版/公式/图片的独立脱敏文件副本。"""
    src = Path(source_path).resolve()
    out = Path(output_path).resolve()
    rec = TelecomRecognizer(dict_path)
    with MappingVault(vault_path, scope=scope) as vault:
        ext = src.suffix.lower()
        if ext == ".docx":
            return transform_docx_file(src, out, vault, rec, mode="mask", author=author)
        if ext == ".xlsx":
            return transform_xlsx_file(src, out, vault, rec, mode="mask", author=author)
        raw = src.read_text(encoding="utf-8", errors="replace")
        masked, evs = rec.mask_text(raw, vault)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(masked, encoding="utf-8")
        return {"source": str(src), "output": str(out), "mode": "mask", "events_count": len(evs)}


def main() -> int:
    parser = argparse.ArgumentParser(description="telecom-ai-sanitizer CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_read = sub.add_parser("read-masked")
    p_read.add_argument("path")
    p_read.add_argument("--task-desc", default="")
    p_read.add_argument("--scope", default="default")
    p_read.add_argument("--vault", default=str(DEFAULT_VAULT_PATH))
    p_read.add_argument("--max-rows", type=int, default=0)

    p_mask = sub.add_parser("mask-file")
    p_mask.add_argument("source")
    p_mask.add_argument("output")
    p_mask.add_argument("--scope", default="default")
    p_mask.add_argument("--vault", default=str(DEFAULT_VAULT_PATH))
    p_mask.add_argument("--author", default="")

    p_rest = sub.add_parser("restore-file")
    p_rest.add_argument("source")
    p_rest.add_argument("output")
    p_rest.add_argument("--scope", default="default")
    p_rest.add_argument("--vault", default=str(DEFAULT_VAULT_PATH))
    p_rest.add_argument("--author", default="")

    p_audit = sub.add_parser("audit-repo")
    p_audit.add_argument("--root", default=str(PROJECT_ROOT))

    args = parser.parse_args()
    if args.cmd == "read-masked":
        res = read_for_llm(
            args.path,
            task_desc=(args.task_desc or None),
            vault_path=Path(args.vault),
            scope=args.scope,
            max_rows=args.max_rows,
        )
        print(res["receipt"])
        print(f"elapsed_ms={res['elapsed_ms']} | unique_entities={res['unique_entities']} | unique_coords={res['unique_coords']}")
        return 0
    if args.cmd == "mask-file":
        res = mask_file(
            args.source,
            args.output,
            vault_path=Path(args.vault),
            scope=args.scope,
            author=(args.author or None),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "restore-file":
        res = restore_and_finalize(
            args.source,
            args.output,
            vault_path=Path(args.vault),
            scope=args.scope,
            author=(args.author or None),
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "audit-repo":
        code, v = verify_repository(Path(args.root))
        print(json.dumps({"passed": code == 0, "violations": v}, ensure_ascii=False, indent=2))
        return code
    return 1


if __name__ == "__main__":
    sys.exit(main())
