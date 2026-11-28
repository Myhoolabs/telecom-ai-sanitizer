#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
总编排入口：依次调用两套两万行级源表过筛实战任务包构建脚本，并在落盘后执行统一校验：
1. results/01_每周现网工参生成/
   - 01_脱敏审阅报告.md
   - 02_发给外部AI的脱敏任务包.md
2. results/02_高速场景竞对测试分析/
   - 01_脱敏审阅报告.md
   - 02_发给外部AI的脱敏任务包.md
"""

from __future__ import annotations

from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from audit_gate import verify_repository
from build_pack01_engparam import build_pack01
from build_pack02_highway import main as build_pack02

RESULTS_ROOT = PROJECT_ROOT / "results"
EXPECTED_PACKS = (
    "01_每周现网工参生成",
    "02_高速场景竞对测试分析",
)
EXPECTED_FILES = {
    "01_每周现网工参生成": (
        "01_脱敏审阅报告.md",
        "02_发给外部AI的脱敏任务包.md",
        "03_现网工参成品_脱敏版.xlsx",
    ),
    "02_高速场景竞对测试分析": (
        "01_脱敏审阅报告.md",
        "02_发给外部AI的脱敏任务包.md",
        "03_高速场景测试报告_脱敏版.docx",
    ),
}


def main() -> int:
    RESULTS_ROOT.mkdir(parents=True, exist_ok=True)

    print("[1/2] 运行任务一：每周现网工参生成（build_pack01_engparam）...")
    pack1_summary = build_pack01()
    print(
        f"  -> 完成：规则版本 v{pack1_summary['rule_engine_version']} | "
        f"全量网管 {pack1_summary['total_nms_rows']:,} 行 | "
        f"耗时 {pack1_summary['elapsed_sec']:.2f}s | "
        f"未还原 {pack1_summary['restore_check']['unresolved_tokens']} 处"
    )

    print("[2/2] 运行任务二：高速场景竞对测试分析（build_pack02_highway）...")
    build_pack02()

    # 校验 results/ 目录结构与零泄露门禁
    subdirs = sorted(p.name for p in RESULTS_ROOT.iterdir() if p.is_dir())
    assert subdirs == list(EXPECTED_PACKS), f"results/ 子目录异常: {subdirs}"

    for pack_dir_name in EXPECTED_PACKS:
        pack_dir = RESULTS_ROOT / pack_dir_name
        files = sorted(p.name for p in pack_dir.iterdir() if p.is_file())
        expected = sorted(EXPECTED_FILES[pack_dir_name])
        assert files == expected, f"{pack_dir_name}/ 文件异常: {files}"
        for fname in EXPECTED_FILES[pack_dir_name]:
            fpath = pack_dir / fname
            if fname.endswith(".md"):
                line_count = len(fpath.read_text(encoding="utf-8").splitlines())
                print(f"OK: {fpath.relative_to(PROJECT_ROOT)} ({line_count} lines)")
            else:
                size_bytes = fpath.stat().st_size
                assert size_bytes > 0, f"{fpath} 文件为空"
                print(f"OK: {fpath.relative_to(PROJECT_ROOT)} ({size_bytes:,} bytes)")

    exit_code, issues = verify_repository(PROJECT_ROOT)
    assert exit_code == 0 and not issues, f"仓库零泄露门禁未通过: {issues}"
    print("OK: 仓库发布前零泄露门禁通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
