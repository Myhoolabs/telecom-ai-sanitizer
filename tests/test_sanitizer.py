#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
telecom-ai-sanitizer 核心单元测试套件（全部使用合成脱敏样例，不含任何真实业务敏感词）。
"""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

from docx import Document
import openpyxl

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = PROJECT_ROOT / "scripts"
MCP_SCRIPTS_DIR = Path.home() / ".gemini" / "config" / "plugins" / "telecom-sanitizer" / "scripts"

for p in (str(SCRIPTS_DIR), str(MCP_SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from audit_gate import verify_masked_payload, verify_office_archive_zero_leak
from office_processor import read_docx_masked, read_xlsx_masked
from recognizer import RULE_ENGINE_VERSION, TelecomRecognizer
from result_reporter import TYPE_LABELS, write_run_results
import sanitizer_cli
import sanitizer_mcp
from vault import MappingVault


def _haversine(lon1: float, lat1: float, lon2: float, lat2: float) -> float:
    r = 6371000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


class TestTelecomSanitizer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp = Path(self.tmp_dir.name)
        self.dict_file = self.tmp / "dict.txt"
        self.dict_file.write_text(
            "LOC:示例市\nLOC:示例县\nSITE:示例高铁北站\nPERSON:张某某\n",
            encoding="utf-8",
        )
        self.vault_db = self.tmp / "vault.db"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_01_header_autolearn_and_cross_column_consistency(self) -> None:
        """防漏网测试 1：未知新站名/新人名从表头列自动学习并在备注自由文本列联动拦截。"""
        xlsx_path = self.tmp / "sample.xlsx"
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "问题清单"
        ws.append(["区县", "基站名称", "督导联系人", "经度", "纬度", "备注说明"])
        ws.append(["示例县", "未知新建示范站-H5H", "赵新员", 111.4442, 27.5839, "请赵新员核查未知新建示范站-H5H告警"])
        ws.append(["示例县", "未知新建示范站-H5H", "赵新员", 111.5120, 27.6105, "联系13800000000或user@example.com"])
        wb.save(xlsx_path)

        rec = TelecomRecognizer(self.dict_file)
        with MappingVault(self.vault_db, scope="t1") as vault:
            res = read_xlsx_masked(xlsx_path, vault, rec)

        self.assertTrue(res.audit.passed, f"二次安检应通过，实际残留: {res.audit.findings}")
        self.assertNotIn("未知新建示范站-H5H", res.masked_text)
        self.assertNotIn("赵新员", res.masked_text)
        self.assertNotIn("示例县", res.masked_text)
        self.assertNotIn("13800000000", res.masked_text)
        self.assertNotIn("111.4442", res.masked_text)
        self.assertGreaterEqual(res.masked_text.count("[SITE_0001]"), 2)

    def test_02_structural_detection_and_zero_generic_false_positive(self) -> None:
        """防漏网测试 2：结构化拦截通信命名/聚落，且绝不误伤农村高铁、城区高铁、纯宏站、含室分。"""
        rec = TelecomRecognizer(self.dict_file)
        text = (
            "在示例市境内，CBN-南山风电示范站-H5R 与 东坡屋场 附近导致闪断，请联系督导：王小二。"
            "另外：农村高铁沿线2公里、城区高铁沿线500米、纯宏站、含室分、5G7.1期宏站均属通用业务术语。"
        )
        with MappingVault(self.vault_db, scope="t2") as vault:
            masked, _ = rec.mask_text(text, vault)
            audit = verify_masked_payload(masked, rec)
        self.assertTrue(audit.passed, f"残留: {audit.findings}")
        self.assertNotIn("CBN-南山风电示范站-H5R", masked)
        self.assertNotIn("东坡屋场", masked)
        self.assertNotIn("王小二", masked)
        for generic_phrase in ("农村高铁", "城区高铁", "纯宏站", "含室分", "5G7.1期宏站"):
            self.assertIn(generic_phrase, masked)

    def test_03_fail_closed_audit_gate_blocks_residual(self) -> None:
        """防漏网测试 3：二次复检拦截残留手机号、无表头 CGI 与真实经纬度。"""
        rec = TelecomRecognizer(self.dict_file)
        dirty_payload = (
            "合法号牌 [SITE_0001]，但漏了手机号 " + "139" + "12345678、"
            "CGI 460-00-2552083-21 和真实经度 111.4442。"
        )
        audit = verify_masked_payload(dirty_payload, rec)
        self.assertFalse(audit.passed)
        rules = {f.rule for f in audit.findings}
        self.assertIn("RESIDUAL_PHONE", rules)
        self.assertIn("RESIDUAL_CGI", rules)
        self.assertIn("RESIDUAL_REAL_LON", rules)

    def test_04_non_uniform_order_preserving_coord_warp_and_timestamp_safety(self) -> None:
        """坐标非均匀保序扰动（内陆框、真实距离已失真、单调不反转）+ 时间戳/小数零误伤。"""
        pts = [(110.85, 26.62), (111.20, 27.10), (111.95, 27.58)]
        with MappingVault(self.vault_db, scope="t4") as vault:
            warped = [vault.shift_coord(lon, lat) for lon, lat in pts]
            # 1. 落在内陆虚拟区域，偏移量互不相同
            for slon, slat in warped:
                self.assertTrue(100.0 <= slon <= 107.0, f"经度应落在内陆框: {slon}")
                self.assertTrue(35.5 <= slat <= 40.5, f"纬度应落在内陆框: {slat}")
            lon_deltas = [round(warped[i][0] - pts[i][0], 5) for i in range(3)]
            lat_deltas = [round(warped[i][1] - pts[i][1], 5) for i in range(3)]
            self.assertEqual(len(set(lon_deltas)), 3)
            self.assertEqual(len(set(lat_deltas)), 3)
            # 2. 真实距离已失真，但严格单调保序
            d_orig = _haversine(*pts[0], *pts[2])
            d_warp = _haversine(*warped[0], *warped[2])
            self.assertGreater(abs(d_orig - d_warp), 1000.0)
            self.assertLess(warped[0][0], warped[1][0])
            self.assertLess(warped[1][0], warped[2][0])
            self.assertLess(warped[0][1], warped[1][1])
            self.assertLess(warped[1][1], warped[2][1])
            # 3. 精确还原
            for orig, w in zip(pts, warped):
                self.assertEqual(vault.unshift_coord(*w), orig)

            # 4. 时间戳秒数与普通业务小数不被误伤，也不被误还原
            rec = TelecomRecognizer(self.dict_file)
            biz_txt = "时间 2026-11-18 15:40:28.471000，时延 31.7400 ms，测试坐标 111.2015, 27.1025。"
            masked_biz, _ = rec.mask_text(biz_txt, vault)
            self.assertIn("2026-11-18 15:40:28.471000", masked_biz)
            self.assertIn("31.7400", masked_biz)
            self.assertNotIn("111.2015", masked_biz)
            restored_biz = vault.restore_text(masked_biz)
            self.assertIn("2026-11-18 15:40:28.471000", restored_biz)
            self.assertIn("31.7400", restored_biz)
            self.assertIn("111.2015", restored_biz)

    def test_05_docx_roundtrip_media_integrity_and_metadata_cleanup(self) -> None:
        """DOCX 原位脱敏 -> 还原后图片哈希 100% 不变、文字 100% 还原、作者署名去痕通过。"""
        from PIL import Image

        img_path = self.tmp / "plot.png"
        Image.new("RGB", (40, 30), color=(20, 120, 200)).save(img_path)

        src_docx = self.tmp / "report.docx"
        doc = Document()
        doc.core_properties.author = "python-docx"
        doc.core_properties.keywords = "generated by python-docx"
        doc.add_paragraph("示例市示例高铁北站覆盖测试：联系人张某某，坐标 111.4442, 27.5839。")
        doc.add_picture(str(img_path))
        doc.save(src_docx)

        with zipfile.ZipFile(src_docx) as z:
            orig_media_hashes = {
                n: hashlib.sha256(z.read(n)).hexdigest()
                for n in z.namelist()
                if n.startswith("word/media/")
            }

        masked_docx = self.tmp / "report.masked.docx"
        restored_docx = self.tmp / "report.restored.docx"

        sanitizer_cli.mask_file(src_docx, masked_docx, vault_path=self.vault_db, scope="t5", dict_path=self.dict_file, author="测试作者")
        sanitizer_cli.restore_and_finalize(masked_docx, restored_docx, vault_path=self.vault_db, scope="t5", dict_path=self.dict_file, author="测试作者")

        rec = TelecomRecognizer(self.dict_file)
        with MappingVault(self.vault_db, scope="t5") as v:
            masked_read = read_docx_masked(masked_docx, v, rec)
        self.assertEqual(masked_read.embedded_images_count, 1)
        self.assertNotIn("示例高铁北站", masked_read.raw_preview)
        self.assertNotIn("张某某", masked_read.raw_preview)

        doc_restored = Document(restored_docx)
        full_text = "\n".join(p.text for p in doc_restored.paragraphs)
        self.assertIn("示例市示例高铁北站覆盖测试：联系人张某某，坐标 111.4442, 27.5839。", full_text)
        self.assertEqual(doc_restored.core_properties.author, "测试作者")
        self.assertEqual(doc_restored.core_properties.keywords, "")

        with zipfile.ZipFile(restored_docx) as z:
            restored_media_hashes = {
                n: hashlib.sha256(z.read(n)).hexdigest()
                for n in z.namelist()
                if n.startswith("word/media/")
            }
        self.assertEqual(orig_media_hashes, restored_media_hashes)

    def test_06_xlsx_roundtrip_and_bare_token_restore(self) -> None:
        """XLSX 脱敏还原保留公式 + 漏括号裸代号容错还原与幻觉代号保留。"""
        src_xlsx = self.tmp / "grid.xlsx"
        wb = openpyxl.Workbook()
        ws = wb.active
        ws.title = "Data"
        ws.append(["站点名称", "经度", "纬度", "计数"])
        ws.append(["示例高铁北站", 111.4442, 27.5839, 10])
        ws.append(["合计", None, None, "=SUM(D2:D2)"])
        wb.properties.creator = "openpyxl"
        wb.save(src_xlsx)

        masked_xlsx = self.tmp / "grid.masked.xlsx"
        restored_xlsx = self.tmp / "grid.restored.xlsx"
        sanitizer_cli.mask_file(src_xlsx, masked_xlsx, vault_path=self.vault_db, scope="t6", dict_path=self.dict_file, author="测试作者")
        sanitizer_cli.restore_and_finalize(masked_xlsx, restored_xlsx, vault_path=self.vault_db, scope="t6", dict_path=self.dict_file, author="测试作者")

        wb_r = openpyxl.load_workbook(restored_xlsx, data_only=False)
        self.assertEqual(wb_r["Data"]["A2"].value, "示例高铁北站")
        self.assertEqual(float(wb_r["Data"]["B2"].value), 111.4442)
        self.assertEqual(wb_r["Data"]["D3"].value, "=SUM(D2:D2)")
        wb_r.close()

        with MappingVault(self.vault_db, scope="t6") as v:
            stats = v.restore_text_with_stats("请核查 SITE_0001 与 [SITE_9999] 的告警。")
            self.assertEqual(stats.bare_tokens_replaced, 1)
            self.assertEqual(stats.unresolved_tokens, ["[SITE_9999]"])
            self.assertIn("示例高铁北站", stats.restored_text)
            self.assertIn("[SITE_9999]", stats.restored_text)

    def test_07_zero_leak_report_isolation_and_mcp_protocol(self) -> None:
        """业务报告与技术附录拆分、无明文 CSV 输出、顺序(样例->结论->边界)及 MCP 协议测试。"""
        results_dir = self.tmp / "results"
        sample_lines = "\n".join(f"| [SITE_{i:04d}] | [LOC_0001] |" for i in range(1, 30))
        out_info = write_run_results(
            masked_source_name="[LOC_0001]_示例测试.xlsx",
            task_desc="[LOC_0001]_示例测试脱敏",
            masked_text=sample_lines,
            events=[],
            mappings=[
                {"token": "[LOC_0001]", "entity_type": "LOC", "original": "示例市", "source_layer": "L3_PRIVATE_DICT", "hit_count": 29},
                {"token": "[SITE_0001]", "entity_type": "SITE", "original": "示例高铁北站", "source_layer": "L3_PRIVATE_DICT", "hit_count": 1},
            ],
            coord_mappings=[],
            audit_passed=True,
            residual_count=0,
            results_root=results_dir,
            scope="t7",
            vault_rel_path=".runs/t7.db",
            rule_version="0.2.0",
            dict_info={"count": 4, "sha256_short": "abcd1234"},
            elapsed_ms=12.5,
        )
        run_files = sorted(f.name for f in Path(out_info["run_dir"]).iterdir())
        self.assertEqual(len(run_files), 2)
        self.assertTrue(any(n.endswith("_脱敏结果.md") for n in run_files))
        self.assertTrue(any(n.endswith("_技术附录.md") for n in run_files))
        self.assertEqual(list(results_dir.rglob("*.csv")), [])

        md_content = Path(out_info["md_path"]).read_text(encoding="utf-8")
        app_content = Path(out_info["appendix_path"]).read_text(encoding="utf-8")

        idx_s1 = md_content.index("## 一、外部 AI 实际看到的内容")
        idx_s2 = md_content.index("## 二、处理结论与统计数字")
        idx_s3 = md_content.index("## 三、当前做不到什么")
        self.assertLess(idx_s1, idx_s2)
        self.assertLess(idx_s2, idx_s3)
        self.assertLess(md_content[:idx_s1].count("\n"), 12)
        for tech_term in ("v0.2.0", "SHA-256", "vault", "UTF-8", "12.50 ms"):
            self.assertNotIn(tech_term, md_content)
        self.assertNotIn("示例市", md_content)
        self.assertNotIn("示例高铁北站", md_content)

        self.assertIn("v0.2.0", app_content)
        self.assertIn("restore-file", app_content)
        self.assertIn("[SITE_0029]", app_content)
        self.assertNotIn("示例市", app_content)
        self.assertNotIn("示例高铁北站", app_content)

        init_resp = sanitizer_mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "telecom-sanitizer-mcp")
        list_resp = sanitizer_mcp.handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(tool_names, {"sanitize_read_for_llm", "sanitize_restore_and_finalize", "sanitize_mask_file", "sanitize_audit_leak"})

    def test_08_carrier_rf_vendor_ip_plate_highway_and_roundtrip(self) -> None:
        """v0.3.0 专项：运营商同义归一、频段/频点/厂家、IP/车牌、高速互通脱敏及 100% 还原。"""
        self.assertEqual(RULE_ENGINE_VERSION, "0.3.0")
        for key in ("CARRIER", "BAND", "FREQ", "VENDOR", "IP", "PLATE", "TAC"):
            self.assertIn(key, TYPE_LABELS)

        rec = TelecomRecognizer(self.dict_file)
        # 1. 表头识别覆盖验证
        self.assertEqual(rec.classify_header("小区运营商"), "CARRIER")
        self.assertEqual(rec.classify_header("移动网络码"), "CARRIER")
        self.assertEqual(rec.classify_header("跟踪区域码"), "TAC")
        self.assertEqual(rec.classify_header("规划5GTAC"), "TAC")
        self.assertEqual(rec.classify_header("对应4GTAC"), "TAC")
        self.assertEqual(rec.classify_header("SSB频域位置"), "FREQ")
        self.assertEqual(rec.classify_header("DlEarfcn"), "FREQ")
        self.assertEqual(rec.classify_header("BAND"), "BAND")
        self.assertEqual(rec.classify_header("设备商"), "VENDOR")
        self.assertEqual(rec.classify_header("本端第一个IP地址"), "IP")
        self.assertEqual(rec.classify_header("场景ID"), "TICKET")
        self.assertEqual(rec.classify_header("使用地市"), "LOC")
        self.assertEqual(rec.classify_header("源站点标识"), "SITE")
        self.assertEqual(rec.classify_header("NAME"), "SITE")

        # 2. 正文识别：CARRIER 同义归一 + 通用词零误伤 + BAND/FREQ/VENDOR/IP/PLATE/高速互通
        sample_ip = "192.168." + "10.25"
        sample_plate = "京" + "A99887"
        text = (
            "中国移动与移动SA_、移动LTE_、移动-5G、| 移动 |及PLMN 460-00同属一家；"
            "中国联通、联通与460-01，中国电信、电信与460-11，中国广电、广电与460-15及电联对比。"
            "通用词保留：移动性、移动管理实体、移动国家码、移动网络码、移动端、移动台、联通性、电信级、广电总局、高速公路、超高速、高低速、互联互通、v0.2.0。"
            "射频：700M、700MHz、2.6G、3.5GHz、N28、n78、FDD1800、TDD-D、NR2.6G，频点=504990，SSB=152650，厂家华为、中兴、爱立信。"
            f"高速与站点：G55示例高速、S71示例高速公路、示例东至示例西互通段、示例北互通、CBN-示例风电-H5W、示例站-HNH、示例站-D590012、示例站-NL-FSMF01，IP={sample_ip}，车牌{sample_plate}。"
        )
        with MappingVault(self.vault_db, scope="t8") as vault:
            masked, _ = rec.mask_text(text, vault)
            audit = verify_masked_payload(masked, rec)
            self.assertTrue(audit.passed, f"二次安检应通过，实际残留: {audit.findings}")

            # 全简称与 PLMN 归一到同一个 CARRIER 代号
            cm_tok = vault.get_or_create_token("中国移动", "CARRIER", "TEST")
            cu_tok = vault.get_or_create_token("中国联通", "CARRIER", "TEST")
            ct_tok = vault.get_or_create_token("中国电信", "CARRIER", "TEST")
            cb_tok = vault.get_or_create_token("中国广电", "CARRIER", "TEST")
            self.assertGreaterEqual(masked.count(cm_tok), 6)
            self.assertGreaterEqual(masked.count(cu_tok), 3)
            self.assertGreaterEqual(masked.count(ct_tok), 3)
            self.assertGreaterEqual(masked.count(cb_tok), 3)

            # 敏感词零残留
            for leaked in (
                "中国移动", "中国联通", "中国电信", "中国广电", "电联", "460-00", "460-01", "460-11", "460-15",
                "700M", "2.6G", "3.5GHz", "N28", "n78", "FDD1800", "TDD-D", "NR2.6G",
                "504990", "152650", "华为", "中兴", "爱立信", "CBN-", "G55示例高速", "S71示例高速公路",
                "示例东至示例西互通段", "示例北互通", "示例站-H5W", "示例站-HNH", "D590012", "NL-FSMF01",
                sample_ip, sample_plate,
            ):
                self.assertNotIn(leaked, masked)

            # 通用技术词与版本号 100% 保留
            for safe_word in (
                "移动性", "移动管理实体", "移动国家码", "移动网络码", "移动端", "移动台",
                "联通性", "电信级", "广电总局", "高速公路", "超高速", "高低速", "互联互通", "v0.2.0",
            ):
                self.assertIn(safe_word, masked)

            # 3. Vault 100% 还原（简称还原为规范全称）
            restored = vault.restore_text(masked)
            for expected in ("中国移动", "中国联通", "中国电信", "中国广电", "700M", "504990", "华为", sample_ip, sample_plate, "G55示例高速", "示例东至示例西互通段"):
                self.assertIn(expected, restored)

            # 3.5 BAND 大小写归一（mask_text 与 mask_column_value 均将 n41/N41 归一到同一代号）
            b1_tok, _ = rec.mask_column_value("n41", "BAND", vault)
            b2_tok, _ = rec.mask_column_value("N41", "BAND", vault)
            self.assertEqual(b1_tok, b2_tok)
            b_txt_masked, _ = rec.mask_text("工作频段 n41 与 N41 对比", vault)
            self.assertEqual(b_txt_masked.count(str(b1_tok)), 2)
            self.assertEqual(vault.restore_text(b_txt_masked), "工作频段 N41 与 N41 对比")

        # 4. 二次安检门阻断残留运营商/频段/IP/车牌
        dirty = f"残留 [SITE_0001] 700M 华为 {sample_ip} {sample_plate} 移动SA_"
        dirty_audit = verify_masked_payload(dirty, rec)
        self.assertFalse(dirty_audit.passed)
        dirty_rules = {f.rule for f in dirty_audit.findings}
        self.assertIn("RESIDUAL_STRUCT_BAND", dirty_rules)
        self.assertIn("RESIDUAL_STRUCT_VENDOR", dirty_rules)
        self.assertIn("RESIDUAL_STRUCT_CARRIER", dirty_rules)
        self.assertIn("RESIDUAL_IP", dirty_rules)
        self.assertIn("RESIDUAL_PLATE", dirty_rules)

    def test_09_highway_boundary_numeric_autolearn_and_office_archive_gate(self) -> None:
        """v0.3.0 边界加固：高速介词/带空格路线号、纯数字不入自学习词典、DOCX标题脱敏与深层XML零泄露门禁。"""
        rec = TelecomRecognizer(self.dict_file)
        with MappingVault(self.vault_db, scope="t9") as vault:
            # 1. 纯数字表头列（如 小区标识=14、物理小区标识=66）不污染业务指标 147.02 / 66.95
            v1, _ = rec.mask_column_value("14", "CGI", vault)
            v2, _ = rec.mask_column_value("66", "CGI", vault)
            self.assertTrue(str(v1).startswith("[CGI_"))
            self.assertTrue(str(v2).startswith("[CGI_"))

            txt = "S75 示例高速、10 日在示例高速及在示例高速实测下载速率 147.02 Mbps，上传 66.95 Mbps。"
            masked, _ = rec.mask_text(txt, vault)
            self.assertIn("10 日在[LINE_", masked)
            self.assertIn("在[LINE_", masked)
            self.assertIn("147.02", masked)
            self.assertIn("66.95", masked)
            self.assertNotIn("示例高速", masked)

            # 2. DOCX 标题脱敏 + Myhoo 署名 + verify_office_archive_zero_leak 放行与拦截
            src_docx = self.tmp / "title_case.docx"
            doc = Document()
            doc.core_properties.title = "示例市-S75 示例高速-场景测试报告"
            doc.core_properties.author = "python-docx"
            doc.add_paragraph("在示例高速实测 147.02 Mbps。")
            doc.save(src_docx)

            masked_docx = self.tmp / "title_case_脱敏版.docx"
            sanitizer_cli.mask_file(
                src_docx,
                masked_docx,
                vault_path=self.vault_db,
                scope="t9",
                dict_path=self.dict_file,
                author="Myhoo",
            )
            leaks_ok = verify_office_archive_zero_leak(masked_docx, rec, expected_author="Myhoo")
            self.assertEqual(leaks_ok, [], f"脱敏成品应通过门禁，实际: {leaks_ok}")

            doc_m = Document(masked_docx)
            self.assertEqual(doc_m.core_properties.author, "Myhoo")
            self.assertNotIn("示例市", doc_m.core_properties.title)
            self.assertNotIn("示例高速", doc_m.core_properties.title)

            # 脏 DOCX 应被 verify_office_archive_zero_leak 拦截
            dirty_docx = self.tmp / "dirty.docx"
            doc_dirty = Document()
            doc_dirty.core_properties.author = "python-docx"
            doc_dirty.add_paragraph("残留示例市与示例高铁北站")
            doc_dirty.save(dirty_docx)
            leaks_dirty = verify_office_archive_zero_leak(dirty_docx, rec, expected_author="Myhoo")
            self.assertTrue(len(leaks_dirty) >= 2, f"脏 DOCX 应被拦截: {leaks_dirty}")


if __name__ == "__main__":
    unittest.main()
