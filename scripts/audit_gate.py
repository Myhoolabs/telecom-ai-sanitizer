#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
上云前二次反向独立安检门（Fail-Closed）与开源发布前零泄露扫描。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import sys

from recognizer import (
    GENERIC_STRUCT_NOISE_RE,
    INLINE_COORD_PAIR_PATTERN,
    INLINE_LABELED_LAT_PATTERN,
    INLINE_LABELED_LON_PATTERN,
    NON_SENSITIVE_GENERIC_WORDS,
    PII_PATTERNS,
    STRUCTURAL_PATTERNS,
    TelecomRecognizer,
)
from vault import TOKEN_PATTERN


UNMASKED_LON_CELL_RE = re.compile(r"(?<![:\d.-])(10[89]\.\d{3,8}|11[0-4]\.\d{3,8})(?![:\d.])")


@dataclass(frozen=True)
class AuditFinding:
    rule: str
    matched: str
    context: str


@dataclass(frozen=True)
class PayloadAuditResult:
    passed: bool
    findings: list[AuditFinding]


def verify_masked_payload(
    masked_text: str,
    recognizer: TelecomRecognizer,
) -> PayloadAuditResult:
    """
    第 4 道防线（Fail-Closed 二次反向复检）：
    剔除合法生成的 [TYPE_0001] 占位符后，检查脱敏载荷中是否仍残留已知规则命中的敏感实体或未扰动真实经纬度。
    只要发现 >= 1 处残留，立刻阻断上云。
    """
    if not masked_text:
        return PayloadAuditResult(True, [])

    stripped = TOKEN_PATTERN.sub(" __SAFE_TOKEN__ ", masked_text)
    findings: list[AuditFinding] = []

    # 1. 反向检查标准 PII、无表头 CGI 与平台单号正则
    for pat, etype, _ in PII_PATTERNS:
        for m in pat.finditer(stripped):
            grp_idx = 1 if m.lastindex else 0
            s, e = m.start(grp_idx), m.end(grp_idx)
            matched = m.group(grp_idx)
            if matched:
                findings.append(AuditFinding(f"RESIDUAL_{etype}", matched, _snippet(stripped, s, e)))

    # 2. 反向检查是否残留私有词典与会话自学习词（单次正则扫描）
    dict_pat = recognizer.get_dict_pattern()
    if dict_pat is not None:
        merged = {**recognizer.static_dict, **recognizer.session_learned}
        for m in dict_pat.finditer(stripped):
            term = m.group(0)
            etype = merged.get(term, "LOC")
            findings.append(AuditFinding(f"RESIDUAL_DICT_{etype}", term, _snippet(stripped, m.start(), m.end())))

    # 3. 反向检查是否残留通信命名、运营商、射频频段/频点、设备厂家、高速/互通特征
    for pat, etype, _ in STRUCTURAL_PATTERNS:
        for m in pat.finditer(stripped):
            grp_idx = 1 if m.lastindex else 0
            s, e = m.start(grp_idx), m.end(grp_idx)
            matched = m.group(grp_idx)
            if not matched or matched in NON_SENSITIVE_GENERIC_WORDS or len(matched) < 2:
                continue
            if etype in ("SITE", "LINE") and GENERIC_STRUCT_NOISE_RE.search(matched):
                continue
            findings.append(AuditFinding(f"RESIDUAL_STRUCT_{etype}", matched, _snippet(stripped, s, e)))

    # 4. 反向检查是否残留未扰动的真实经纬度（成对、带标签或未处理经度列）
    for m in INLINE_COORD_PAIR_PATTERN.finditer(stripped):
        findings.append(AuditFinding("RESIDUAL_REAL_COORD_PAIR", f"{m.group(1)},{m.group(3)}", _snippet(stripped, m.start(), m.end())))
    for m in INLINE_LABELED_LON_PATTERN.finditer(stripped):
        findings.append(AuditFinding("RESIDUAL_REAL_LON", m.group(2), _snippet(stripped, m.start(2), m.end(2))))
    for m in INLINE_LABELED_LAT_PATTERN.finditer(stripped):
        findings.append(AuditFinding("RESIDUAL_REAL_LAT", m.group(2), _snippet(stripped, m.start(2), m.end(2))))
    for m in UNMASKED_LON_CELL_RE.finditer(stripped):
        findings.append(AuditFinding("RESIDUAL_REAL_LON", m.group(1), _snippet(stripped, m.start(1), m.end(1))))

    return PayloadAuditResult(passed=(len(findings) == 0), findings=findings)


def _snippet(text: str, start: int, end: int, radius: int = 16) -> str:
    s = max(0, start - radius)
    e = min(len(text), end + radius)
    return text[s:e].replace("\n", " ")


# --- 开源发布前 Git 仓库零泄露扫描 ---

FORBIDDEN_FILE_PATTERNS = [
    re.compile(r"^\.private_sensitive_words\.txt$", re.IGNORECASE),
    re.compile(r"^config\.local\.json$", re.IGNORECASE),
    re.compile(r"^\.env.*$", re.IGNORECASE),
    re.compile(r".*\.vault\.db.*$", re.IGNORECASE),
    re.compile(r".*\.eml$", re.IGNORECASE),
    re.compile(r".*\.xlsx?$", re.IGNORECASE),
    re.compile(r".*\.docx$", re.IGNORECASE),
]

ALLOWED_TEST_EXCEPTIONS = {
    "13800000000",
    "user@example.com",
    "test@example.com",
    "460-00-2552083-21",
}

ALLOWED_RESULTS_OFFICE_RE = re.compile(r"^results/.+?_脱敏版\.(?:xlsx|docx)$")
OFFICE_AUTO_TRACE_RE = re.compile(r"openpyxl|python-docx|generated|antigravity|codex|hermes", re.IGNORECASE)


def verify_office_archive_zero_leak(
    office_path: Path,
    recognizer: TelecomRecognizer,
    mappings: list[dict[str, str]] | None = None,
    coord_mappings: list[dict[str, str]] | None = None,
    expected_author: str | None = None,
) -> list[str]:
    """解压核查 .xlsx/.docx 内全部 XML 文本、原始映射残留与作者/自动化元数据。"""
    import zipfile
    from lxml import etree as E

    findings: list[str] = []
    if not office_path.is_file():
        return [f"文件不存在: {office_path}"]

    text_originals = [
        str(m.get("original", "")).strip()
        for m in (mappings or [])
        if len(str(m.get("original", "")).strip()) >= 2 and not str(m.get("original", "")).strip().isdigit()
    ]
    coord_originals = [
        str(cm.get("orig_str", "")).strip()
        for cm in (coord_mappings or [])
        if "." in str(cm.get("orig_str", "")) and len(str(cm.get("orig_str", "")).split(".", 1)[1]) >= 3
    ]

    with zipfile.ZipFile(office_path, "r") as z:
        for name in z.namelist():
            if not name.lower().endswith(".xml"):
                continue
            try:
                root = E.fromstring(z.read(name))
            except Exception as exc:
                findings.append(f"{name}: XML 解析失败 ({exc})")
                continue

            xml_text = "\n".join(t.strip() for t in root.itertext() if t and t.strip())
            if not xml_text:
                continue

            if name in ("docProps/core.xml", "docProps/app.xml"):
                if OFFICE_AUTO_TRACE_RE.search(xml_text):
                    findings.append(f"{name}: 存在自动化工具标识残留")
                if name == "docProps/core.xml" and expected_author:
                    dc = "{http://purl.org/dc/elements/1.1/}"
                    cp = "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}"
                    creator = root.findtext(dc + "creator") or ""
                    last_mod = root.findtext(cp + "lastModifiedBy") or ""
                    if creator != expected_author or last_mod != expected_author:
                        findings.append(f"{name}: 作者署名不符 (creator={creator!r}, lastModifiedBy={last_mod!r})")

            audit = verify_masked_payload(xml_text, recognizer)
            for f in audit.findings:
                if f.matched in ALLOWED_TEST_EXCEPTIONS:
                    continue
                findings.append(f"{name}: {f.rule} ({f.matched[:24]})")

            for orig in text_originals:
                if orig in xml_text:
                    findings.append(f"{name}: 映射原词残留")
                    break
            for c_orig in coord_originals:
                if c_orig in xml_text:
                    findings.append(f"{name}: 真实坐标残留 ({c_orig})")
                    break

    return findings


def verify_repository(repo_root: Path) -> tuple[int, dict[str, list[str]]]:
    """扫描 Git 暂存/已追踪文件与未忽略的未追踪文件，确保 0 敏感信息残留。"""
    files: list[tuple[str, str | None]] = []
    res_index = subprocess.run(["git", "ls-files", "-z"], cwd=repo_root, capture_output=True)
    if res_index.returncode == 0 and res_index.stdout:
        for raw in res_index.stdout.split(b"\x00"):
            if not raw:
                continue
            name = raw.decode("utf-8")
            show = subprocess.run(["git", "show", f":{name}"], cwd=repo_root, capture_output=True)
            content = show.stdout.decode("utf-8", errors="ignore") if show.returncode == 0 else None
            files.append((name, content))

    res_others = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=repo_root,
        capture_output=True,
    )
    if res_others.returncode == 0 and res_others.stdout:
        for raw in res_others.stdout.split(b"\x00"):
            if not raw:
                continue
            name = raw.decode("utf-8")
            p = repo_root / name
            if p.is_file():
                try:
                    files.append((name, p.read_text(encoding="utf-8", errors="ignore")))
                except Exception:
                    files.append((name, None))

    rec = TelecomRecognizer(repo_root / ".private_sensitive_words.txt")
    violations: dict[str, list[str]] = {}
    for rel_path, content in files:
        errs: list[str] = []
        norm_rel = rel_path.replace("\\", "/")
        fname = Path(rel_path).name
        if ALLOWED_RESULTS_OFFICE_RE.match(norm_rel):
            errs.extend(verify_office_archive_zero_leak(repo_root / rel_path, rec, expected_author="Myhoo"))
        elif any(p.match(fname) or p.match(rel_path) for p in FORBIDDEN_FILE_PATTERNS):
            errs.append(f"禁止提交的文件类型: {rel_path}")
        elif content is not None:
            for line_no, line in enumerate(content.splitlines(), 1):
                if "audit_gate.py" in rel_path or "recognizer.py" in rel_path:
                    if "re.compile" in line:
                        continue
                for pat, etype, _ in PII_PATTERNS:
                    for m in pat.finditer(line):
                        grp_idx = 1 if m.lastindex else 0
                        val = m.group(grp_idx)
                        if val in ALLOWED_TEST_EXCEPTIONS:
                            continue
                        errs.append(f"第 {line_no} 行命中 [{etype}]: {val[:40]}")
                for term in rec.static_dict:
                    if term in line:
                        errs.append(f"第 {line_no} 行命中私有词典词: {term}")
        if errs:
            violations[rel_path] = errs

    return (1 if violations else 0), violations


if __name__ == "__main__":
    root = Path(__file__).resolve().parent.parent
    code, v = verify_repository(root)
    if code != 0:
        print("仓库发布前安检失败：")
        for f, msgs in v.items():
            print(f"  {f}:")
            for msg in msgs:
                print(f"    - {msg}")
        sys.exit(1)
    print("仓库发布前零泄露安检通过（0 敏感信息残留）。")
