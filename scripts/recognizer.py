#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
四道防漏网敏感信息识别器：
防线 1：表头整列接管 + 会话级动态自学习（Column-Aware + Auto-Learn）
防线 2：通信专有命名与聚落结构特征捕捉（Structural Recognizer）
防线 3：本地私有词典最长优先匹配（Dictionary Longest-Match）
防线 4：标准 PII、无表头 CGI、平台单号与语境化经纬度正则（Regex）
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from vault import MappingVault, TOKEN_PATTERN


RULE_ENGINE_VERSION = "0.3.0"


CARRIER_SYNONYMS: dict[str, str] = {
    "移动": "中国移动",
    "中国移动": "中国移动",
    "460-00": "中国移动",
    "460-02": "中国移动",
    "460-04": "中国移动",
    "460-07": "中国移动",
    "460-08": "中国移动",
    "联通": "中国联通",
    "中国联通": "中国联通",
    "460-01": "中国联通",
    "460-06": "中国联通",
    "460-09": "中国联通",
    "电信": "中国电信",
    "中国电信": "中国电信",
    "460-03": "中国电信",
    "460-05": "中国电信",
    "460-11": "中国电信",
    "广电": "中国广电",
    "中国广电": "中国广电",
    "460-15": "中国广电",
    "电联": "中国电信/中国联通",
}


@dataclass(frozen=True)
class RecognizerResult:
    entity_type: str
    start: int
    end: int
    score: float
    text: str
    source_layer: str


@dataclass(frozen=True)
class MaskEvent:
    original: str
    token: str
    entity_type: str
    source_layer: str


# 表头语义分类规则（防线 1）
HEADER_TYPE_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"站名|基站名|站点名|网元名|物理站|逻辑站|功能名称|位置名称|用户标签|^NAME$|源站点标识|最近站点标识"), "SITE"),
    (re.compile(r"小区名|CELLNAME|CELL_NAME", re.IGNORECASE), "CELL"),
    (re.compile(r"^分区$|省份|城市|地市|区县|县市|乡镇|行政村|归属区域|具体地址|详细地址|使用地市|使用区县|小区区县|场景名称"), "LOC"),
    (re.compile(r"^线路$|高铁线|铁路线|干线名称"), "LINE"),
    (re.compile(r"gNodeB标识|eNodeB标识|gNodeB\s*ID|eNodeB\s*ID|基站标识|基站ID|网元ID|站号", re.IGNORECASE), "GNB"),
    (re.compile(r"CGI|ECI|ECGI|NCGI|(?<!物理)(?<!本地)(?<!NR)(?<!&)小区标识|小区ID", re.IGNORECASE), "CGI"),
    (re.compile(r"跟踪区域码|\bTAC\b|规划5GTAC|对应4GTAC", re.IGNORECASE), "TAC"),
    (re.compile(r"问题路段ID|路段ID|工单号|工单编号|投诉单号|场景ID", re.IGNORECASE), "TICKET"),
    (re.compile(r"运营商|小区运营商|移动网络码"), "CARRIER"),
    (re.compile(r"频带|频段|\bBAND\b", re.IGNORECASE), "BAND"),
    (re.compile(r"频点|EARFCN|ARFCN|SSB频域位置|DlEarfcn|UlEarfcn", re.IGNORECASE), "FREQ"),
    (re.compile(r"厂家|厂商|设备商|VENDOR", re.IGNORECASE), "VENDOR"),
    (re.compile(r"IP地址|IPv4|本端第一个IP地址|^ip$", re.IGNORECASE), "IP"),
    (re.compile(r"联系人|负责人|督导|提交人|处理人|业主|经理|姓名"), "PERSON"),
    (re.compile(r"经度|LONGITUDE|\bLON\b", re.IGNORECASE), "LON"),
    (re.compile(r"纬度|LATITUDE|\bLAT\b", re.IGNORECASE), "LAT"),
    (re.compile(r"手机号|联系电话|电话|MOBILE|PHONE", re.IGNORECASE), "PHONE"),
    (re.compile(r"邮箱|EMAIL|MAIL", re.IGNORECASE), "EMAIL"),
]

# 防线 2：通信命名、干线、运营商/射频与通用聚落结构特征
STRUCTURAL_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"CBN-[^\s,，。；;、()（）\[\]\"'<>]+"), "SITE", 0.95),
    (re.compile(r"[\u4e00-\u9fa5A-Za-z0-9_]+-(?:H5[HRWX]|HNH|HFH)[^\s,，。；;、()（）\[\]\"'<>]*"), "SITE", 0.95),
    (re.compile(r"[\u4e00-\u9fa5A-Za-z0-9_-]*(?:D5900\d+|NL-FSMF\d+)[^\s,，。；;、()（）\[\]\"'<>]*"), "CELL", 0.95),
    (re.compile(r"(?<![在至往到与和或从对向由为是含及于])[\u4e00-\u9fa5]{2,6}(?:高铁(?:北|南|东|西)?站|北站东|北站|西站|南站|东站)"), "SITE", 0.90),
    (re.compile(r"(?<![在至往到与和或从对向由为是含及于纯])[\u4e00-\u9fa5]{2,8}(?:宏站|室分)"), "SITE", 0.85),
    (re.compile(r"(?:[GS]\d{1,4}\s*[\u4e00-\u9fa5]{1,6}高速(?:公路)?|(?<![超高低中全特])(?:(?![在至往到与和或从对向由为是含及于日条各该此沿着本某])[\u4e00-\u9fa5]){2,6}高速(?:公路)?)"), "LINE", 0.90),
    (re.compile(r"(?<![在至往到与和或从对向由为是含及于])[\u4e00-\u9fa5]{2,6}(?:客运专线|客专)"), "LINE", 0.88),
    (re.compile(r"(?<![在至往到与和或从对向由为是含及于])[\u4e00-\u9fa5]{2,5}至[\u4e00-\u9fa5]{2,5}互通(?:段)?"), "LOC", 0.88),
    (re.compile(r"(?<![在至往到与和或从对向由为是含及于互联全各该])[\u4e00-\u9fa5]{2,5}互通(?:段)?"), "LOC", 0.86),
    (re.compile(r"(?<![含及于在至往到与和或从对向由为是农全行政自然中心各])[\u4e00-\u9fa5]{2,4}(?:村|屋场|院子)(?:[一二三四五六七八九十\d]+组)?"), "LOC", 0.85),
    (re.compile(r"(?:主送|抄送|联系人|负责人|督导|收件人|发件人|汇报给)[：:]+[\s]*([\u4e00-\u9fa5]{2,3})"), "PERSON", 0.88),
    (re.compile(r"中国(?:移动|联通|电信|广电)"), "CARRIER", 0.95),
    (re.compile(r"(?<![中国可不上下左右前后水平垂直快速慢速位置终端])移动(?!性|管理|国家码|网络码|端|台|电话|通信|互联|平均|速度|方向|距离|轨迹|状态)"), "CARRIER", 0.90),
    (re.compile(r"(?<![中国全不])联通(?!性|状态)"), "CARRIER", 0.90),
    (re.compile(r"(?<![中国])电信(?!级|诈骗)"), "CARRIER", 0.90),
    (re.compile(r"(?<![中国])广电(?!总局|局|办)"), "CARRIER", 0.90),
    (re.compile(r"(?<![光])电联(?![系盟])"), "CARRIER", 0.88),
    (re.compile(r"(?<!\d)460-(?:00|01|02|03|04|05|06|07|08|09|11|15)(?![\d-])"), "CARRIER", 0.92),
    (re.compile(r"华为|中兴|爱立信|诺基亚|大唐|中信科"), "VENDOR", 0.95),
    (re.compile(r"(?:NR)?(?:700|800|850|900|1800|1900|2100|2300|2600)\s*M(?:Hz)?(?![A-Za-z0-9])", re.IGNORECASE), "BAND", 0.93),
    (re.compile(r"(?:NR)?(?:1\.8|2\.1|2\.3|2\.6|3\.5|4\.9)\s*G(?:Hz)?(?![A-Za-z0-9])", re.IGNORECASE), "BAND", 0.93),
    (re.compile(r"FDD\s*(?:700|800|850|900|1800|2100)(?:\s*M(?:Hz)?)?(?![A-Za-z0-9])", re.IGNORECASE), "BAND", 0.93),
    (re.compile(r"TDD-[ADEF](?![A-Za-z0-9])", re.IGNORECASE), "BAND", 0.93),
    (re.compile(r"(?<![A-Za-z0-9])(?:NR\s*)?[Nn](?:1|3|5|8|28|41|77|78|79)(?![A-Za-z0-9])"), "BAND", 0.92),
    (re.compile(r"(?:频点|SSB频域位置|SSB|EARFCN|ARFCN|DlEarfcn|UlEarfcn)\s*[=:：]\s*(\d{3,6})", re.IGNORECASE), "FREQ", 0.93),
]

# 防线 4：标准 PII、无表头 CGI、平台单号、IP、车牌与私有路径正则
PII_PATTERNS: list[tuple[re.Pattern[str], str, float]] = [
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "PHONE", 0.99),
    (re.compile(r"(?i)\b[A-Za-z0-9._%+-]+@(?!example\.com\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "EMAIL", 0.99),
    (re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"), "ID", 0.99),
    (re.compile(r"(?<!\d)460-\d{2}-\d{4,10}-\d{1,5}(?!\d)"), "CGI", 0.99),
    (re.compile(r"(?<![vV\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])"), "IP", 0.98),
    (re.compile(r"[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼][A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,6}(?![A-Za-z0-9])"), "PLATE", 0.97),
    (re.compile(r"(?:(?:问题)?路段\s*ID|工单(?:号|编号|ID)|告警流水号|投诉单号|场景\s*ID)\s*[=:：]\s*([A-Za-z0-9_-]{8,24})", re.IGNORECASE), "TICKET", 0.95),
    (re.compile(r"[A-Za-z]:\\(?:Users|00_Project|无线网络工程交付与验收管控|高铁专网优化与专项支撑|01_Knowledge)[^\s\"'<>|]*"), "PATH", 0.95),
]

# 正文内联经纬度：仅在成对出现或带明确标签时匹配，避免误伤时间戳秒数与 KPI 小数
INLINE_COORD_PAIR_PATTERN = re.compile(
    r"(?<![:\d.-])(10[89]\.\d{3,8}|11[0-4]\.\d{3,8})(\s*[,，/、;\s]\s*)(2[4-9]\.\d{3,8})(?![:\d.])"
)
INLINE_LABELED_LON_PATTERN = re.compile(
    r"((?:经度|lon(?:gitude)?)\s*[=:：]?\s*)(10[89]\.\d{3,8}|11[0-4]\.\d{3,8})(?![:\d.])",
    re.IGNORECASE,
)
INLINE_LABELED_LAT_PATTERN = re.compile(
    r"((?:纬度|lat(?:itude)?)\s*[=:：]?\s*)(2[4-9]\.\d{3,8})(?![:\d.])",
    re.IGNORECASE,
)

# 业务通用修饰词排除集（严禁被结构规则当成敏感站名/地名/线路）
NON_SENSITIVE_GENERIC_WORDS = {
    "农村", "全村", "行政村", "自然村", "中心村", "各村", "城区", "市城区", "县城", "乡镇",
    "农村高铁", "城区高铁", "高铁沿线", "高速铁路", "客运专线",
    "高速公路", "超高速", "高低速", "中高速", "全高速", "特高速", "互通", "互通段", "互联互通",
    "是否室分", "是否宏站", "纯宏站", "含室分", "室分", "宏站",
    "室外宏站", "室内室分", "传统宏站", "新建宏站", "存量宏站", "扩容宏站",
    "无", "暂无", "未知", "待核查", "正常", "通过", "未通过", "是", "否", "已完成",
}

GENERIC_STRUCT_NOISE_RE = re.compile(
    r"(?:农村|城区|县城|乡镇|公网|专网|沿线|纯宏站|含室分|是否|室外|室内|传统|新建|存量|扩容|期宏站|期室分|覆盖|邻区|车站|高铁站|火车站|北站|南站|东站|西站|重要|高速铁路|超高速|高低速)"
)


def compute_dict_fingerprint(dict_path: Path | None) -> dict[str, object]:
    """返回私有词表条数与短哈希指纹（不含任何明文词条）。"""
    if dict_path is None or not dict_path.is_file():
        return {"count": 0, "sha256_short": "none"}
    raw = dict_path.read_bytes()
    terms = load_private_dictionary(dict_path)
    return {
        "count": len(terms),
        "sha256_short": hashlib.sha256(raw).hexdigest()[:8],
    }


def load_private_dictionary(dict_path: Path | None = None) -> dict[str, str]:
    """加载本地私有词典（TYPE:TERM 格式）。"""
    mapping: dict[str, str] = {}
    if dict_path is None or not dict_path.is_file():
        return mapping
    for raw in dict_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            etype, term = line.split(":", 1)
            etype = etype.strip().upper()
            term = term.strip()
        else:
            etype, term = "LOC", line
        if len(term) >= 2 and term not in NON_SENSITIVE_GENERIC_WORDS:
            mapping[term] = etype
    return mapping


class TelecomRecognizer:
    """通信与办公场景四层敏感实体识别器。"""

    def __init__(self, private_dict_path: Path | None = None) -> None:
        self.private_dict_path = private_dict_path
        self.static_dict: dict[str, str] = load_private_dictionary(private_dict_path)
        self.session_learned: dict[str, str] = {}
        self._compiled_dict_pattern: re.Pattern[str] | None = None
        self._dict_dirty: bool = True

    def _ensure_dict_pattern(self) -> re.Pattern[str] | None:
        if not self._dict_dirty:
            return self._compiled_dict_pattern
        merged = {**self.static_dict, **self.session_learned}
        if not merged:
            self._compiled_dict_pattern = None
        else:
            terms = sorted(merged.keys(), key=len, reverse=True)
            escaped = [re.escape(t) for t in terms if len(t) >= 2]
            self._compiled_dict_pattern = re.compile("|".join(escaped)) if escaped else None
        self._dict_dirty = False
        return self._compiled_dict_pattern

    def get_dict_pattern(self) -> re.Pattern[str] | None:
        return self._ensure_dict_pattern()

    def learn_term(self, term: str, entity_type: str) -> None:
        """动态自学习新出现的站点/小区/人员名称（懒编译以保证大表吞吐）。"""
        clean = str(term).strip()
        if len(clean) < 2 or clean in NON_SENSITIVE_GENERIC_WORDS:
            return
        if re.fullmatch(r"[-+]?\d+(?:\.\d+)?", clean):
            return
        if TOKEN_PATTERN.fullmatch(clean):
            return
        if clean not in self.static_dict and clean not in self.session_learned:
            self.session_learned[clean] = entity_type.upper()
            self._dict_dirty = True

    def classify_header(self, header_name: str) -> str | None:
        h = str(header_name or "").strip()
        if not h:
            return None
        for pat, etype in HEADER_TYPE_RULES:
            if pat.search(h):
                return etype
        return None

    def analyze(self, text: str) -> list[RecognizerResult]:
        """对纯文本执行防线 2/3/4 扫描并返回非重叠识别结果列表。"""
        if not text:
            return []

        protected_spans: list[tuple[int, int]] = [
            (m.start(), m.end()) for m in TOKEN_PATTERN.finditer(text)
        ]

        def _overlaps_protected(s: int, e: int) -> bool:
            return any(not (e <= ps or s >= pe) for ps, pe in protected_spans)

        candidates: list[RecognizerResult] = []

        # 防线 4：标准 PII、无表头 CGI 与平台单号（优先级最高）
        for pat, etype, score in PII_PATTERNS:
            for m in pat.finditer(text):
                grp_idx = 1 if m.lastindex else 0
                s, e = m.start(grp_idx), m.end(grp_idx)
                matched = m.group(grp_idx)
                if matched and not _overlaps_protected(s, e):
                    candidates.append(
                        RecognizerResult(etype, s, e, score, matched, "L4_PII_REGEX")
                    )

        # 防线 3：私有词典 + 会话自学习词典
        dict_pat = self._ensure_dict_pattern()
        if dict_pat is not None:
            merged = {**self.static_dict, **self.session_learned}
            for m in dict_pat.finditer(text):
                if not _overlaps_protected(m.start(), m.end()):
                    matched = m.group(0)
                    etype = merged.get(matched, "LOC")
                    layer = "L1_AUTO_LEARNED" if matched in self.session_learned else "L3_PRIVATE_DICT"
                    candidates.append(
                        RecognizerResult(etype, m.start(), m.end(), 0.92, matched, layer)
                    )

        # 防线 2：通信与聚落结构特征
        for pat, etype, score in STRUCTURAL_PATTERNS:
            for m in pat.finditer(text):
                grp_idx = 1 if m.lastindex else 0
                s, e = m.start(grp_idx), m.end(grp_idx)
                matched = m.group(grp_idx)
                if matched in NON_SENSITIVE_GENERIC_WORDS or len(matched) < 2:
                    continue
                if etype in ("SITE", "LINE") and GENERIC_STRUCT_NOISE_RE.search(matched):
                    continue
                if not _overlaps_protected(s, e):
                    candidates.append(
                        RecognizerResult(etype, s, e, score, matched, "L2_STRUCTURAL")
                    )

        # 冲突消解：起始位置靠前优先、同起点更长优先、同长度高分优先
        candidates.sort(key=lambda r: (r.start, -(r.end - r.start), -r.score))
        resolved: list[RecognizerResult] = []
        last_end = -1
        for item in candidates:
            if item.start >= last_end:
                resolved.append(item)
                last_end = item.end
        return resolved

    def _canonicalize_entity(self, text: str, entity_type: str) -> str:
        """同义归一：将运营商全简称/PLMN 映射到同一标准原词键，BAND 统一大写。"""
        if entity_type == "CARRIER":
            return CARRIER_SYNONYMS.get(text, text)
        if entity_type == "BAND":
            return text.upper()
        return text

    def mask_text(
        self,
        text: str,
        vault: MappingVault,
        shift_inline_lon: bool = True,
    ) -> tuple[str, list[MaskEvent]]:
        """对纯文本执行识别、号牌替换及语境化内联经纬度扰动。"""
        if not text:
            return text, []

        events: list[MaskEvent] = []
        results = self.analyze(text)
        if results:
            parts: list[str] = []
            cursor = 0
            for res in results:
                parts.append(text[cursor:res.start])
                canon = self._canonicalize_entity(res.text, res.entity_type)
                tok = vault.get_or_create_token(canon, res.entity_type, res.source_layer)
                parts.append(tok)
                events.append(MaskEvent(res.text, tok, res.entity_type, res.source_layer))
                cursor = res.end
            parts.append(text[cursor:])
            masked = "".join(parts)
        else:
            masked = text

        if shift_inline_lon:
            def _shift_pair(m: re.Match[str]) -> str:
                lon_str, sep, lat_str = m.group(1), m.group(2), m.group(3)
                slon = vault.shift_lon(float(lon_str), orig_str=lon_str)
                slat = vault.shift_lat(float(lat_str), orig_str=lat_str)
                slon_s = f"{slon:.6f}".rstrip("0").rstrip(".")
                slat_s = f"{slat:.6f}".rstrip("0").rstrip(".")
                events.append(MaskEvent(lon_str, slon_s, "LON", "L4_COORD_SHIFT"))
                events.append(MaskEvent(lat_str, slat_s, "LAT", "L4_COORD_SHIFT"))
                return f"{slon_s}{sep}{slat_s}"

            def _shift_labeled_lon(m: re.Match[str]) -> str:
                prefix, lon_str = m.group(1), m.group(2)
                slon = vault.shift_lon(float(lon_str), orig_str=lon_str)
                slon_s = f"{slon:.6f}".rstrip("0").rstrip(".")
                events.append(MaskEvent(lon_str, slon_s, "LON", "L4_COORD_SHIFT"))
                return f"{prefix}{slon_s}"

            def _shift_labeled_lat(m: re.Match[str]) -> str:
                prefix, lat_str = m.group(1), m.group(2)
                slat = vault.shift_lat(float(lat_str), orig_str=lat_str)
                slat_s = f"{slat:.6f}".rstrip("0").rstrip(".")
                events.append(MaskEvent(lat_str, slat_s, "LAT", "L4_COORD_SHIFT"))
                return f"{prefix}{slat_s}"

            masked = INLINE_COORD_PAIR_PATTERN.sub(_shift_pair, masked)
            masked = INLINE_LABELED_LON_PATTERN.sub(_shift_labeled_lon, masked)
            masked = INLINE_LABELED_LAT_PATTERN.sub(_shift_labeled_lat, masked)

        return masked, events

    def mask_column_value(
        self,
        value: object,
        col_type: str,
        vault: MappingVault,
    ) -> tuple[object, list[MaskEvent]]:
        """防线 1：针对命中敏感表头的表格单元格执行整格强制接管与自学习。"""
        if value is None:
            return None, []
        if col_type == "LON":
            raw_s = str(value).strip()
            try:
                num = float(raw_s)
                shifted = vault.shift_lon(num, orig_str=raw_s)
                return shifted, [MaskEvent(raw_s, str(shifted), "LON", "L1_HEADER_LON")]
            except ValueError:
                return self.mask_text(str(value), vault)
        if col_type == "LAT":
            raw_s = str(value).strip()
            try:
                num = float(raw_s)
                shifted = vault.shift_lat(num, orig_str=raw_s)
                return shifted, [MaskEvent(raw_s, str(shifted), "LAT", "L1_HEADER_LAT")]
            except ValueError:
                return self.mask_text(str(value), vault)

        s = str(value).strip()
        if not s or s in NON_SENSITIVE_GENERIC_WORDS:
            return value, []

        canon = self._canonicalize_entity(s, col_type)
        if col_type in ("SITE", "CELL", "LOC", "PERSON", "LINE", "TICKET", "ORG"):
            self.learn_term(canon, col_type)
        tok = vault.get_or_create_token(canon, col_type, "L1_HEADER_COL")
        return tok, [MaskEvent(s, tok, col_type, "L1_HEADER_COL")]
