#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
本地持久化双向映射账本（Vault）与非均匀单调保序坐标扰动引擎。
- 各站点偏移量互不相同，假坐标之间的真实距离已失真；
- 严格单调保序，保留共站同址与沿线站点相邻先后拓扑关系；
- 还原时基于 coord_mappings 精确查表，不误改普通业务小数。
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import math
import random
import re
import sqlite3
import time
from pathlib import Path
from typing import Iterator


TOKEN_PATTERN = re.compile(r"\[([A-Z]+)_(\d{4,})\]")
BARE_TOKEN_PATTERN = re.compile(r"(?<![A-Za-z0-9_\[])([A-Z]+_\d{4,})(?![A-Za-z0-9_\]])")

# 参考中心（用于将目标区域平滑映射至内陆虚拟框）
REF_LON = 111.5
REF_LAT = 27.0


def _normalize_coord_str(val: float, raw_str: str | None = None) -> str:
    if raw_str is not None:
        s = str(raw_str).strip()
        if s:
            return s
    return f"{float(val):.6f}".rstrip("0").rstrip(".") or "0"


def _format_coord(val: float) -> str:
    return f"{val:.6f}".rstrip("0").rstrip(".") or "0"


@dataclass(frozen=True)
class MappingEntry:
    scope: str
    entity_type: str
    original_text: str
    token: str
    source_layer: str
    hit_count: int = 1


@dataclass(frozen=True)
class CoordMappingEntry:
    scope: str
    axis: str
    orig_str: str
    shifted_str: str
    orig_val: float
    shifted_val: float
    hit_count: int = 1


@dataclass(frozen=True)
class RestoreStats:
    restored_text: str
    bracket_tokens_replaced: int
    bare_tokens_replaced: int
    coords_replaced: int
    unresolved_tokens: list[str]


class MappingVault:
    """基于 SQLite 的本地双向确定性映射库。"""

    def __init__(self, db_path: Path | str, scope: str = "default") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.scope = scope
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._in_batch = False
        self._init_schema()

    def _maybe_commit(self) -> None:
        if not self._in_batch:
            self._conn.commit()

    @contextmanager
    def batch(self) -> Iterator["MappingVault"]:
        """批量写入事务上下文，避免大表逐单元格频繁 fsync。"""
        prev = self._in_batch
        self._in_batch = True
        try:
            yield self
            if not prev:
                self._conn.commit()
        except Exception:
            if not prev:
                self._conn.rollback()
            raise
        finally:
            self._in_batch = prev

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS entity_mappings (
                scope TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                original_text TEXT NOT NULL,
                token TEXT NOT NULL,
                source_layer TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                PRIMARY KEY (scope, original_text),
                UNIQUE (scope, token)
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coord_params (
                scope TEXT PRIMARY KEY,
                ref_lon REAL NOT NULL,
                ref_lat REAL NOT NULL,
                target_lon REAL NOT NULL,
                target_lat REAL NOT NULL,
                scale_lon REAL NOT NULL,
                scale_lat REAL NOT NULL,
                amp_lon REAL NOT NULL,
                freq_lon REAL NOT NULL,
                phase_lon REAL NOT NULL,
                amp_lat REAL NOT NULL,
                freq_lat REAL NOT NULL,
                phase_lat REAL NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS coord_mappings (
                scope TEXT NOT NULL,
                axis TEXT NOT NULL,
                orig_str TEXT NOT NULL,
                shifted_str TEXT NOT NULL,
                orig_val REAL NOT NULL,
                shifted_val REAL NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL,
                PRIMARY KEY (scope, axis, orig_str),
                UNIQUE (scope, axis, shifted_str)
            )
            """
        )
        cur = self._conn.execute(
            "SELECT scope FROM coord_params WHERE scope = ?",
            (self.scope,),
        ).fetchone()
        if cur is None:
            rng = random.SystemRandom()
            target_lon = rng.uniform(102.6, 104.2)
            target_lat = rng.uniform(37.4, 38.4)
            scale_lon = rng.uniform(0.72, 0.84)
            scale_lat = rng.uniform(1.16, 1.32)
            freq_lon = rng.uniform(10.0, 18.0)
            freq_lat = rng.uniform(10.0, 18.0)
            phase_lon = rng.uniform(0.0, 2.0 * math.pi)
            phase_lat = rng.uniform(0.0, 2.0 * math.pi)
            # 保证导数 scale + amp * freq * cos(...) >= 0.78 * scale > 0，严格单调保序
            amp_lon = 0.22 * scale_lon / freq_lon
            amp_lat = 0.22 * scale_lat / freq_lat
            self._conn.execute(
                """
                INSERT INTO coord_params (
                    scope, ref_lon, ref_lat, target_lon, target_lat,
                    scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                    amp_lat, freq_lat, phase_lat, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    self.scope, REF_LON, REF_LAT, target_lon, target_lat,
                    scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                    amp_lat, freq_lat, phase_lat, time.time(),
                ),
            )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "MappingVault":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _get_coord_params(self) -> tuple[float, ...]:
        row = self._conn.execute(
            """
            SELECT ref_lon, ref_lat, target_lon, target_lat,
                   scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
                   amp_lat, freq_lat, phase_lat
            FROM coord_params WHERE scope = ?
            """,
            (self.scope,),
        ).fetchone()
        if row is None:
            raise RuntimeError(f"未找到作用域 {self.scope} 的坐标扰动参数。")
        return tuple(float(x) for x in row)

    def _warp_axis(self, axis: str, val: float) -> float:
        (
            ref_lon, ref_lat, target_lon, target_lat,
            scale_lon, scale_lat, amp_lon, freq_lon, phase_lon,
            amp_lat, freq_lat, phase_lat,
        ) = self._get_coord_params()
        if axis == "LON":
            d = val - ref_lon
            return round(target_lon + scale_lon * d + amp_lon * math.sin(freq_lon * d + phase_lon), 6)
        d = val - ref_lat
        return round(target_lat + scale_lat * d + amp_lat * math.sin(freq_lat * d + phase_lat), 6)

    def _shift_axis(self, axis: str, val: float, orig_str: str | None = None) -> float:
        orig_val = float(val)
        norm_orig = _normalize_coord_str(orig_val, orig_str)

        row = self._conn.execute(
            "SELECT shifted_val FROM coord_mappings WHERE scope = ? AND axis = ? AND orig_str = ?",
            (self.scope, axis, norm_orig),
        ).fetchone()
        if row is not None:
            self._conn.execute(
                "UPDATE coord_mappings SET hit_count = hit_count + 1 WHERE scope = ? AND axis = ? AND orig_str = ?",
                (self.scope, axis, norm_orig),
            )
            self._maybe_commit()
            return float(row[0])

        # 若数值等价的 orig_val 已存在（例如 112.686 与 112.6860），复用其假坐标并单独登记字符串以保证共站同址
        same_num = self._conn.execute(
            "SELECT shifted_val, shifted_str FROM coord_mappings WHERE scope = ? AND axis = ? AND ABS(orig_val - ?) < 1e-7",
            (self.scope, axis, orig_val),
        ).fetchone()
        if same_num is not None:
            return float(same_num[0])

        shifted_val = self._warp_axis(axis, orig_val)
        shifted_str = _format_coord(shifted_val)
        # 防止极小概率不同原值四舍五入后碰撞同一 6 位假坐标
        while (
            self._conn.execute(
                "SELECT 1 FROM coord_mappings WHERE scope = ? AND axis = ? AND shifted_str = ?",
                (self.scope, axis, shifted_str),
            ).fetchone()
            is not None
        ):
            shifted_val = round(shifted_val + 1e-6, 6)
            shifted_str = _format_coord(shifted_val)

        self._conn.execute(
            """
            INSERT INTO coord_mappings (scope, axis, orig_str, shifted_str, orig_val, shifted_val, hit_count, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
            """,
            (self.scope, axis, norm_orig, shifted_str, orig_val, shifted_val, time.time()),
        )
        self._maybe_commit()
        return shifted_val

    def _unshift_axis(self, axis: str, shifted_val: float) -> float:
        sval = float(shifted_val)
        row = self._conn.execute(
            """
            SELECT orig_val FROM coord_mappings
            WHERE scope = ? AND axis = ? AND ABS(shifted_val - ?) < 5e-7
            ORDER BY ABS(shifted_val - ?) ASC
            LIMIT 1
            """,
            (self.scope, axis, sval, sval),
        ).fetchone()
        if row is not None:
            return float(row[0])
        return sval

    def shift_lon(self, lon: float, orig_str: str | None = None) -> float:
        return self._shift_axis("LON", lon, orig_str=orig_str)

    def unshift_lon(self, shifted_lon: float) -> float:
        return self._unshift_axis("LON", shifted_lon)

    def shift_lat(self, lat: float, orig_str: str | None = None) -> float:
        return self._shift_axis("LAT", lat, orig_str=orig_str)

    def unshift_lat(self, shifted_lat: float) -> float:
        return self._unshift_axis("LAT", shifted_lat)

    def shift_coord(self, lon: float, lat: float) -> tuple[float, float]:
        """对经纬度执行非均匀单调保序扰动，映射至内陆虚拟区域。"""
        return self.shift_lon(lon), self.shift_lat(lat)

    def unshift_coord(self, shifted_lon: float, shifted_lat: float) -> tuple[float, float]:
        return self.unshift_lon(shifted_lon), self.unshift_lat(shifted_lat)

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

        row = self._conn.execute(
            "SELECT token FROM entity_mappings WHERE scope = ? AND original_text = ?",
            (self.scope, clean),
        ).fetchone()
        if row is not None:
            self._conn.execute(
                "UPDATE entity_mappings SET hit_count = hit_count + 1 WHERE scope = ? AND original_text = ?",
                (self.scope, clean),
            )
            self._maybe_commit()
            return str(row[0])

        prefix = f"[{entity_type.upper()}_"
        existing = self._conn.execute(
            "SELECT token FROM entity_mappings WHERE scope = ? AND token LIKE ?",
            (self.scope, f"{prefix}%"),
        ).fetchall()
        max_num = 0
        for (tok,) in existing:
            m = TOKEN_PATTERN.fullmatch(str(tok))
            if m and m.group(1) == entity_type.upper():
                max_num = max(max_num, int(m.group(2)))
        new_token = f"[{entity_type.upper()}_{max_num + 1:04d}]"

        self._conn.execute(
            """
            INSERT INTO entity_mappings (scope, entity_type, original_text, token, source_layer, hit_count, created_at)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            """,
            (self.scope, entity_type.upper(), clean, new_token, source_layer, time.time()),
        )
        self._maybe_commit()
        return new_token

    def get_original(self, token: str) -> str | None:
        row = self._conn.execute(
            "SELECT original_text FROM entity_mappings WHERE scope = ? AND token = ?",
            (self.scope, token),
        ).fetchone()
        return str(row[0]) if row else None

    def list_mappings(self) -> list[MappingEntry]:
        rows = self._conn.execute(
            """
            SELECT scope, entity_type, original_text, token, source_layer, hit_count
            FROM entity_mappings
            WHERE scope = ?
            ORDER BY entity_type, token
            """,
            (self.scope,),
        ).fetchall()
        return [
            MappingEntry(
                scope=r[0],
                entity_type=r[1],
                original_text=r[2],
                token=r[3],
                source_layer=r[4],
                hit_count=int(r[5]),
            )
            for r in rows
        ]

    def list_coord_mappings(self) -> list[CoordMappingEntry]:
        rows = self._conn.execute(
            """
            SELECT scope, axis, orig_str, shifted_str, orig_val, shifted_val, hit_count
            FROM coord_mappings
            WHERE scope = ?
            ORDER BY axis, id_order
            """.replace("id_order", "created_at, orig_str"),
            (self.scope,),
        ).fetchall()
        return [
            CoordMappingEntry(
                scope=r[0],
                axis=r[1],
                orig_str=r[2],
                shifted_str=r[3],
                orig_val=float(r[4]),
                shifted_val=float(r[5]),
                hit_count=int(r[6]),
            )
            for r in rows
        ]

    def restore_text_with_stats(self, text: str) -> RestoreStats:
        """将 [TYPE_0001]、漏括号裸代号与账本登记过的假坐标精确逆向还原，并返回统计。"""
        if not text:
            return RestoreStats(text, 0, 0, 0, [])

        mapping = {
            row[0]: row[1]
            for row in self._conn.execute(
                "SELECT token, original_text FROM entity_mappings WHERE scope = ?",
                (self.scope,),
            ).fetchall()
        }

        bracket_cnt = 0
        bare_cnt = 0
        unresolved: list[str] = []

        def _replace_tok(match: re.Match[str]) -> str:
            nonlocal bracket_cnt
            tok = match.group(0)
            if tok in mapping:
                bracket_cnt += 1
                return mapping[tok]
            if tok not in unresolved:
                unresolved.append(tok)
            return tok

        restored = TOKEN_PATTERN.sub(_replace_tok, text)

        def _replace_bare(match: re.Match[str]) -> str:
            nonlocal bare_cnt
            cand = f"[{match.group(1)}]"
            if cand in mapping:
                bare_cnt += 1
                return mapping[cand]
            return match.group(0)

        restored = BARE_TOKEN_PATTERN.sub(_replace_bare, restored)

        # 仅精确查表还原 coord_mappings 中登记过的假坐标，不触碰普通小数
        coord_rows = self._conn.execute(
            "SELECT shifted_str, orig_str, shifted_val FROM coord_mappings WHERE scope = ?",
            (self.scope,),
        ).fetchall()
        coord_by_str: dict[str, str] = {}
        coord_by_val: dict[float, str] = {}
        for s_str, o_str, s_val in coord_rows:
            coord_by_str[str(s_str)] = str(o_str)
            coord_by_val[round(float(s_val), 6)] = str(o_str)

        coord_cnt = 0
        if coord_by_str:
            coord_pat = re.compile(r"(?<![:\d.])(\d{2,3}\.\d{3,6})(?!\d)")

            def _replace_coord(m: re.Match[str]) -> str:
                nonlocal coord_cnt
                raw = m.group(1)
                if raw in coord_by_str:
                    coord_cnt += 1
                    return coord_by_str[raw]
                try:
                    rv = round(float(raw), 6)
                    if rv in coord_by_val:
                        coord_cnt += 1
                        return coord_by_val[rv]
                except ValueError:
                    pass
                return raw

            restored = coord_pat.sub(_replace_coord, restored)

        return RestoreStats(
            restored_text=restored,
            bracket_tokens_replaced=bracket_cnt,
            bare_tokens_replaced=bare_cnt,
            coords_replaced=coord_cnt,
            unresolved_tokens=unresolved,
        )

    def restore_text(self, text: str) -> str:
        """将文本中的代号与假坐标精确逆向还原。"""
        return self.restore_text_with_stats(text).restored_text
