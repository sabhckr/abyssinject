"""Passive signals named in the specification's testing section (§11 A).

Parameter histories (duplicate and missing parameters, type-category changes) and
the response comparisons (structure, size) each get a small synthetic capture
whose expected result follows from the rules in ``abyssinject.passive.analysis``.
None of these signals may ever exceed the automated ceiling, and without a
database error a category change or structure change stays an ANOMALY.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tests.har_builder import har_entry, timestamp, write_har
from tests.integration.conftest import Abyss

AUTOMATED = {"UNOBSERVED", "ANOMALY", "CANDIDATE", "CORROBORATED"}


def analyse(abyss: Abyss, tmp_path: Path, entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    abyss.ok("policy", "scope", "add", "--program", "shop", "--host", "shop.example")
    capture = write_har(tmp_path / "c.har", entries)
    abyss.ok("passive", "import", str(capture), "--engine", "python")
    abyss.ok("passive", "analyze")
    rows: list[dict[str, Any]] = abyss.ok("passive", "anomalies")
    assert {r["classification"] for r in rows} <= AUTOMATED
    assert all(r["review"] == "UNREVIEWED" for r in rows)
    return rows


def histories(abyss: Abyss, template: str) -> dict[str, dict[str, Any]]:
    endpoint = next(e for e in abyss.ok("passive", "endpoints") if e["path_template"] == template)
    detail = abyss.ok("passive", "endpoints", "--id", endpoint["id"])
    return {f"{h['location']}:{h['name']}": h for h in detail["parameter_histories"]}


def items_body(n: int) -> str:
    return json.dumps({"items": [{"id": i, "name": f"item {i}"} for i in range(n)]})


def test_duplicate_and_missing_parameters_are_counted(abyss: Abyss, tmp_path: Path) -> None:
    entries = [
        har_entry(f"https://shop.example/api/list?page={i}&sort=name", ts=timestamp(i))
        for i in range(6)
    ]
    entries += [  # sort repeated (HTTP parameter pollution shape)
        har_entry(
            f"https://shop.example/api/list?page={i}&sort=name&sort=price", ts=timestamp(10 + i)
        )
        for i in range(2)
    ]
    entries += [  # sort missing
        har_entry(f"https://shop.example/api/list?page={i}", ts=timestamp(20 + i)) for i in range(3)
    ]
    analyse(abyss, tmp_path, entries)
    h = histories(abyss, "/api/list")
    assert (h["query:sort"]["present"], h["query:sort"]["absent"]) == (8, 3)
    assert h["query:sort"]["duplicates"] == 2
    assert (h["query:page"]["present"], h["query:page"]["absent"]) == (11, 0)
    assert h["query:page"]["duplicates"] == 0


def test_a_type_category_change_with_an_error_is_an_anomaly_not_more(
    abyss: Abyss, tmp_path: Path
) -> None:
    entries = [
        har_entry(
            f"https://shop.example/api/item?id={100 + i}", body=items_body(1), ts=timestamp(i)
        )
        for i in range(8)
    ]
    entries.append(
        har_entry(
            "https://shop.example/api/item?id=abc",
            status=500,
            body="<html><body>Internal Server Error</body></html>",
            mime="text/html",
            ts=timestamp(50),
        )
    )
    rows = analyse(abyss, tmp_path, entries)
    h = histories(abyss, "/api/item")["query:id"]
    assert h["dominant_category"] != h["last_category"]
    assert h["type_changes"] >= 1
    assert len(rows) == 1
    row = rows[0]
    assert row["parameter"] == "query:id" and row["classification"] == "ANOMALY"
    detail = abyss.ok("passive", "anomalies", "--id", row["id"])
    factors = {f["name"] for f in detail["confidence_factors"]}
    assert "parameter_category_deviation" in factors
    assert detail["details"]["parameter"]["feature"].startswith("category:")
    assert detail["alternative_explanations"]


def test_a_response_structure_change_is_reported(abyss: Abyss, tmp_path: Path) -> None:
    entries = [
        har_entry(f"https://shop.example/api/cart?n={i}", body=items_body(i % 3), ts=timestamp(i))
        for i in range(8)
    ]
    entries.append(
        har_entry(
            "https://shop.example/api/cart?n=9",
            body=json.dumps({"error": {"code": 7, "detail": "unexpected"}}),
            ts=timestamp(40),
        )
    )
    rows = analyse(abyss, tmp_path, entries)
    changed = [r for r in rows if r["type"] == "structure_change"]
    assert len(changed) == 1 and changed[0]["classification"] == "ANOMALY"
    detail = abyss.ok("passive", "anomalies", "--id", changed[0]["id"])
    assert {"structure_deviation"} <= {f["name"] for f in detail["confidence_factors"]}
    assert detail["details"]["signals"]["structure_change"]["dominant_share"] >= 0.6


def test_identical_structures_with_different_values_are_not_anomalies(
    abyss: Abyss, tmp_path: Path
) -> None:
    entries = [
        har_entry(
            f"https://shop.example/api/price?sku={i}",
            body=json.dumps({"sku": i, "price": 3.5 * i, "name": "x" * (i % 5)}),
            ts=timestamp(i),
        )
        for i in range(10)
    ]
    assert analyse(abyss, tmp_path, entries) == []


def test_a_response_size_outlier_is_reported(abyss: Abyss, tmp_path: Path) -> None:
    entries = [
        har_entry(
            f"https://shop.example/api/feed?p={i}",
            body=json.dumps({"items": ["x" * (400 + 3 * i)]}),
            ts=timestamp(i),
        )
        for i in range(8)
    ]
    entries.append(
        har_entry(
            "https://shop.example/api/feed?p=99",
            body=json.dumps({"items": ["x" * 40_000]}),
            ts=timestamp(30),
        )
    )
    rows = analyse(abyss, tmp_path, entries)
    outliers = [r for r in rows if r["type"] == "response_size_outlier"]
    assert len(outliers) == 1 and outliers[0]["classification"] == "ANOMALY"
    signal = abyss.ok("passive", "anomalies", "--id", outliers[0]["id"])["details"]["signals"]
    assert signal["response_size_outlier"]["baseline_size"] == 8
