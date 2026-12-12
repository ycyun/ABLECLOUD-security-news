from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from typing import Any

import httpx
import pytest

from app.database import db
from app.routers.triage import match_asset_tags_by_pattern
from app.security import sanitize_http_url, validate_http_url
from app.services import cve_service, dispatcher, rss_fetcher
from app.services.activity_logger import cleanup_old_logs
from app.services.asset_matcher import rescan_all_articles
from app.services.command_handler import handle_bot_command
from app.services.cve_service import (
    count_impacted_cves_by_tag,
    count_impacted_cves_with_triage,
    invalidate_detected_cves_cache,
    list_detected_cves,
    reset_nvd_rate_limit_state,
)
from app.services.notifiers.discord_bot import build_discord_article_payload, build_discord_cve_payload
from app.services.notifiers.synology import build_synology_article_text, build_synology_cve_text
from app.services.notifiers.telegram import (
    TELEGRAM_MAX_MESSAGE_LEN,
    build_telegram_article_html,
    build_telegram_cve_html,
    truncate_telegram_html,
)


def _assert_valid_telegram_html(html_text: str, max_len: int = TELEGRAM_MAX_MESSAGE_LEN) -> None:
    assert len(html_text) <= max_len
    # Must not end mid-tag or have unclosed '<'
    stack: list[str] = []
    i = 0
    n = len(html_text)
    while i < n:
        ch = html_text[i]
        if ch == "<":
            end = html_text.find(">", i + 1)
            assert end != -1, f"Unclosed '<' tag fragment in: {html_text[max(0, i - 20):]}"
            tag_body = html_text[i + 1 : end].strip()
            if tag_body.startswith("/"):
                tag_name = tag_body[1:].strip().split()[0].lower()
                assert stack and stack[-1] == tag_name, f"Mismatched closing tag </{tag_name}> with stack {stack}"
                stack.pop()
            elif not tag_body.endswith("/"):
                tag_name = tag_body.split()[0].lower()
                if tag_name not in {"br", "hr", "img"}:
                    stack.append(tag_name)
            i = end + 1
            continue
        if ch == "&":
            # Ensure entity is not truncated at the tail (e.g. '&am…')
            semi = html_text.find(";", i + 1)
            assert semi != -1 and re.fullmatch(r"&[A-Za-z0-9#]+;", html_text[i : semi + 1]), (
                f"Broken HTML entity near: {html_text[i:i + 15]!r}"
            )
            i = semi + 1
            continue
        i += 1
    assert stack == [], f"Unclosed Telegram HTML tags remaining: {stack}"
    # Also ensure Python's HTMLParser handles it cleanly
    parser = HTMLParser()
    parser.feed(html_text)
    parser.close()


def _seed_feed_article_and_cve(
    *,
    tag_a: str = "gpu-node-01",
    tag_b: str = "v4.0.1-ccvm",
    cve_id: str = "CVE-2026-4001",
    cvss_score: float = 9.8,
    cvss_severity: str = "CRITICAL",
    published_at: str = "2026-12-10T09:00:00+00:00",
) -> int:
    with db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        affected = [
            {"tag": tag_a, "matches": [{"product": "openssl", "package": "openssl-3.0.7-1.el9", "version": "3.0.7", "match_type": "version_range"}]},
            {"tag": tag_b, "matches": [{"product": "openssl", "package": "openssl-3.0.7-1.el9", "version": "3.0.7", "match_type": "version_range"}]},
        ]
        cur = conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, ?, ?, ?, ?, '', ?, ?, 1, '긴급', ?, ?)
            """,
            (
                feed_id,
                f"guid-{cve_id}",
                f"OpenSSL Critical Advisory ({cve_id})",
                f"https://www.boho.or.kr/kr/bbs/view.do?nttId={cve_id}",
                f"OpenSSL vulnerability {cve_id}",
                published_at,
                published_at,
                cve_id,
                json.dumps(affected, ensure_ascii=False),
            ),
        )
        article_id = cur.lastrowid

    cve_service._save_cve_cache(
        {
            "cve_id": cve_id,
            "cvss_score": cvss_score,
            "cvss_severity": cvss_severity,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_ids": "CWE-119",
            "description": f"OpenSSL issue {cve_id}",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.0.0",
                    "versionEndExcluding": "3.0.14",
                    "range_label": ">= 3.0.0 < 3.0.14",
                }
            ],
            "references": [f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
            "ai_summary": f"- {cve_id} summary",
            "source": "NVD API 2.0",
            "published_at": published_at,
        }
    )
    return int(article_id)


# =====================================================================
# 1. Pattern Matching & ReDoS Guard (match_asset_tags_by_pattern)
# =====================================================================


def test_match_asset_tags_by_pattern_modes_and_redos_guards():
    tags = [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
        "v4.0.1-ccvm",
        "v4.0.12-ccvm",
        "v5.0.0-ccvm",
        "web-prod-01",
        "gpu-node-01",  # duplicate should be deduplicated
    ]

    # Empty pattern returns deduplicated tags
    assert match_asset_tags_by_pattern(tags, "") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
        "v4.0.1-ccvm",
        "v4.0.12-ccvm",
        "v5.0.0-ccvm",
        "web-prod-01",
    ]

    # Contains mode (case-insensitive)
    assert match_asset_tags_by_pattern(tags, "CCVM") == [
        "v4.0.1-ccvm",
        "v4.0.12-ccvm",
        "v5.0.0-ccvm",
    ]
    assert match_asset_tags_by_pattern(tags, "web-prod", mode="contains") == ["web-prod-01"]

    # Wildcard mode (* and ?)
    assert match_asset_tags_by_pattern(tags, "gpu-*") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
    ]
    assert match_asset_tags_by_pattern(tags, "v4.0.*-ccvm") == ["v4.0.1-ccvm", "v4.0.12-ccvm"]
    assert match_asset_tags_by_pattern(tags, "gpu-node-0?") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
    ]

    # Regex mode (explicit mode="regex" and /.../ auto-detection)
    assert match_asset_tags_by_pattern(tags, r"^v4\.0\.\d+-ccvm$", mode="regex") == [
        "v4.0.1-ccvm",
        "v4.0.12-ccvm",
    ]
    assert match_asset_tags_by_pattern(tags, r"^gpu-node-0[1-3]$", mode="regex") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
    ]
    assert match_asset_tags_by_pattern(tags, "/^gpu-/") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
    ]
    assert match_asset_tags_by_pattern(tags, "/^GPU-/") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
    ]

    # Valid lazy quantifiers MUST be allowed
    assert match_asset_tags_by_pattern(tags, r"^gpu-.*?-\d+?$", mode="regex") == [
        "gpu-node-01",
        "gpu-node-02",
        "gpu-node-03",
        "gpu-node-10",
    ]

    # Length > 200 rejected
    with pytest.raises(ValueError, match="200"):
        match_asset_tags_by_pattern(tags, "a" * 201)

    # Invalid mode rejected
    with pytest.raises(ValueError):
        match_asset_tags_by_pattern(tags, "gpu", mode="glob")

    # Nested-quantifier / quantified alternation ReDoS patterns rejected
    for redos_pat in ("(a+)+", "(a|a)+", "((a+)|b)+", "(.*a)*", "([a-z]+)+", "a++"):
        with pytest.raises(ValueError):
            match_asset_tags_by_pattern(tags, redos_pat, mode="regex")
        with pytest.raises(ValueError):
            match_asset_tags_by_pattern(tags, f"/{redos_pat}/", mode="auto")

    # Invalid regex syntax rejected
    with pytest.raises(ValueError):
        match_asset_tags_by_pattern(tags, "[unclosed(", mode="regex")

    # BUG-2 regression: chained/adjacent unbounded & variable-range brace quantifiers rejected
    chained_redos_patterns = (
        "^" + ("a*" * 12) + "b$",
        "^.*.*.*.*b$",
        ".*a*",
        r"\w+\w+",
        r"[a-z]+[a-z]*",
        "(ab)+(ab)+",
        "^a+b+c+d+e+f+$",
        "^" + ("a{0,99}" * 12) + "b$",
        "^.{0,50}.{0,50}b$",
        "^a{1,20}a{1,20}b$",
    )
    for bad_pat in chained_redos_patterns:
        with pytest.raises(ValueError):
            match_asset_tags_by_pattern(tags, bad_pat, mode="regex")
        with pytest.raises(ValueError):
            match_asset_tags_by_pattern(tags, f"/{bad_pat}/", mode="auto")

    # Disjoint consecutive classes and valid <=5 unbounded/variable-range patterns remain allowed
    assert match_asset_tags_by_pattern(["abc123", "xyz"], r"^[a-z]+\d+$", mode="regex") == ["abc123"]
    assert match_asset_tags_by_pattern(["10.0.1.25", "host-1"], r"^\d+\.\d+\.\d+\.\d+$", mode="regex") == ["10.0.1.25"]
    assert match_asset_tags_by_pattern(["10.0.1.25", "host-1"], r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", mode="regex") == ["10.0.1.25"]
    assert match_asset_tags_by_pattern(["aaaab", "aab"], r"^a{2,2}a{2,2}b$", mode="regex") == ["aaaab"]
    assert match_asset_tags_by_pattern(tags, r"^v\d+\.\d+\.\d+-.*$", mode="regex") == [
        "v4.0.1-ccvm",
        "v4.0.12-ccvm",
        "v5.0.0-ccvm",
    ]
    assert match_asset_tags_by_pattern(["aaab", "c"], r"^a+?b$", mode="regex") == ["aaab"]


# =====================================================================
# 2. Triage Endpoints, Bulk Upsert, KPI / Asset / CVE Integration
# =====================================================================


def test_triage_preview_bulk_filters_and_kpis(client, isolated_db):
    # Create asset profiles (two vulnerable to OpenSSL 3.0.7, one safe 3.0.15, one unrelated)
    for tag, rpm in [
        ("gpu-node-01", "openssl-3.0.7-1.el9.x86_64"),
        ("gpu-node-02", "openssl-3.0.7-1.el9.x86_64"),
        ("v4.0.1-ccvm", "openssl-3.0.7-1.el9.x86_64"),
        ("safe-node-01", "openssl-3.0.15-1.el9.x86_64"),
        ("db-node-01", "postgresql-16.2-1.el9.x86_64"),
    ]:
        r = client.post("/api/assets", json={"tag": tag, "rpm_text": rpm})
        assert r.status_code == 201

    _seed_feed_article_and_cve(
        tag_a="gpu-node-01",
        tag_b="v4.0.1-ccvm",
        cve_id="CVE-2026-4001",
        cvss_score=9.8,
        cvss_severity="CRITICAL",
        published_at="2026-12-10T09:00:00+00:00",
    )
    # Seed a second CVE (MEDIUM, lower CVSS) impacting only db-node-01
    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, 'guid-4002', 'PostgreSQL Advisory (CVE-2026-4002)', 'https://example.com/4002',
                      'pg issue', '', '2026-12-11T09:00:00+00:00', '2026-12-11T09:00:00+00:00', 0, '', 'CVE-2026-4002', '[]')
            """,
            (feed_id,),
        )
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-4002",
            "cvss_score": 5.3,
            "cvss_severity": "MEDIUM",
            "description": "pg issue",
            "affected_products": [
                {
                    "vendor": "postgresql",
                    "product": "postgresql",
                    "version": "*",
                    "versionStartIncluding": "16.0",
                    "versionEndExcluding": "16.5",
                    "range_label": ">= 16.0 < 16.5",
                }
            ],
            "references": [],
            "ai_summary": "- pg summary",
            "source": "NVD API 2.0",
            "published_at": "2026-12-11T09:00:00+00:00",
        }
    )
    # Seed a third CVE with 0 impacted tags (only safe-node-01 exists for curl? No curl installed)
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-4003",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "description": "curl issue",
            "affected_products": [
                {
                    "vendor": "haxx",
                    "product": "curl",
                    "version": "*",
                    "versionStartIncluding": "8.0.0",
                    "versionEndExcluding": "8.5.0",
                }
            ],
            "references": [],
            "ai_summary": "- curl summary",
            "source": "NVD API 2.0",
            "published_at": "2026-12-09T09:00:00+00:00",
        }
    )

    # 1. preview-tags: impacted_only for CVE-2026-4001 matches gpu-* -> gpu-node-01, gpu-node-02
    prev_imp = client.post(
        "/api/triage/preview-tags",
        json={"cve_id": "CVE-2026-4001", "scope": "impacted_only", "pattern": "gpu-*"},
    )
    assert prev_imp.status_code == 200
    assert prev_imp.json()["matched_tags"] == ["gpu-node-01", "gpu-node-02"]
    assert set(prev_imp.json()["candidates"]) == {"gpu-node-01", "gpu-node-02", "v4.0.1-ccvm"}

    # CRITICAL regression: impacted_only with 0 impacted tags MUST NOT fall back to all_assets
    prev_zero = client.post(
        "/api/triage/preview-tags",
        json={"cve_id": "CVE-2026-4003", "scope": "impacted_only", "pattern": "*"},
    )
    assert prev_zero.status_code == 200
    assert prev_zero.json()["candidates"] == []
    assert prev_zero.json()["matched_tags"] == []
    assert prev_zero.json()["matched_count"] == 0
    assert prev_zero.json()["total_candidates"] == 0

    # all_assets scope returns all registered tags
    prev_all = client.post(
        "/api/triage/preview-tags",
        json={"cve_id": "CVE-2026-4003", "scope": "all_assets", "pattern": "safe-*"},
    )
    assert prev_all.status_code == 200
    assert prev_all.json()["matched_tags"] == ["safe-node-01"]

    # Invalid ReDoS pattern returns 400
    prev_bad = client.post(
        "/api/triage/preview-tags",
        json={"scope": "all_assets", "pattern": "(a+)+", "mode": "regex"},
    )
    assert prev_bad.status_code == 400

    # BUG-2 regression via API: chained/excessive unbounded & variable-range quantifiers return 400, valid regexes return 200
    for bad_api_pat in (
        "^" + ("a*" * 12) + "b$",
        "^.*.*.*.*b$",
        ".*a*",
        r"\w+\w+",
        "^a+b+c+d+e+f+$",
        "^" + ("a{0,99}" * 12) + "b$",
        "^.{0,50}.{0,50}b$",
        "^a{1,20}a{1,20}b$",
    ):
        assert (
            client.post(
                "/api/triage/preview-tags",
                json={"scope": "all_assets", "pattern": bad_api_pat, "mode": "regex"},
            ).status_code
            == 400
        )
    for ok_api_pat in (r"^v\d+\.\d+\.\d+-.*$", r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", "^a{2,2}a{2,2}b$"):
        assert (
            client.post(
                "/api/triage/preview-tags",
                json={"scope": "all_assets", "pattern": ok_api_pat, "mode": "regex"},
            ).status_code
            == 200
        )

    # 2. Bulk upsert: set gpu-* for CVE-2026-4001 to patched with note
    bulk1 = client.post(
        "/api/triage/bulk",
        json={
            "cve_ids": ["CVE-2026-4001"],
            "pattern": "gpu-*",
            "scope": "impacted_only",
            "status": "patched",
            "note": "패치 완료 Ticket-101",
        },
    )
    assert bulk1.status_code == 200
    assert bulk1.json()["updated_count"] == 2
    assert bulk1.json()["asset_tags"] == ["gpu-node-01", "gpu-node-02"]

    # Bulk upsert with note=None preserves existing note on gpu-node-01 while updating status
    bulk2 = client.post(
        "/api/triage/bulk",
        json={
            "cve_ids": ["CVE-2026-4001"],
            "asset_tags": ["gpu-node-01"],
            "status": "backported",
            "note": None,
        },
    )
    assert bulk2.status_code == 200
    triage_list = client.get("/api/triage?cve_id=CVE-2026-4001").json()
    assert triage_list["total"] == 2
    by_tag = {it["asset_tag"]: it for it in triage_list["items"]}
    assert by_tag["gpu-node-01"]["status"] == "backported"
    assert by_tag["gpu-node-01"]["note"] == "패치 완료 Ticket-101"
    assert by_tag["gpu-node-02"]["status"] == "patched"

    # Now update gpu-node-01 note explicitly
    bulk3 = client.post(
        "/api/triage/bulk",
        json={
            "cve_ids": ["CVE-2026-4001"],
            "asset_tags": ["gpu-node-01"],
            "status": "patched",
            "note": "재확인 완료",
        },
    )
    assert bulk3.status_code == 200
    triage_after = client.get("/api/triage?cve_id=CVE-2026-4001&asset_tag=gpu-node-01").json()
    assert triage_after["items"][0]["note"] == "재확인 완료"

    # 3. Stats & Assets reflect unresolved vs resolved counts
    # CVE-2026-4001 has 3 tags: gpu-node-01 (patched), gpu-node-02 (patched), v4.0.1-ccvm (open -> unresolved)
    # CVE-2026-4002 has 1 tag: db-node-01 (open -> unresolved)
    # Now resolve CVE-2026-4002 completely so we test both partially-resolved and fully-resolved CVEs!
    assert (
        client.post(
            "/api/triage/bulk",
            json={"cve_ids": ["CVE-2026-4002"], "asset_tags": ["db-node-01"], "status": "accepted_risk", "note": "내부망 격리"},
        ).status_code
        == 200
    )

    stats = client.get("/api/stats").json()
    assert stats["asset_impacted_cves"] == 2
    assert stats["unresolved_impacted_cves"] == 1  # CVE-2026-4001 still has v4.0.1-ccvm open
    assert stats["resolved_impacted_cves"] == 1    # CVE-2026-4002 is fully resolved
    assert stats["unresolved_triage_pairs"] == 1
    assert stats["resolved_triage_pairs"] == 3

    assets = {a["tag"]: a for a in client.get("/api/assets").json()}
    assert assets["gpu-node-01"]["impacted_cve_count"] == 1
    assert assets["gpu-node-01"]["unresolved_cve_count"] == 0
    assert assets["gpu-node-01"]["resolved_cve_count"] == 1
    assert assets["v4.0.1-ccvm"]["unresolved_cve_count"] == 1
    assert assets["v4.0.1-ccvm"]["resolved_cve_count"] == 0
    assert assets["db-node-01"]["unresolved_cve_count"] == 0
    assert assets["db-node-01"]["resolved_cve_count"] == 1

    # 4. GET /api/cve preserves array JSON shape, X-Total-Count, filters, sort, pagination
    r_all = client.get("/api/cve")
    assert r_all.status_code == 200
    assert isinstance(r_all.json(), list)
    assert r_all.headers.get("X-Total-Count") == "3"

    r_crit = client.get("/api/cve?severity=CRITICAL")
    assert r_crit.status_code == 200
    assert [x["cve_id"] for x in r_crit.json()] == ["CVE-2026-4001"]
    assert r_crit.headers.get("X-Total-Count") == "1"

    r_unres = client.get("/api/cve?triage=unresolved")
    assert [x["cve_id"] for x in r_unres.json()] == ["CVE-2026-4001"]

    r_res = client.get("/api/cve?triage=resolved")
    assert [x["cve_id"] for x in r_res.json()] == ["CVE-2026-4002"]

    r_hide = client.get("/api/cve?hide_resolved=true")
    assert {x["cve_id"] for x in r_hide.json()} == {"CVE-2026-4001", "CVE-2026-4003"}

    r_sort_desc = client.get("/api/cve?sort=cvss_desc")
    assert [x["cve_id"] for x in r_sort_desc.json()] == ["CVE-2026-4001", "CVE-2026-4003", "CVE-2026-4002"]

    r_sort_asc = client.get("/api/cve?sort=cvss_asc")
    assert [x["cve_id"] for x in r_sort_asc.json()] == ["CVE-2026-4002", "CVE-2026-4003", "CVE-2026-4001"]

    r_paged = client.get("/api/cve?sort=cvss_desc&offset=1&limit=1")
    assert r_paged.headers.get("X-Total-Count") == "3"
    assert [x["cve_id"] for x in r_paged.json()] == ["CVE-2026-4003"]

    assert client.get("/api/cve?severity=BOGUS").status_code == 400
    assert client.get("/api/cve?triage=BOGUS").status_code == 400

    # 5. GET /api/cve/{cve_id} reflects triage_by_tag, counts, and impact group entry fields
    detail = client.get("/api/cve/CVE-2026-4001").json()
    assert detail["unresolved_count"] == 1
    assert detail["resolved_count"] == 2
    assert detail["triage_by_tag"]["gpu-node-01"]["status"] == "patched"
    assert detail["triage_by_tag"]["v4.0.1-ccvm"]["status"] == "open"
    group_entries = {
        e["tag"]: e
        for grp in detail["asset_impact_groups"]
        for e in grp["entries"]
    }
    assert group_entries["gpu-node-01"]["triage_status"] == "patched"
    assert group_entries["gpu-node-01"]["triage_note"] == "재확인 완료"
    assert group_entries["v4.0.1-ccvm"]["triage_status"] == "open"


# =====================================================================
# 3. rescan_all_articles() Structured CPE Precision Preservation
# =====================================================================


def test_rescan_all_articles_preserves_structured_cpe_precision(client, isolated_db):
    client.post("/api/assets", json={"tag": "patched-host", "rpm_text": "openssl-3.0.15-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "vuln-host", "rpm_text": "openssl-3.0.7-1.el9.x86_64"})

    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        # Article 1 has CVE-2026-5001 with structured CPE (< 3.0.10) in cve_cache
        conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, 'guid-5001', 'OpenSSL 보안 권고 (CVE-2026-5001)', 'https://example.com/5001',
                      'OpenSSL vulnerability affects openssl packages', '',
                      '2026-12-10T00:00:00', '2026-12-10T00:00:00', 1, '권고', 'CVE-2026-5001', '[]')
            """,
            (feed_id,),
        )
        # Article 2 has no cve_cache entry (text-only fallback still works)
        conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, 'guid-text-only', 'OpenSSL 일반 공지', 'https://example.com/txt',
                      'OpenSSL advisory text only', '',
                      '2026-12-10T00:00:00', '2026-12-10T00:00:00', 0, '', '', '[]')
            """,
            (feed_id,),
        )

    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-5001",
            "cvss_score": 8.1,
            "cvss_severity": "HIGH",
            "description": "OpenSSL vulnerability",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.0.0",
                    "versionEndExcluding": "3.0.10",
                }
            ],
            "references": [],
            "ai_summary": "",
            "source": "NVD API 2.0",
            "published_at": "2026-12-10T00:00:00",
        }
    )

    res = rescan_all_articles()
    assert res["total_scanned"] == 2
    assert res["matched_articles"] == 2

    with isolated_db.connection() as conn:
        row_cve = conn.execute("SELECT affected_assets_json FROM articles WHERE guid_hash = 'guid-5001'").fetchone()
        row_txt = conn.execute("SELECT affected_assets_json FROM articles WHERE guid_hash = 'guid-text-only'").fetchone()

    cve_tags = [a["tag"] for a in json.loads(row_cve["affected_assets_json"])]
    txt_tags = [a["tag"] for a in json.loads(row_txt["affected_assets_json"])]
    assert cve_tags == ["vuln-host"]  # patched-host (3.0.15) MUST NOT be falsely flagged!
    assert set(txt_tags) == {"patched-host", "vuln-host"}


# =====================================================================
# 4. Initial Sync Background CVE Enrichment (Zero Notifications)
# =====================================================================


@pytest.mark.asyncio
async def test_initial_sync_queues_background_enrichment_with_zero_notifications(isolated_db, monkeypatch):
    isolated_db.set_setting("skip_initial_sync_notifications", "true")
    isolated_db.set_setting("auto_cve_enrich", "true")

    # Create vulnerable asset
    with isolated_db.connection() as conn:
        now = "2026-12-10T00:00:00"
        cur = conn.execute(
            "INSERT INTO asset_profiles (tag, description, enabled, package_count, created_at, updated_at) VALUES ('prod-app', '', 1, 1, ?, ?)",
            (now, now),
        )
        pid = cur.lastrowid
        conn.execute(
            "INSERT INTO asset_packages (profile_id, raw_line, package_name, normalized_product, version, release, arch) VALUES (?, 'openssl-3.0.7-1.el9.x86_64', 'openssl', 'openssl', '3.0.7', '1.el9', 'x86_64')",
            (pid,),
        )
        feed = dict(conn.execute("SELECT * FROM feeds WHERE initialized = 0 LIMIT 1").fetchone())

    dispatch_calls: list[dict[str, Any]] = []

    async def fake_dispatch(art, **kwargs):
        dispatch_calls.append(art)
        return [{"status": "sent"}]

    async def fake_fetch_ext(cid: str):
        return {
            "cve_id": cid,
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "cwe_ids": "CWE-506",
            "description": "OpenSSL vulnerability",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.0.0",
                    "versionEndExcluding": "3.0.14",
                }
            ],
            "references": [],
            "source": "NVD API 2.0",
            "published_at": "2026-12-10T00:00:00",
        }

    async def fake_boho(*args, **kwargs):
        return []

    monkeypatch.setattr("app.services.dispatcher.dispatch_article", fake_dispatch)
    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch_ext)
    monkeypatch.setattr("app.services.cve_service.fetch_boho_affected_products", fake_boho)

    parsed_entries = rss_fetcher.parse_rss_xml(
        """<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel><item>
          <title>OpenSSL 긴급 보안 공지 (CVE-2026-3094)</title>
          <link>https://knvd.krcert.or.kr/detail?id=900</link>
          <guid>init-sync-cve-1</guid>
          <description>초기 동기화 테스트 항목</description>
        </item></channel></rss>"""
    )

    res = await rss_fetcher.ingest_feed_entries(feed, parsed_entries, notify=True)
    assert res["new_articles"] == 1
    assert res["initial_sync_skipped_notify"] is True
    assert res["dispatched"] == 0
    assert res["queued_cve_enrich"] == 1
    assert dispatch_calls == []

    await rss_fetcher.wait_background_enrichment(timeout=10.0)
    assert dispatch_calls == []

    with isolated_db.connection() as conn:
        cached = conn.execute("SELECT cvss_score, cvss_severity FROM cve_cache WHERE cve_id = 'CVE-2026-3094'").fetchone()
        art = conn.execute("SELECT is_urgent, affected_assets_json FROM articles WHERE guid_hash != '' ORDER BY id DESC LIMIT 1").fetchone()
    assert cached is not None
    assert cached["cvss_score"] == 10.0
    assert cached["cvss_severity"] == "CRITICAL"
    assert art["is_urgent"] == 1
    assert "prod-app" in art["affected_assets_json"]


# =====================================================================
# 5. Disabled Channels Excluded on Manual Dispatch (Test Send Still Works)
# =====================================================================


@pytest.mark.asyncio
async def test_manual_dispatch_excludes_disabled_channels_but_test_send_works(client, isolated_db, monkeypatch):
    r_en = client.post(
        "/api/channels",
        json={
            "platform": "discord",
            "name": "Enabled Discord",
            "enabled": True,
            "config": {"webhook_url": "https://discord.com/api/webhooks/1/enabled"},
        },
    )
    r_dis = client.post(
        "/api/channels",
        json={
            "platform": "discord",
            "name": "Disabled Discord",
            "enabled": False,
            "config": {"webhook_url": "https://discord.com/api/webhooks/2/disabled"},
        },
    )
    assert r_en.status_code == 201 and r_dis.status_code == 201
    en_id = r_en.json()["id"]
    dis_id = r_dis.json()["id"]

    art_id = _seed_feed_article_and_cve(cve_id="CVE-2026-6001")

    sent_urls: list[str] = []

    async def fake_discord_send(url: str, payload: dict[str, Any], **kwargs):
        sent_urls.append(url)

    monkeypatch.setattr(dispatcher, "send_discord_webhook", fake_discord_send)

    # 1. dispatch_article explicitly passing disabled ID alongside enabled ID -> only enabled sent
    res_art = await dispatcher.dispatch_article(
        {
            "id": art_id,
            "title": "Test",
            "link": "https://example.com",
            "source_group": "test",
            "published_at": "2026-12-10T00:00:00",
            "affected_assets": [],
        },
        channel_ids=[en_id, dis_id],
        bypass_filters=True,
    )
    assert [r["channel_id"] for r in res_art] == [en_id]
    assert sent_urls == ["https://discord.com/api/webhooks/1/enabled"]

    # 2. dispatch_cve_report explicitly passing only disabled ID -> 0 sent
    sent_urls.clear()
    res_cve = await dispatcher.dispatch_cve_report(
        {"cve_id": "CVE-2026-6001", "cvss_score": 9.8, "cvss_severity": "CRITICAL"},
        channel_ids=[dis_id],
    )
    assert res_cve == []
    assert sent_urls == []

    # 3. API manual dispatch endpoints exclude disabled ID
    api_art = client.post(f"/api/articles/{art_id}/dispatch", json={"channel_ids": [en_id, dis_id]})
    assert api_art.status_code == 200
    assert [r["channel_id"] for r in api_art.json()["results"]] == [en_id]

    api_cve = client.post("/api/cve/CVE-2026-6001/dispatch", json={"channel_ids": [dis_id]})
    assert api_cve.status_code == 200
    assert api_cve.json()["results"] == []

    # 4. send_test_notification(disabled_id) STILL works for single-channel test
    sent_urls.clear()
    test_res = await dispatcher.send_test_notification(dis_id)
    assert test_res["status"] == "sent"
    assert sent_urls == ["https://discord.com/api/webhooks/2/disabled"]


# =====================================================================
# 6. NVD API 2.0 Rate-Limit Intervals & 429 Retry-After Backoff
# =====================================================================


@pytest.mark.asyncio
async def test_nvd_rate_limit_intervals_and_429_retry_backoff(isolated_db, monkeypatch):
    reset_nvd_rate_limit_state()

    fake_clock = {"t": 100.0}
    sleeps: list[float] = []

    def fake_monotonic() -> float:
        return fake_clock["t"]

    async def fake_sleep(sec: float) -> None:
        sleeps.append(round(sec, 4))
        fake_clock["t"] += sec

    monkeypatch.setattr(cve_service.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(cve_service.asyncio, "sleep", fake_sleep)

    nvd_request_times: list[float] = []
    nvd_mode = {"plan": "ok"}

    async def fake_safe_request(method: str, url: str, **kwargs):
        if "services.nvd.nist.gov" in url:
            nvd_request_times.append(fake_clock["t"])
            if nvd_mode["plan"] == "429_then_ok" and len(nvd_request_times) == 1:
                return httpx.Response(429, headers={"Retry-After": "9"}, text="Rate limit exceeded")
            return httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": kwargs.get("params", {}).get("cveId", "CVE-2026-0001"),
                                "descriptions": [{"lang": "en", "value": "Test"}],
                            }
                        }
                    ]
                },
            )
        return httpx.Response(404, json={})

    monkeypatch.setattr(cve_service, "safe_async_request", fake_safe_request)

    # 1. Without NVD API key: concurrent calls serialize and space >= 6.0s (default 6.2s)
    isolated_db.set_setting("nvd_api_key", "")
    res_pair = await asyncio.gather(
        cve_service.fetch_external_cve("CVE-2026-0001", client=httpx.AsyncClient()),
        cve_service.fetch_external_cve("CVE-2026-0002", client=httpx.AsyncClient()),
    )
    assert all(r is not None for r in res_pair)
    assert len(nvd_request_times) == 2
    assert (nvd_request_times[1] - nvd_request_times[0]) >= 6.0
    assert any(s >= 6.0 for s in sleeps)

    # 2. With NVD API key: concurrent calls space >= 0.6s (default 0.65s)
    reset_nvd_rate_limit_state()
    nvd_request_times.clear()
    sleeps.clear()
    isolated_db.set_setting("nvd_api_key", "nvd-key-test-123")
    res_key_pair = await asyncio.gather(
        cve_service.fetch_external_cve("CVE-2026-0003", client=httpx.AsyncClient()),
        cve_service.fetch_external_cve("CVE-2026-0004", client=httpx.AsyncClient()),
    )
    assert all(r is not None for r in res_key_pair)
    delta_with_key = nvd_request_times[1] - nvd_request_times[0]
    assert 0.6 <= delta_with_key < 1.0

    # 3. 429 with Retry-After honors max(NVD_RETRY_BACKOFFS[0], Retry-After) and retries cleanly
    reset_nvd_rate_limit_state()
    nvd_request_times.clear()
    sleeps.clear()
    nvd_mode["plan"] = "429_then_ok"
    monkeypatch.setattr(cve_service, "NVD_RETRY_BACKOFFS", (2.0, 4.0))
    retried = await cve_service.fetch_external_cve("CVE-2026-0429", client=httpx.AsyncClient())
    assert retried is not None
    assert len(nvd_request_times) == 2
    assert 9.0 in sleeps

    # 4. CveBatchManager default delay_seconds respects NVD_MIN_INTERVAL_*
    captured_delays: list[float] = []

    async def fake_batch_run(self, mode, targets, force, delay_seconds):
        captured_delays.append(delay_seconds)
        self._state["running"] = False

    monkeypatch.setattr(cve_service.CveBatchManager, "_run", fake_batch_run)
    isolated_db.set_setting("nvd_api_key", "")
    cve_service.cve_batch_manager.start(mode="cvss", cve_ids=["CVE-2026-1001", "CVE-2026-1002"])
    if cve_service.cve_batch_manager._task:
        await cve_service.cve_batch_manager._task
    assert captured_delays[-1] == cve_service.NVD_MIN_INTERVAL_NO_KEY

    isolated_db.set_setting("nvd_api_key", "nvd-key-test-123")
    cve_service.cve_batch_manager.start(mode="cvss", cve_ids=["CVE-2026-1001", "CVE-2026-1002"])
    if cve_service.cve_batch_manager._task:
        await cve_service.cve_batch_manager._task
    assert captured_delays[-1] == cve_service.NVD_MIN_INTERVAL_WITH_KEY


# =====================================================================
# 7. Safe Telegram HTML Truncation
# =====================================================================


@pytest.mark.asyncio
async def test_safe_telegram_html_truncation_across_builders_and_commands(isolated_db):
    # 1. Direct truncate_telegram_html stress cases: entities + nested tags
    nested_html = (
        '<b>[긴급] <a href="https://example.com/a?x=1&amp;y=2">보안 &lt;취약점&gt; 공지</a></b>\n'
        + "<code>"
        + ("A&amp;B &lt;tag&gt; " * 400)
        + "</code>"
    )
    trunc = truncate_telegram_html(nested_html, max_len=250)
    _assert_valid_telegram_html(trunc, max_len=250)
    assert trunc.endswith("…</code>") or "…" in trunc

    # Tight boundary splitting right inside an entity/tag
    tight = "<b>Hello &amp;&lt;&gt; World</b>"
    for lim in range(5, len(tight)):
        out = truncate_telegram_html(tight, max_len=lim)
        _assert_valid_telegram_html(out, max_len=lim)

    # 2. build_telegram_article_html with oversized summary & assets
    huge_art = {
        "title": "A & B <script>alert(1)</script> " + ("X" * 1000),
        "link": "https://knvd.krcert.or.kr/detail?id=1",
        "source_group": "보호나라",
        "published_at": "2026-12-10T09:00:00+00:00",
        "is_urgent": True,
        "cve_ids": "CVE-2026-7001",
        "ai_summary": ("Summary & <details> " * 500),
        "affected_assets": [
            {
                "tag": f"srv-{i:03d}",
                "matches": [{"product": "openssl", "package": "openssl-3.0.7-1.el9", "version": "3.0.7", "match_type": "version_range"}],
            }
            for i in range(60)
        ],
    }
    tg_art = build_telegram_article_html(huge_art, public_base_url="https://vuln.example.com")
    _assert_valid_telegram_html(tg_art, max_len=TELEGRAM_MAX_MESSAGE_LEN)

    # 3. build_telegram_cve_html with oversized description & assets
    huge_cve = {
        "cve_id": "CVE-2026-7001",
        "cvss_score": 9.8,
        "cvss_severity": "CRITICAL",
        "ai_summary": ("Analysis & <payload> " * 600),
        "affected_assets": huge_art["affected_assets"],
        "related_articles": [
            {"source_group": "보호나라", "title": "Title & <tag> " * 20, "link": "https://knvd.krcert.or.kr/1", "published_at": "2026-12-10"}
            for _ in range(5)
        ],
    }
    tg_cve = build_telegram_cve_html(huge_cve, public_base_url="https://vuln.example.com")
    _assert_valid_telegram_html(tg_cve, max_len=TELEGRAM_MAX_MESSAGE_LEN)

    # 4. handle_bot_command(..., fmt="telegram") truncates cleanly <= 4096 chars
    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        for i in range(10):
            conn.execute(
                """
                INSERT INTO articles (feed_id, guid_hash, title, link, raw_summary, published_at, fetched_at, is_urgent)
                VALUES (?, ?, ?, ?, 'desc', ?, ?, 1)
                """,
                (
                    feed_id,
                    f"tg-cmd-{i}",
                    f"Long <Alert> & Title {i} " + ("Z" * 550),
                    f"https://knvd.krcert.or.kr/view/{i}",
                    f"2026-12-10T00:0{i}:00",
                    f"2026-12-10T00:0{i}:00",
                ),
            )
    bot_reply = await handle_bot_command("/latest 10", fmt="telegram")
    _assert_valid_telegram_html(bot_reply, max_len=TELEGRAM_MAX_MESSAGE_LEN)


# =====================================================================
# 8. Exact json_each Tag Matching & Tag Rename Sync
# =====================================================================


@pytest.mark.asyncio
async def test_exact_json_each_tag_matching_and_rename_sync(client, isolated_db):
    # Register tags with '_' / '%' LIKE wildcard characters and a tag matching a package name ('openssl')
    for tag, rpm in [
        ("web_01", "nginx-1.24.0-1.el9.x86_64"),
        ("web001", "nginx-1.24.0-1.el9.x86_64"),
        ("web%01", "nginx-1.24.0-1.el9.x86_64"),
        ("openssl", "curl-8.0.0-1.el9.x86_64"),
    ]:
        assert client.post("/api/assets", json={"tag": tag, "rpm_text": rpm}).status_code == 201

    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        # Article A affects ONLY web001 (must NOT match web_01 or web%01)
        conn.execute(
            """
            INSERT INTO articles (feed_id, guid_hash, title, link, raw_summary, published_at, fetched_at, affected_assets_json)
            VALUES (?, 'tag-a', 'Only web001', 'https://example.com/a', 'desc', '2026-12-10T01:00:00', '2026-12-10T01:00:00', ?)
            """,
            (feed_id, json.dumps([{"tag": "web001", "matches": [{"product": "openssl", "package": "openssl-3.0.7"}]}])),
        )
        # Article B affects ONLY web_01 (must NOT match web001 or openssl tag)
        conn.execute(
            """
            INSERT INTO articles (feed_id, guid_hash, title, link, raw_summary, published_at, fetched_at, affected_assets_json)
            VALUES (?, 'tag-b', 'Only web_01', 'https://example.com/b', 'desc', '2026-12-10T02:00:00', '2026-12-10T02:00:00', ?)
            """,
            (feed_id, json.dumps([{"tag": "web_01", "matches": [{"product": "openssl", "package": "openssl-3.0.7"}]}])),
        )

    # /api/articles exact tag matching
    res_web_under = client.get("/api/articles?asset_tag=web_01").json()
    assert [a["title"] for a in res_web_under["items"]] == ["Only web_01"]

    res_web_pct = client.get("/api/articles?asset_tag=web%2501").json()
    assert res_web_pct["items"] == []

    # Even though "openssl" appears inside matches JSON, tag="openssl" has 0 impacted articles!
    res_openssl_tag = client.get("/api/articles?asset_tag=openssl").json()
    assert res_openssl_tag["items"] == []

    # /api/assets exact impacted_article_count
    assets_map = {a["tag"]: a for a in client.get("/api/assets").json()}
    assert assets_map["web001"]["impacted_article_count"] == 1
    assert assets_map["web_01"]["impacted_article_count"] == 1
    assert assets_map["web%01"]["impacted_article_count"] == 0
    assert assets_map["openssl"]["impacted_article_count"] == 0
    web_01_id = assets_map["web_01"]["id"]

    # /asset bot command exact matching
    cmd_web_under = await handle_bot_command("/asset web_01", fmt="plain")
    assert "Only web_01" in cmd_web_under
    assert "Only web001" not in cmd_web_under

    cmd_openssl = await handle_bot_command("/asset openssl", fmt="plain")
    assert "영향을 주는 수집 공지가 없습니다" in cmd_openssl

    # Channel & triage reference sync on tag rename (PUT /api/assets/{id})
    ch_res = client.post(
        "/api/channels",
        json={
            "platform": "discord",
            "name": "Tag Sync Channel",
            "enabled": True,
            "asset_tags": ["web_01", "web001"],
            "config": {"webhook_url": "https://discord.com/api/webhooks/10/sync"},
        },
    )
    assert ch_res.status_code == 201
    ch_id = ch_res.json()["id"]

    # Seed triage rows for web_01 (and test conflict when target already exists on a second CVE)
    with isolated_db.connection() as conn:
        conn.execute(
            "INSERT INTO cve_asset_triage (cve_id, asset_tag, status, note, updated_by, updated_at) VALUES ('CVE-2026-8001', 'web_01', 'patched', 'done', 'admin', '2026-12-10T00:00:00')"
        )
        conn.execute(
            "INSERT INTO cve_asset_triage (cve_id, asset_tag, status, note, updated_by, updated_at) VALUES ('CVE-2026-8002', 'web_01', 'open', 'old', 'admin', '2026-12-10T00:00:00')"
        )
        conn.execute(
            "INSERT INTO cve_asset_triage (cve_id, asset_tag, status, note, updated_by, updated_at) VALUES ('CVE-2026-8002', 'web-01-renamed', 'backported', 'keep', 'admin', '2026-12-10T00:00:00')"
        )

    # Empty/duplicate rename rejected with 400
    assert client.put(f"/api/assets/{web_01_id}", json={"tag": "   "}).status_code == 400
    assert client.put(f"/api/assets/{web_01_id}", json={"tag": "web001"}).status_code == 400

    # Rename web_01 -> web-01-renamed
    upd = client.put(f"/api/assets/{web_01_id}", json={"tag": "web-01-renamed"})
    assert upd.status_code == 200
    assert upd.json()["tag"] == "web-01-renamed"

    # Channel asset_tags updated
    ch_after = next(c for c in client.get("/api/channels").json() if c["id"] == ch_id)
    assert ch_after["asset_tags"] == ["web-01-renamed", "web001"]

    # Triage rows synced cleanly without UNIQUE constraint errors
    triage_rows = {
        r["cve_id"]: r
        for r in client.get("/api/triage?asset_tag=web-01-renamed").json()["items"]
    }
    assert triage_rows["CVE-2026-8001"]["status"] == "patched"
    assert triage_rows["CVE-2026-8002"]["status"] == "backported"
    assert client.get("/api/triage?asset_tag=web_01").json()["total"] == 0


# =====================================================================
# 9. list_detected_cves Cache Invalidation & Log Retention Cleanup
# =====================================================================


def test_list_detected_cves_cache_invalidation_and_log_retention_cleanup(client, isolated_db, monkeypatch):
    # Ensure count_impacted_cves_by_tag keeps backward-compatible (dict, int) tuple signature
    counts_dict, total_cves = count_impacted_cves_by_tag()
    assert isinstance(counts_dict, dict)
    assert isinstance(total_cves, int)

    asset_res = client.post("/api/assets", json={"tag": "cache-srv", "rpm_text": "openssl-3.0.7-1.el9.x86_64"})
    assert asset_res.status_code == 201
    asset_id = asset_res.json()["id"]

    art_id = _seed_feed_article_and_cve(tag_a="cache-srv", tag_b="cache-srv", cve_id="CVE-2026-9001")

    # Mutating returned items must NOT corrupt the internal cache
    first = list_detected_cves()
    assert len(first) == 1
    first[0]["affected_tags"].append("CORRUPTED")
    first[0]["triage_by_tag"]["cache-srv"]["status"] = "hacked"

    second = list_detected_cves()
    assert second[0]["affected_tags"] == ["cache-srv"]
    assert second[0]["triage_by_tag"]["cache-srv"]["status"] == "open"

    # Second call with same state hits in-memory cache without re-running _load_enabled_profiles
    load_calls = 0
    orig_load = cve_service._load_enabled_profiles

    def spy_load():
        nonlocal load_calls
        load_calls += 1
        return orig_load()

    monkeypatch.setattr(cve_service, "_load_enabled_profiles", spy_load)
    _ = list_detected_cves()
    assert load_calls == 0  # cache hit!

    # 1. Mutation on cve_asset_triage invalidates cache
    client.post(
        "/api/triage/bulk",
        json={"cve_ids": ["CVE-2026-9001"], "asset_tags": ["cache-srv"], "status": "patched"},
    )
    after_triage = list_detected_cves()
    assert load_calls == 1
    assert after_triage[0]["triage_status"] == "resolved"

    # 2. Mutation on cve_cache invalidates cache
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-9001",
            "cvss_score": 4.0,
            "cvss_severity": "MEDIUM",
            "description": "downgraded",
            "affected_products": [
                {"vendor": "openssl", "product": "openssl", "version": "*", "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.14"}
            ],
            "references": [],
            "ai_summary": "updated",
            "source": "NVD API 2.0",
            "published_at": "2026-12-10T09:00:00+00:00",
        }
    )
    after_cve_cache = list_detected_cves()
    assert load_calls == 2
    assert after_cve_cache[0]["cvss_severity"] == "MEDIUM"

    # 3. Mutation on assets (import/delete/update) invalidates cache
    client.post(
        f"/api/assets/{asset_id}/import-rpm",
        json={"rpm_text": "openssl-3.0.20-1.el9.x86_64", "replace_existing": True},
    )
    after_asset = list_detected_cves()
    assert load_calls == 3
    assert after_asset[0]["affected_tags"] == []

    # 4. Mutation on articles / feed delete invalidates cache
    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT feed_id FROM articles WHERE id = ?", (art_id,)).fetchone()["feed_id"]
    assert client.delete(f"/api/feeds/{feed_id}").status_code == 200
    after_feed_del = list_detected_cves()
    assert load_calls == 4
    # Article gone -> article_count becomes 0 (only cve_cache remains)
    assert after_feed_del[0]["article_count"] == 0

    # --- Log retention cleanup ---
    now = datetime.now(timezone.utc)
    old_ops_ts = (now - timedelta(days=120)).replace(microsecond=0).isoformat()
    recent_ops_ts = (now - timedelta(days=5)).replace(microsecond=0).isoformat()
    old_sec_ts = (now - timedelta(days=400)).replace(microsecond=0).isoformat()
    recent_sec_ts = (now - timedelta(days=10)).replace(microsecond=0).isoformat()

    with isolated_db.connection() as conn:
        conn.execute("DELETE FROM delivery_logs")
        conn.execute("DELETE FROM sync_logs")
        conn.execute("DELETE FROM bot_command_logs")
        conn.execute("DELETE FROM auth_logs")
        conn.execute("DELETE FROM audit_logs")

        for ts in (old_ops_ts, recent_ops_ts):
            conn.execute(
                "INSERT INTO delivery_logs (channel_name, platform, target_title, status, sent_at) VALUES ('ch', 'discord', 't', 'sent', ?)",
                (ts,),
            )
            conn.execute(
                "INSERT INTO sync_logs (feed_name, status, created_at) VALUES ('f', 'ok', ?)",
                (ts,),
            )
            conn.execute(
                "INSERT INTO bot_command_logs (platform, command, raw_text, status, created_at) VALUES ('telegram', 'status', '/status', 'ok', ?)",
                (ts,),
            )
        for ts in (old_sec_ts, recent_sec_ts):
            conn.execute(
                "INSERT INTO auth_logs (event_type, username, status, created_at) VALUES ('login', 'admin', 'success', ?)",
                (ts,),
            )
            conn.execute(
                "INSERT INTO audit_logs (actor, action, resource_type, created_at) VALUES ('admin', 'test', 'test', ?)",
                (ts,),
            )

    # 0 retention days skips cleanup
    res_zero = cleanup_old_logs(ops_days=0, security_days=0)
    assert res_zero["total_deleted"] == 0

    # Default retention (90 ops / 365 security) via POST /api/logs/cleanup deletes only old rows and records audit log
    cleanup_res = client.post("/api/logs/cleanup").json()
    assert cleanup_res["ok"] is True
    assert cleanup_res["delivery_logs"] == 1
    assert cleanup_res["sync_logs"] == 1
    assert cleanup_res["bot_command_logs"] == 1
    assert cleanup_res["auth_logs"] == 1
    assert cleanup_res["audit_logs"] == 1
    assert cleanup_res["total_deleted"] == 5

    with isolated_db.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM delivery_logs").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM sync_logs").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM bot_command_logs").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM auth_logs").fetchone()[0] == 1
        # 1 recent + 1 newly written logs.retention_cleanup audit row
        audit_actions = [r["action"] for r in conn.execute("SELECT action FROM audit_logs").fetchall()]
        assert "logs.retention_cleanup" in audit_actions
        assert len(audit_actions) == 2


# =====================================================================
# 10. PUBLIC_BASE_URL Deep Links, Sanitization & Settings Validation
# =====================================================================


@pytest.mark.asyncio
async def test_public_base_url_deep_links_sanitization_and_settings_validation(client, isolated_db):
    # Settings validation
    assert client.put("/api/settings", json={"public_base_url": "javascript:alert(1)"}).status_code == 400
    assert client.put("/api/settings", json={"log_retention_days_ops": -1}).status_code == 400
    assert client.put("/api/settings", json={"log_retention_days_security": -5}).status_code == 400

    # BUG-1 regression: reject control/whitespace chars, markup/quote/backslash delimiters, and missing hostnames
    bad_urls = (
        "https://vuln.example.com/a\r\nX-Injected: 1",
        "https://vuln.example.com/path with spaces",
        "https://vuln.example.com/a\tb",
        "https://vuln.example.com/a|b",
        "https://vuln.example.com/a<b",
        "https://vuln.example.com/a>b",
        'https://vuln.example.com/a"b',
        "https://vuln.example.com/a`b",
        "https://vuln.example.com/a\\b",
        "https://",
    )
    for bad_url in bad_urls:
        assert sanitize_http_url(bad_url) == "", f"sanitize_http_url should reject {bad_url!r}"
        with pytest.raises(ValueError):
            validate_http_url(bad_url)
        assert client.put("/api/settings", json={"public_base_url": bad_url}).status_code == 400

    # Valid URLs including parentheses & query strings remain accepted
    assert (
        sanitize_http_url("https://en.wikipedia.org/wiki/Foo_(bar)?a=1&b=2")
        == "https://en.wikipedia.org/wiki/Foo_(bar)?a=1&b=2"
    )
    assert (
        validate_http_url("https://en.wikipedia.org/wiki/Foo_(bar)?a=1&b=2")
        == "https://en.wikipedia.org/wiki/Foo_(bar)?a=1&b=2"
    )

    upd = client.put(
        "/api/settings",
        json={
            "public_base_url": "https://vuln.example.com/",
            "log_retention_days_ops": 3,      # clamped to min 7
            "log_retention_days_security": 5000,  # clamped to max 3650
        },
    )
    assert upd.status_code == 200
    body = upd.json()
    assert body["public_base_url"] == "https://vuln.example.com"
    assert body["log_retention_days_ops"] == 7
    assert body["log_retention_days_security"] == 3650
    assert isolated_db.get_public_base_url() == "https://vuln.example.com"

    # Unsafe value directly in DB is sanitized to ""
    isolated_db.set_setting("public_base_url", "javascript:alert(1)")
    assert isolated_db.get_public_base_url() == ""
    isolated_db.set_setting("public_base_url", "https://vuln.example.com")

    # 1. Article with CVE -> /cve/<CVE>
    art_cve = {
        "title": "OpenSSL Advisory",
        "link": "https://knvd.krcert.or.kr/1",
        "source_group": "보호나라",
        "published_at": "2026-12-10T09:00:00",
        "cve_ids": "CVE-2026-5555",
        "affected_assets": [{"tag": "web-01", "matches": [{"product": "openssl", "version": "3.0.7"}]}],
    }
    tg_art = build_telegram_article_html(art_cve, public_base_url="https://vuln.example.com")
    dc_art = build_discord_article_payload(art_cve, public_base_url="https://vuln.example.com")
    sy_art = build_synology_article_text(art_cve, public_base_url="https://vuln.example.com")
    assert 'href="https://vuln.example.com/cve/CVE-2026-5555"' in tg_art
    assert any("https://vuln.example.com/cve/CVE-2026-5555" in f["value"] for f in dc_art["embeds"][0]["fields"])
    assert "<https://vuln.example.com/cve/CVE-2026-5555|" in sy_art

    # 2. Article without CVE but with impacted asset -> /?asset=<tag>
    art_asset = {
        "title": "Nginx Advisory",
        "link": "https://knvd.krcert.or.kr/2",
        "source_group": "보호나라",
        "published_at": "2026-12-10T09:00:00",
        "cve_ids": "",
        "affected_assets": [{"tag": "web prod/01", "matches": [{"product": "nginx", "version": "1.24.0"}]}],
    }
    tg_asset = build_telegram_article_html(art_asset)
    dc_asset = build_discord_article_payload(art_asset)
    sy_asset = build_synology_article_text(art_asset)
    assert "https://vuln.example.com/?asset=web%20prod%2F01" in tg_asset
    assert any("https://vuln.example.com/?asset=web%20prod%2F01" in f["value"] for f in dc_asset["embeds"][0]["fields"])
    assert "https://vuln.example.com/?asset=web%20prod%2F01" in sy_asset

    # 3. CVE report deep links & sanitization of unsafe public_base_url override
    cve_payload = {"cve_id": "CVE-2026-5555", "cvss_score": 8.0, "cvss_severity": "HIGH", "affected_assets": []}
    tg_cve = build_telegram_cve_html(cve_payload, public_base_url="https://vuln.example.com")
    dc_cve = build_discord_cve_payload(cve_payload, public_base_url="https://vuln.example.com")
    sy_cve = build_synology_cve_text(cve_payload, public_base_url="https://vuln.example.com")
    assert "https://vuln.example.com/cve/CVE-2026-5555" in tg_cve
    assert any("https://vuln.example.com/cve/CVE-2026-5555" in f["value"] for f in dc_cve["embeds"][0]["fields"])
    assert "https://vuln.example.com/cve/CVE-2026-5555" in sy_cve

    # Unsafe public_base_url never produces javascript: link
    tg_unsafe = build_telegram_article_html(art_cve, public_base_url="javascript:alert(1)")
    dc_unsafe = build_discord_cve_payload(cve_payload, public_base_url="javascript:alert(1)")
    sy_unsafe = build_synology_cve_text(cve_payload, public_base_url="data:text/html,evil")
    assert "javascript:" not in tg_unsafe
    assert "javascript:" not in json.dumps(dc_unsafe)
    assert "data:text/html" not in sy_unsafe

    # 4. /cve bot command includes deep link when public_base_url is set
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-5555",
            "cvss_score": 8.0,
            "cvss_severity": "HIGH",
            "description": "test",
            "affected_products": [],
            "references": [],
            "ai_summary": "- summary",
            "source": "NVD API 2.0",
            "published_at": "2026-12-10T09:00:00",
        }
    )
    cmd_tg = await handle_bot_command("/cve CVE-2026-5555", fmt="telegram")
    cmd_dc = await handle_bot_command("!cve CVE-2026-5555", fmt="discord")
    cmd_sy = await handle_bot_command("!cve CVE-2026-5555", fmt="synology")
    assert "https://vuln.example.com/cve/CVE-2026-5555" in cmd_tg
    assert "https://vuln.example.com/cve/CVE-2026-5555" in cmd_dc
    assert "https://vuln.example.com/cve/CVE-2026-5555" in cmd_sy


# =====================================================================
# 11. /favicon.svg & Strict CSP Preservation
# =====================================================================


def test_favicon_svg_and_strict_csp(client):
    fav = client.get("/favicon.svg")
    assert fav.status_code == 200
    assert fav.headers.get("content-type", "").startswith("image/svg+xml")
    assert "<svg" in fav.text
    assert "script-src 'self'" in fav.headers.get("content-security-policy", "")
    assert "default-src 'self'" in fav.headers.get("content-security-policy", "")
    # Unknown static/non-SPA routes remain 404
    assert client.get("/robots.txt").status_code == 404


def test_wildcard_and_regex_search_across_cve_articles_packages_and_cve_kpis(client, isolated_db):
    r1 = client.post("/api/assets", json={"tag": "gpu-ccvm", "rpm_text": "openssl-3.0.7-1.el9.x86_64"})
    r2 = client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "nginx-1.24.0-1.el9.x86_64"})
    r3 = client.post("/api/assets", json={"tag": "web-prod-01", "rpm_text": "postgresql-16.2-1.el9.x86_64"})
    assert r1.status_code == 201 and r2.status_code == 201 and r3.status_code == 201
    gpu1_id = r1.json()["id"]

    # Seed 3 distinct CVEs impacting gpu-ccvm, gpu1, and web-prod-01 respectively
    _seed_feed_article_and_cve(
        tag_a="gpu-ccvm",
        tag_b="gpu-ccvm",
        cve_id="CVE-2026-7101",
        cvss_score=9.8,
        cvss_severity="CRITICAL",
    )
    with isolated_db.connection() as conn:
        feed_id = conn.execute("SELECT id FROM feeds LIMIT 1").fetchone()["id"]
        conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, 'guid-7102', 'Nginx 보안 업데이트 (CVE-2026-7102)', 'https://example.com/7102',
                      'nginx vulnerability', '', '2026-12-11T00:00:00+00:00', '2026-12-11T00:00:00+00:00',
                      1, '긴급', 'CVE-2026-7102', ?)
            """,
            (
                feed_id,
                json.dumps([{"tag": "gpu1", "matches": [{"product": "nginx", "package": "nginx-1.24.0-1.el9", "version": "1.24.0"}]}]),
            ),
        )
        conn.execute(
            """
            INSERT INTO articles (
                feed_id, guid_hash, title, link, raw_summary, ai_summary,
                published_at, fetched_at, is_urgent, matched_keywords, cve_ids, affected_assets_json
            ) VALUES (?, 'guid-7103', 'PostgreSQL 권고 (CVE-2026-7103)', 'https://example.com/7103',
                      'pg issue', '', '2026-12-11T01:00:00+00:00', '2026-12-11T01:00:00+00:00',
                      0, '', 'CVE-2026-7103', ?)
            """,
            (
                feed_id,
                json.dumps([{"tag": "web-prod-01", "matches": [{"product": "postgresql", "package": "postgresql-16.2-1.el9", "version": "16.2"}]}]),
            ),
        )
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-7102",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "description": "nginx vuln",
            "affected_products": [{"vendor": "f5", "product": "nginx", "version": "*", "versionStartIncluding": "1.20.0", "versionEndExcluding": "1.26.0"}],
            "references": [],
            "ai_summary": "",
            "source": "NVD API 2.0",
            "published_at": "2026-12-11T00:00:00+00:00",
        }
    )
    cve_service._save_cve_cache(
        {
            "cve_id": "CVE-2026-7103",
            "cvss_score": 5.0,
            "cvss_severity": "MEDIUM",
            "description": "pg vuln",
            "affected_products": [{"vendor": "postgresql", "product": "postgresql", "version": "*", "versionStartIncluding": "16.0", "versionEndExcluding": "16.5"}],
            "references": [],
            "ai_summary": "",
            "source": "NVD API 2.0",
            "published_at": "2026-12-11T01:00:00+00:00",
        }
    )

    # 1. Wildcard 'gpu*' in /api/cve?search=gpu* MUST match BOTH gpu-ccvm and gpu1 (and exclude web-prod-01)
    res_wc = client.get("/api/cve?search=gpu*")
    assert res_wc.status_code == 200
    assert {it["cve_id"] for it in res_wc.json()} == {"CVE-2026-7101", "CVE-2026-7102"}

    # 2. Regex '/^gpu(1|-ccvm)$/' in /api/cve?search=... also matches both, while invalid mid-typing '/[bad/' returns [] cleanly
    res_re = client.get("/api/cve", params={"search": "/^gpu(1|-ccvm)$/"})
    assert res_re.status_code == 200
    assert {it["cve_id"] for it in res_re.json()} == {"CVE-2026-7101", "CVE-2026-7102"}

    res_bad_re = client.get("/api/cve", params={"search": "/[unclosed/"})
    assert res_bad_re.status_code == 200
    assert res_bad_re.json() == []

    # 3. Wildcard 'gpu*' in /api/articles?search=gpu* matches both gpu-ccvm and gpu1 articles
    art_wc = client.get("/api/articles?search=gpu*")
    assert art_wc.status_code == 200
    assert art_wc.json()["total"] == 2

    # 4. Wildcard 'open*' in /api/assets/{id}/packages?search=open* matches openssl
    pkg_wc = client.get(f"/api/assets/{gpu1_id}/packages?search=open*")
    assert pkg_wc.status_code == 200
    assert len(pkg_wc.json()) == 1
    assert pkg_wc.json()[0]["normalized_product"] == "openssl"

    # 5. /api/stats exposes CVE KPI breakdown and SPA HTML/CSS contain #cve-kpi-grid and .sidebar-collapsed
    st = client.get("/api/stats").json()
    assert st["total_detected_cves"] == 3
    assert st["critical_cves"] == 1
    assert st["high_cves"] == 1
    html_res = client.get("/")
    assert 'id="cve-kpi-grid"' in html_res.text
    css_res = client.get("/static/css/styles.css")
    assert ".sidebar-collapsed" in css_res.text
