from __future__ import annotations

import pytest

from app.services.cve_service import extract_cve_ids, lookup_and_summarize_cve, parse_nvd_response

SAMPLE_NVD_JSON = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-3094",
                "published": "2024-03-29T17:15:19.000",
                "descriptions": [
                    {
                        "lang": "en",
                        "value": "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0.",
                    }
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                            },
                        }
                    ]
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-506"}]}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:tukaani:xz:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "5.6.0",
                                        "versionEndIncluding": "5.6.1",
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3094"}],
            }
        }
    ]
}


def test_extract_cve_ids():
    ids = extract_cve_ids("권고: cve-2024-3094 및 CVE-2024-5535, 중복 CVE-2024-3094")
    assert ids == ["CVE-2024-3094", "CVE-2024-5535"]


def test_parse_nvd_response():
    parsed = parse_nvd_response("CVE-2024-3094", SAMPLE_NVD_JSON)
    assert parsed is not None
    assert parsed["cvss_score"] == 10.0
    assert parsed["cvss_severity"] == "CRITICAL"
    assert "CWE-506" in parsed["cwe_ids"]
    assert parsed["affected_products"][0]["product"] == "xz"


@pytest.mark.asyncio
async def test_cve_lookup_caching_and_fallback_summary(isolated_db, monkeypatch):
    calls = {"nvd": 0}

    async def fake_fetch(cve_id: str):
        calls["nvd"] += 1
        return parse_nvd_response(cve_id, SAMPLE_NVD_JSON)

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch)

    res1 = await lookup_and_summarize_cve("cve-2024-3094")
    assert res1["cve_id"] == "CVE-2024-3094"
    assert res1["cvss_score"] == 10.0
    assert res1["from_cache"] is False
    assert "CRITICAL" in res1["ai_summary"]
    assert calls["nvd"] == 1

    # Second lookup uses SQLite cache
    res2 = await lookup_and_summarize_cve("CVE-2024-3094")
    assert res2["from_cache"] is True
    assert calls["nvd"] == 1


@pytest.mark.asyncio
async def test_batch_cvss_and_batch_summarize(isolated_db, monkeypatch):
    from app.services.cve_service import cve_batch_manager, list_detected_cves

    async def fake_fetch(cve_id: str):
        return parse_nvd_response(cve_id, SAMPLE_NVD_JSON)

    monkeypatch.setattr("app.services.cve_service.fetch_external_cve", fake_fetch)

    # 1. Batch CVSS only (no summary generated)
    st1 = cve_batch_manager.start(mode="cvss", cve_ids=["CVE-2024-3094"], delay_seconds=0)
    assert st1["total"] == 1
    if cve_batch_manager._task:
        await cve_batch_manager._task
    done1 = cve_batch_manager.get_status()
    assert done1["running"] is False
    assert done1["succeeded"] == 1

    cves = list_detected_cves()
    item = next(c for c in cves if c["cve_id"] == "CVE-2024-3094")
    assert item["cvss_score"] == 10.0
    assert item["cvss_severity"] == "CRITICAL"
    assert item["has_summary"] is False

    # 2. Batch summarize picks up CVE-2024-3094 (since has_summary is False)
    st2 = cve_batch_manager.start(mode="summarize", delay_seconds=0)
    assert st2["total"] == 1
    if cve_batch_manager._task:
        await cve_batch_manager._task
    done2 = cve_batch_manager.get_status()
    assert done2["succeeded"] == 1

    cves_after = list_detected_cves()
    item_after = next(c for c in cves_after if c["cve_id"] == "CVE-2024-3094")
    assert item_after["has_summary"] is True

    # 3. Date-range & force refresh filtering
    from app.services.cve_service import _save_cve_cache

    _save_cve_cache(
        {
            "cve_id": "CVE-2026-10001",
            "cvss_score": 5.0,
            "cvss_severity": "MEDIUM",
            "description": "Nov CVE",
            "affected_products": [],
            "references": [],
            "ai_summary": "- old",
            "source": "NVD",
            "published_at": "2026-11-15T00:00:00",
        }
    )
    _save_cve_cache(
        {
            "cve_id": "CVE-2026-10002",
            "cvss_score": 6.0,
            "cvss_severity": "MEDIUM",
            "description": "Dec CVE",
            "affected_products": [],
            "references": [],
            "ai_summary": "- old",
            "source": "NVD",
            "published_at": "2026-12-05T00:00:00",
        }
    )
    st_date = cve_batch_manager.start(
        mode="cvss",
        force=True,
        date_from="2026-12-01",
        date_to="2026-12-10",
        delay_seconds=0,
    )
    assert st_date["total"] == 1
    if cve_batch_manager._task:
        await cve_batch_manager._task
    assert cve_batch_manager.get_status()["succeeded"] == 1


def test_parse_redhat_and_cveorg_adp_cvss():
    from app.services.cve_service import parse_cveorg_response, parse_redhat_response

    rh = parse_redhat_response(
        "CVE-2026-98232",
        {
            "threat_severity": "Important",
            "cvss3": {
                "cvss3_base_score": "8.4",
                "cvss3_scoring_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            },
            "cwe": "CWE-787",
            "details": ["Out-of-bounds stack access in scsi_cdl_enable()"],
        },
    )
    assert rh is not None
    assert rh["cvss_score"] == 8.4
    assert rh["cvss_severity"] == "HIGH"
    assert rh["cwe_ids"] == "CWE-787"

    adp_parsed = parse_cveorg_response(
        "CVE-2026-11111",
        {
            "containers": {
                "cna": {"descriptions": [{"lang": "en", "value": "Test vuln"}]},
                "adp": [
                    {
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "baseScore": 7.8,
                                    "baseSeverity": "HIGH",
                                    "vectorString": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ]
                    }
                ],
            }
        },
    )
    assert adp_parsed is not None
    assert adp_parsed["cvss_score"] == 7.8
    assert adp_parsed["cvss_severity"] == "HIGH"
