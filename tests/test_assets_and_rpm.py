from __future__ import annotations

from app.services.asset_matcher import (
    build_asset_impact_groups,
    compare_versions,
    format_asset_impact_report,
    is_version_in_range,
    match_cve_against_assets,
    match_text_against_assets,
)
from app.services.rpm_parser import parse_rpm_list

SAMPLE_RPM_CCVM = """
openssl-3.0.7-27.el9_4.x86_64
openssl-libs-3.0.7-27.el9_4.x86_64
openssh-server-8.7p1-38.el9.x86_64
httpd-2.4.57-8.el9.x86_64
kernel-core-5.14.0-427.13.1.el9_4.x86_64
gpg-pubkey-3228467c-613798eb
basesystem-11-13.el9.noarch
"""

SAMPLE_RPM_SCVM = """
nginx-1.20.1-14.el9.x86_64
postgresql15-server-15.6-1PGDG.rhel9.x86_64
"""


def test_parse_rpm_list():
    parsed = parse_rpm_list(SAMPLE_RPM_CCVM)
    names = {p.package_name for p in parsed}
    products = {p.normalized_product for p in parsed}

    assert "openssl" in names
    assert "gpg-pubkey" not in products
    assert {"openssl", "openssh", "httpd", "kernel"}.issubset(products)

    openssl_pkg = next(p for p in parsed if p.package_name == "openssl")
    assert openssl_pkg.version == "3.0.7"
    assert openssl_pkg.arch == "x86_64"


def test_version_range_comparison():
    assert compare_versions("3.0.7", "3.0.12") == -1
    assert compare_versions("8.7p1", "8.7p1") == 0
    assert is_version_in_range("3.0.7", version_start_including="3.0.0", version_end_excluding="3.0.14") is True
    assert is_version_in_range("3.0.15", version_start_including="3.0.0", version_end_excluding="3.0.14") is False


def test_asset_profile_api_and_impact_matching(client):
    # Create v4.0.1-ccvm and v4.0.2-scvm profiles
    r1 = client.post(
        "/api/assets",
        json={"tag": "v4.0.1-ccvm", "description": "CCVM", "rpm_text": SAMPLE_RPM_CCVM},
    )
    assert r1.status_code == 201
    assert r1.json()["package_count"] == 6  # gpg-pubkey skipped

    r2 = client.post(
        "/api/assets",
        json={"tag": "v4.0.2-scvm", "description": "SCVM", "rpm_text": SAMPLE_RPM_SCVM},
    )
    assert r2.status_code == 201

    # Advisory mentioning Apache HTTP Server should match v4.0.1-ccvm (via httpd alias) ONLY
    impacts = match_text_against_assets("[보안공지] Apache HTTP Server 원격 코드 실행 취약점 보안 업데이트")
    tags = [i["tag"] for i in impacts]
    assert tags == ["v4.0.1-ccvm"]
    assert impacts[0]["matches"][0]["product"] == "httpd"

    # Advisory mentioning Nginx should match v4.0.2-scvm ONLY
    impacts_nginx = match_text_against_assets("Nginx HTTP/3 처리 취약점 공지")
    assert [i["tag"] for i in impacts_nginx] == ["v4.0.2-scvm"]

    # CVE version range check: OpenSSL < 3.0.14 affects v4.0.1-ccvm (installed 3.0.7)
    cve_vuln = {
        "cve_id": "CVE-2024-5535",
        "description": "OpenSSL buffer overread",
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
    }
    cve_impacts = match_cve_against_assets(cve_vuln)
    assert len(cve_impacts) == 1
    assert cve_impacts[0]["tag"] == "v4.0.1-ccvm"
    assert cve_impacts[0]["matches"][0]["match_type"] == "version_range"

    # CVE affecting OpenSSL 1.1.1 only should NOT match 3.0.7 via CPE version range
    cve_old = {
        "cve_id": "CVE-2023-0001",
        "description": "Legacy issue",
        "affected_products": [
            {
                "vendor": "openssl",
                "product": "openssl",
                "version": "*",
                "versionStartIncluding": "1.1.1",
                "versionEndExcluding": "1.1.1w",
            }
        ],
    }
    assert match_cve_against_assets(cve_old) == []


def test_negation_context_prevents_postfix_false_positive(client):
    rpm_gpu1 = """
openssl-fips-provider-3.5.1-7.el9_7.x86_64
openssl-3.5.1-7.el9_7.x86_64
postfix-3.5.25-1.el9.x86_64
"""
    res = client.post("/api/assets", json={"tag": "gpu1", "rpm_text": rpm_gpu1})
    assert res.status_code == 201

    cve_dane = {
        "cve_id": "CVE-2026-84786",
        "description": (
            "A DANE-enabled TLS client using OpenSSL's DANE API may crash. "
            "For example, the Postfix MTA is not affected, while the Exim MTA does not at present use OpenSSL's DANE implementation. "
            "FIPS impact: no."
        ),
        "affected_products": [],
    }
    impacts = match_cve_against_assets(cve_dane)
    assert len(impacts) == 1
    assert impacts[0]["tag"] == "gpu1"
    matched_products = [m["product"] for m in impacts[0]["matches"]]
    assert "openssl" in matched_products
    assert "postfix" not in matched_products
    # Canonical 'openssl' package should be preferred over 'openssl-fips-provider'
    assert impacts[0]["matches"][0]["package_name"] == "openssl"


def test_grouped_multi_asset_version_range_and_update_advice(client):
    client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"})
    client.post("/api/assets", json={"tag": "gpu2", "rpm_text": "openssl-3.5.3-7.el9_7.x86_64"})
    client.post("/api/assets", json={"tag": "gpu3", "rpm_text": "openssl-3.5.12-1.el9_7.x86_64"})

    cve = {
        "cve_id": "CVE-2026-84786",
        "description": "OpenSSL DANE TLS client NULL pointer dereference.",
        "affected_products": [
            {
                "vendor": "openssl",
                "product": "openssl",
                "version": "3.5.0",
                "versionStartIncluding": "3.5.0",
                "versionEndExcluding": "3.5.10",
                "range_label": ">= 3.5.0 < 3.5.10",
            }
        ],
    }
    impacts = match_cve_against_assets(cve)
    # gpu3 (3.5.12 >= 3.5.10) must NOT be flagged!
    assert [i["tag"] for i in impacts] == ["gpu1", "gpu2"]

    groups = build_asset_impact_groups(impacts)
    assert len(groups) == 1
    assert len(groups[0]["entries"]) == 2

    report = format_asset_impact_report(impacts)
    assert "gpu1: openssl-3.5.1-7.el9_7.x86_64 사용중 (3.5.0 <= 3.5.1 < 3.5.10)" in report
    assert "gpu2: openssl-3.5.3-7.el9_7.x86_64 사용중 (3.5.0 <= 3.5.3 < 3.5.10)" in report
    assert "OpenSSL 3.5.0 이상 3.5.10 미만에 해당. 3.5.10 이상 업데이트 필요" in report


def test_asset_export_endpoints(client):
    r = client.post(
        "/api/assets",
        json={
            "tag": "gpu1",
            "description": "GPU Node",
            "rpm_text": "openssl-3.5.1-7.el9_7.x86_64\nnginx-1.20.1-14.el9.x86_64",
        },
    )
    assert r.status_code == 201
    pid = r.json()["id"]

    # Single profile TXT (rpm -qa)
    txt = client.get(f"/api/assets/{pid}/export?format=txt")
    assert txt.status_code == 200
    assert "openssl-3.5.1-7.el9_7.x86_64" in txt.text
    assert "gpu1_rpm_qa.txt" in txt.headers["content-disposition"]

    # Single profile CSV (UTF-8 BOM)
    csv_res = client.get(f"/api/assets/{pid}/export?format=csv")
    assert csv_res.status_code == 200
    assert csv_res.content.startswith(b"\xef\xbb\xbf")
    assert "gpu1,openssl,openssl,3.5.1" in csv_res.content.decode("utf-8-sig")

    # Single profile JSON
    js_res = client.get(f"/api/assets/{pid}/export?format=json")
    assert js_res.status_code == 200
    assert js_res.json()["tag"] == "gpu1"
    assert len(js_res.json()["packages"]) == 2

    # Export all JSON & CSV
    all_js = client.get("/api/assets/export/all?format=json")
    assert all_js.status_code == 200
    assert all_js.json()["profile_count"] == 1

    all_csv = client.get("/api/assets/export/all?format=csv")
    assert all_csv.status_code == 200
    assert "nginx-1.20.1-14.el9.x86_64" in all_csv.content.decode("utf-8-sig")


def test_non_rpm_stack_parsing_and_spring_boot_matching(client):
    stack_text = """
spring-boot-4.1.1
spring-framework:6.2.3
django==5.1.2
next@15.1.0
Apache Tomcat 10.1.28
"""
    parsed = parse_rpm_list(stack_text)
    by_prod = {p.normalized_product: p for p in parsed}

    assert by_prod["spring-boot"].version == "4.1.1"
    assert by_prod["spring-framework"].version == "6.2.3"
    assert by_prod["django"].version == "5.1.2"
    assert by_prod["next.js"].version == "15.1.0"
    assert by_prod["tomcat"].version == "10.1.28"

    client.post("/api/assets", json={"tag": "app-svc", "rpm_text": stack_text})

    cve_spring = {
        "cve_id": "CVE-2026-99999",
        "description": "Spring Boot remote vulnerability",
        "affected_products": [
            {
                "vendor": "vmware",
                "product": "spring_boot",
                "version": "*",
                "versionStartIncluding": "4.1.0",
                "versionEndExcluding": "4.1.5",
                "range_label": ">= 4.1.0 < 4.1.5",
            }
        ],
    }
    impacts = match_cve_against_assets(cve_spring)
    assert len(impacts) == 1
    assert impacts[0]["tag"] == "app-svc"
    report = format_asset_impact_report(impacts)
    assert "app-svc: spring-boot-4.1.1 사용중 (4.1.0 <= 4.1.1 < 4.1.5)" in report
    assert "Spring Boot 4.1.0 이상 4.1.5 미만에 해당. 4.1.5 이상 업데이트 필요" in report


def test_asset_impacted_cve_count_and_filter(client):
    from app.services.cve_service import _save_cve_cache

    client.post("/api/assets", json={"tag": "gpu1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64"})
    client.post("/api/assets", json={"tag": "gpu3", "rpm_text": "openssl-3.5.12-1.el9_7.x86_64"})

    _save_cve_cache(
        {
            "cve_id": "CVE-2026-84786",
            "cvss_score": 7.5,
            "cvss_severity": "HIGH",
            "description": "OpenSSL DANE crash",
            "affected_products": [
                {
                    "vendor": "openssl",
                    "product": "openssl",
                    "version": "*",
                    "versionStartIncluding": "3.5.0",
                    "versionEndExcluding": "3.5.10",
                }
            ],
            "references": [],
            "ai_summary": "- 요약",
            "source": "NVD API 2.0 + CVE.org",
            "published_at": "2026-11-18T12:17:00",
        }
    )

    profiles = {p["tag"]: p for p in client.get("/api/assets").json()}
    assert profiles["gpu1"]["impacted_cve_count"] == 1
    assert profiles["gpu3"]["impacted_cve_count"] == 0

    cves_gpu1 = client.get("/api/cve?asset_tag=gpu1").json()
    assert [c["cve_id"] for c in cves_gpu1] == ["CVE-2026-84786"]
    assert "openssl" in cves_gpu1[0]["affected_packages"]
    assert client.get("/api/cve?asset_tag=gpu3").json() == []


def test_structured_cpe_prevents_prose_false_positives(client):
    client.post(
        "/api/assets",
        json={
            "tag": "gpu1",
            "rpm_text": (
                "openssl-3.5.1-7.el9_7.x86_64\n"
                "expect-5.45.4-16.el9.x86_64\n"
                "python3-requests-2.25.1-8.el9.noarch\n"
                "httpd-2.4.57-8.el9.x86_64\n"
            ),
        },
    )
    # 1. OpenSSL CVE mentioning "expect" in English description must NOT match RPM 'expect'
    cve_openssl = {
        "cve_id": "CVE-2026-107493",
        "description": "Servers that expect a specific OpenSSL TLS extension may process malformed requests.",
        "affected_products": [
            {
                "vendor": "openssl",
                "product": "openssl",
                "version": "*",
                "versionStartIncluding": "3.5.0",
                "versionEndExcluding": "3.5.10",
            }
        ],
    }
    impacts = match_cve_against_assets(cve_openssl)
    assert len(impacts) == 1
    assert [m["product"] for m in impacts[0]["matches"]] == ["openssl"]

    # 2. Apache Struts CVE must NOT falsely match httpd on gpu1
    cve_struts = {
        "cve_id": "CVE-2026-133637",
        "description": "Apache Struts remote code execution.",
        "affected_products": [{"vendor": "apache", "product": "struts", "version": "*"}],
    }
    assert match_cve_against_assets(cve_struts) == []


def test_multibranch_linux_kernel_ranges_and_eol_branch(client):
    # CVE-2026-98232 scenario: multiple bounded branches starting at 6.5 plus mainline '< 7.3' (-> '>= 7.0 < 7.3')
    client.post("/api/assets", json={"tag": "el9-old", "rpm_text": "kernel-5.14.0-611.47.1.el9_7.x86_64"})
    client.post("/api/assets", json={"tag": "k66-patched", "rpm_text": "kernel-6.6.160-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "k615-out", "rpm_text": "kernel-6.15.0-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "k72-patched", "rpm_text": "kernel-7.2.9-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "k66-vuln", "rpm_text": "kernel-6.6.100-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "k71-vuln", "rpm_text": "kernel-7.1.0-1.el9.x86_64"})
    client.post("/api/assets", json={"tag": "k72-vuln", "rpm_text": "kernel-7.2.5-1.el9.x86_64"})

    cve_kernel = {
        "cve_id": "CVE-2026-98232",
        "description": "Linux kernel scsi_cdl_enable() out-of-bounds access",
        "affected_products": [
            # Git commit hash range from CVE.org MUST be ignored and never numerically compared to 5.14.0!
            {
                "vendor": "linux",
                "product": "linux",
                "version": "*",
                "versionStartIncluding": "1b22cfb14142aba7742d307c4f8d7006f919308c",
                "versionEndExcluding": "39491a1ae93054fea10b4030180e5c797b2c0343",
            },
            {"vendor": "linux", "product": "linux", "version": "*", "versionStartIncluding": "6.5", "versionEndExcluding": "6.6.158", "fixed_version": "6.6.158 이상"},
            {"vendor": "linux", "product": "linux", "version": "*", "versionStartIncluding": "6.12", "versionEndExcluding": "6.12.112", "fixed_version": "6.12.112 이상"},
            {"vendor": "linux", "product": "linux", "version": "*", "versionStartIncluding": "6.18", "versionEndExcluding": "6.18.54", "fixed_version": "6.18.54 이상"},
            {"vendor": "linux", "product": "linux", "version": "*", "versionStartIncluding": "7.2", "versionEndExcluding": "7.2.8", "fixed_version": "7.2.8 이상"},
            {"vendor": "linux", "product": "linux", "version": "*", "versionStartIncluding": None, "versionEndExcluding": "7.3", "fixed_version": "7.3 이상"},
        ],
    }

    impacts = match_cve_against_assets(cve_kernel)
    impacted_tags = {i["tag"]: i["matches"][0] for i in impacts}

    # 5.14.0 (< 6.5), 6.6.160 (patched 6.6), 6.15.0 (< 7.0), and 7.2.9 (patched 7.2) must NOT be flagged!
    assert "el9-old" not in impacted_tags
    assert "k66-patched" not in impacted_tags
    assert "k615-out" not in impacted_tags
    assert "k72-patched" not in impacted_tags

    # Vulnerable branches MUST match their exact sibling range & fixed version
    assert "k66-vuln" in impacted_tags
    assert "6.6.158" in impacted_tags["k66-vuln"]["update_advice"]
    assert "k71-vuln" in impacted_tags
    assert "7.0 <= 7.1.0 < 7.3" in impacted_tags["k71-vuln"]["version_inequality"]
    assert "7.3" in impacted_tags["k71-vuln"]["update_advice"]
    assert "k72-vuln" in impacted_tags
    assert "7.2.8" in impacted_tags["k72-vuln"]["update_advice"]

    # Contrast: Spring Boot legacy EOL branch '<= 2.7.35' (upper bound <= min_lower 3.0.0) MUST still match 2.7.10!
    client.post("/api/assets", json={"tag": "sb-eol", "rpm_text": "spring-boot-2.7.10"})
    cve_spring = {
        "cve_id": "CVE-2026-59414",
        "description": "Spring Boot vulnerability",
        "affected_products": [
            {"vendor": "vmware", "product": "spring_boot", "version": "*", "versionStartIncluding": "3.0.0", "versionEndIncluding": "3.4.18"},
            {"vendor": "vmware", "product": "spring_boot", "version": "*", "versionStartIncluding": None, "versionEndIncluding": "2.7.35", "fixed_version": "2.7.36(Enterprise)"},
        ],
    }
    sb_impacts = match_cve_against_assets(cve_spring)
    assert [i["tag"] for i in sb_impacts] == ["sb-eol"]


def test_asset_export_and_import_all_roundtrip(client):
    client.post("/api/assets", json={"tag": "gpu1", "description": "GPU 1", "rpm_text": "openssl-3.5.1-7.el9_7.x86_64\nspring-boot-4.1.1"})
    client.post("/api/assets", json={"tag": "gpu2", "description": "GPU 2", "rpm_text": "nginx-1.20.1-14.el9.x86_64"})

    exp = client.get("/api/assets/export/all?format=json")
    assert exp.status_code == 200
    backup_bytes = exp.content

    # Delete all profiles
    for prof in client.get("/api/assets").json():
        client.delete(f"/api/assets/{prof['id']}")
    assert client.get("/api/assets").json() == []

    # Import back in replace mode
    imp = client.post(
        "/api/assets/import/all",
        files={"file": ("vulnwatch_assets_backup.json", backup_bytes, "application/json")},
        data={"mode": "replace"},
    )
    assert imp.status_code == 200
    body = imp.json()
    assert body["imported_profiles"] == 2
    assert body["imported_packages"] == 3

    restored = {p["tag"]: p for p in client.get("/api/assets").json()}
    assert set(restored.keys()) == {"gpu1", "gpu2"}
    assert restored["gpu1"]["package_count"] == 2
    assert restored["gpu2"]["package_count"] == 1


def test_debian_dpkg_parsing_and_normalization():
    sample = """
Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name                         Version                   Architecture Description
+++-============================-=========================-============-====================================
ii  openssl                      3.0.15-1~deb12u1          amd64        Secure Sockets Layer toolkit
ii  openssh-server               1:9.2p1-2+deb12u3         amd64        secure shell (SSH) server
ii  libssl3:amd64                3.0.15-1~deb12u1          amd64        Secure Sockets Layer shared libraries
ii  linux-image-6.1.0-28-amd64   6.1.119-1                 amd64        Linux 6.1 for 64-bit PCs
ii  apache2                      2.4.62-1~deb12u2          amd64        Apache HTTP Server
hi  libc6:amd64                  2.36-9+deb12u9            amd64        GNU C Library: Shared libraries
rc  removed-pkg                  1.0.0-1                   amd64        Residual config should be skipped
linux-image-6.12.5-amd64\t6.12.5-1
nginx=1.22.1-9+deb12u1
Django==5.1.2
"""
    pkgs = parse_rpm_list(sample)
    by_name = {p.package_name: p for p in pkgs}

    assert "removed-pkg" not in by_name
    assert by_name["openssl"].normalized_product == "openssl"
    assert by_name["openssl"].version == "3.0.15"
    assert by_name["openssl"].release == "1~deb12u1"
    assert by_name["openssl"].arch == "amd64"

    assert by_name["openssh-server"].normalized_product == "openssh"
    assert by_name["openssh-server"].version == "9.2p1"
    assert by_name["openssh-server"].release == "2+deb12u3"

    assert by_name["libssl3"].normalized_product == "openssl"
    assert by_name["linux-image-6.1.0-28-amd64"].normalized_product == "kernel"
    assert by_name["linux-image-6.1.0-28-amd64"].version == "6.1.119"
    assert by_name["linux-image-6.12.5-amd64"].normalized_product == "kernel"
    assert by_name["linux-image-6.12.5-amd64"].version == "6.12.5"

    assert by_name["apache2"].normalized_product == "httpd"
    assert by_name["libc6"].normalized_product == "glibc"
    assert by_name["nginx"].normalized_product == "nginx"
    assert by_name["nginx"].version == "1.22.1"
    assert by_name["Django"].normalized_product == "django"
    assert by_name["Django"].version == "5.1.2"
