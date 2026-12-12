from __future__ import annotations

from functools import lru_cache
import json
import re
from typing import Any

from app.database import DEFAULT_URGENT_KEYWORDS, db
from app.services.filter_service import (
    detect_urgent_keywords,
    evaluate_article_urgency,
    is_high_or_critical_cve,
)
from app.services.rpm_parser import IGNORED_PRODUCTS, get_search_terms, normalize_product_name

_VER_TOKEN_RE = re.compile(r"\d+|[a-zA-Z]+")
_GIT_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")


def is_git_commit_hash(val: str | None) -> bool:
    """Return True if a version string is actually a git commit SHA (7-40 hex chars without dots)."""
    s = (val or "").strip()
    if not s or "." in s:
        return False
    return bool(_GIT_HASH_RE.fullmatch(s))


def is_git_cpe_entry(cpe: dict[str, Any]) -> bool:
    """Return True if a CPE/affected entry uses git commit hashes instead of software version numbers."""
    if (cpe.get("versionType") or "").strip().lower() == "git":
        return True
    for key in (
        "version",
        "versionStartIncluding",
        "versionStartExcluding",
        "versionEndIncluding",
        "versionEndExcluding",
    ):
        if is_git_commit_hash(cpe.get(key)):
            return True
    return False


def _version_tuple(ver: str) -> list[tuple[int, Any]]:
    """Convert version strings like '3.0.7' or '8.7p1' into comparable tuples."""
    tokens = _VER_TOKEN_RE.findall((ver or "").strip().lower())
    out: list[tuple[int, Any]] = []
    for t in tokens:
        if t.isdigit():
            out.append((1, int(t)))
        else:
            out.append((0, t))
    return out


def compare_versions(v1: str, v2: str) -> int:
    """Compare two version strings. Returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    t1 = _version_tuple(v1)
    t2 = _version_tuple(v2)
    max_len = max(len(t1), len(t2))
    for i in range(max_len):
        a = t1[i] if i < len(t1) else (1, 0)
        b = t2[i] if i < len(t2) else (1, 0)
        if a[0] == b[0]:
            if a[1] < b[1]:
                return -1
            if a[1] > b[1]:
                return 1
        else:
            # Numeric beats alpha when positions differ
            return 1 if a[0] > b[0] else -1
    return 0


def is_version_in_range(
    installed_version: str,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
    exact_version: str | None = None,
) -> bool | None:
    """Check whether installed_version falls inside an NVD CPE version range.

    Returns True (vulnerable), False (not vulnerable), or None (cannot determine).
    """
    if not installed_version:
        return None
    if any(
        is_git_commit_hash(v)
        for v in (
            installed_version,
            version_start_including,
            version_start_excluding,
            version_end_including,
            version_end_excluding,
            exact_version,
        )
    ):
        return None

    has_bound = any([version_start_including, version_start_excluding, version_end_including, version_end_excluding])
    if not has_bound:
        if exact_version and exact_version not in {"*", "-"}:
            return compare_versions(installed_version, exact_version) == 0
        return None

    if version_start_including and compare_versions(installed_version, version_start_including) < 0:
        return False
    if version_start_excluding and compare_versions(installed_version, version_start_excluding) <= 0:
        return False
    if version_end_including and compare_versions(installed_version, version_end_including) > 0:
        return False
    if version_end_excluding and compare_versions(installed_version, version_end_excluding) >= 0:
        return False
    return True


def _major_minor_branch(ver: str | None) -> tuple[int, int] | None:
    """Extract numeric (major, minor) branch prefix from a version string like '6.6.158' -> (6, 6)."""
    if not ver:
        return None
    nums = [int(x) for x in re.findall(r"\d+", ver)]
    if len(nums) >= 2:
        return (nums[0], nums[1])
    return None


def _has_lower_bound(cpe: dict[str, Any]) -> bool:
    return bool(cpe.get("versionStartIncluding") or cpe.get("versionStartExcluding"))


def _has_upper_bound(cpe: dict[str, Any]) -> bool:
    return bool(cpe.get("versionEndIncluding") or cpe.get("versionEndExcluding"))


def _effective_lower_value(cpe: dict[str, Any]) -> str | None:
    return cpe.get("versionStartIncluding") or cpe.get("versionStartExcluding")


def _effective_upper_value(cpe: dict[str, Any]) -> str | None:
    return cpe.get("versionEndExcluding") or cpe.get("versionEndIncluding")


def evaluate_product_ranges(
    installed_version: str,
    product_cpes: list[dict[str, Any]],
) -> tuple[bool | None, dict[str, Any] | None]:
    """Evaluate an installed version holistically against ALL ranges for a single product.

    Handles multi-branch advisories (e.g. Linux Kernel >=6.5 <6.6.158, >=6.12 <6.12.112, ..., <7.3):
    1. Exact/bounded branch ranges are evaluated first.
    2. If an installed version belongs to the same (major, minor) branch as a bounded sibling
       range and is ALREADY >= its fixed upper bound (e.g. 6.6.160 vs < 6.6.158), it is patched
       and will NOT be falsely caught by a broader mainline '< 7.3' entry.
    3. If a range has NO lower bound (e.g. '< 7.3') while sibling ranges declare explicit lower
       bounds (e.g. min lower bound = '6.5'), and its upper bound ('7.3') is greater than that
       minimum lower bound, treat '6.5' as its inferred lower bound so pre-introduction versions
       (like kernel '5.14.0' < '6.5') are accurately marked NOT vulnerable.
       Conversely, legacy EOL branches whose upper bound <= min_lower (e.g. Spring Boot '<= 2.7.35'
       when min_lower is '3.0.0') keep no lower bound and still match '2.7.10'.
    """
    if not installed_version:
        return (None, product_cpes[0] if product_cpes else None)

    # Filter out git commit hash ranges — commit SHAs are never numerically comparable to package versions
    version_cpes = [cpe for cpe in product_cpes if not is_git_cpe_entry(cpe)]
    if not version_cpes:
        return (False, None)

    bounded_cpes: list[dict[str, Any]] = []
    unbounded_upper_cpes: list[dict[str, Any]] = []
    exact_or_wildcard_cpes: list[dict[str, Any]] = []

    for cpe in version_cpes:
        if _has_lower_bound(cpe):
            bounded_cpes.append(cpe)
        elif _has_upper_bound(cpe):
            unbounded_upper_cpes.append(cpe)
        else:
            exact_or_wildcard_cpes.append(cpe)

    # Compute the lowest explicit introducing version across all bounded sibling ranges
    min_lower: str | None = None
    for cpe in bounded_cpes:
        lv = _effective_lower_value(cpe)
        if lv and (min_lower is None or compare_versions(lv, min_lower) < 0):
            min_lower = lv

    inst_branch = _major_minor_branch(installed_version)

    # 1. Check bounded ranges first (most specific, e.g. >= 6.5 < 6.6.158)
    patched_in_own_branch = False
    evaluated_any = False
    for cpe in bounded_cpes:
        chk = is_version_in_range(
            installed_version,
            version_start_including=cpe.get("versionStartIncluding"),
            version_start_excluding=cpe.get("versionStartExcluding"),
            version_end_including=cpe.get("versionEndIncluding"),
            version_end_excluding=cpe.get("versionEndExcluding"),
            exact_version=cpe.get("version"),
        )
        if chk is True:
            return (True, cpe)
        if chk is False:
            evaluated_any = True
            # Detect if installed_version is already patched within this exact minor branch
            up = _effective_upper_value(cpe)
            if inst_branch and up and _major_minor_branch(up) == inst_branch:
                if cpe.get("versionEndExcluding") and compare_versions(installed_version, cpe["versionEndExcluding"]) >= 0:
                    patched_in_own_branch = True
                elif cpe.get("versionEndIncluding") and compare_versions(installed_version, cpe["versionEndIncluding"]) > 0:
                    patched_in_own_branch = True

    # 2. Check exact version entries
    for cpe in exact_or_wildcard_cpes:
        chk = is_version_in_range(installed_version, exact_version=cpe.get("version"))
        if chk is True:
            return (True, cpe)
        if chk is False:
            evaluated_any = True

    # 3. Check unbounded-lower entries (e.g. '< 7.3' mainline fix OR '<= 2.7.35' legacy EOL)
    for cpe in unbounded_upper_cpes:
        up = _effective_upper_value(cpe)
        inferred_start: str | None = None
        if min_lower and up and compare_versions(up, min_lower) > 0:
            # Mainline/higher-branch upper bound: infer the major-version floor (e.g. '< 7.3' -> '>= 7.0')
            # when it lies strictly between min_lower and up; otherwise fall back to min_lower.
            # Also never override a sibling branch where the installed version is already patched.
            if patched_in_own_branch:
                evaluated_any = True
                continue
            up_branch = _major_minor_branch(up)
            major_floor = f"{up_branch[0]}.0" if up_branch else None
            if (
                major_floor
                and compare_versions(major_floor, up) < 0
                and compare_versions(major_floor, min_lower) > 0
            ):
                inferred_start = major_floor
            else:
                inferred_start = min_lower

        chk = is_version_in_range(
            installed_version,
            version_start_including=inferred_start,
            version_end_including=cpe.get("versionEndIncluding"),
            version_end_excluding=cpe.get("versionEndExcluding"),
        )
        if chk is True:
            if inferred_start:
                enriched = {**cpe, "versionStartIncluding": inferred_start}
                return (True, enriched)
            return (True, cpe)
        if chk is False:
            evaluated_any = True

    if evaluated_any:
        return (False, None)

    # Only wildcard CPEs with no version bounds existed
    if exact_or_wildcard_cpes:
        return (None, exact_or_wildcard_cpes[0])
    return (False, None)


_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
_NEGATION_RE = re.compile(
    r"\b(?:is\s+not\s+affected|are\s+not\s+affected|not\s+affected|unaffected|"
    r"not\s+vulnerable|does\s+not\s+(?:at\s+present\s+)?use|do\s+not\s+use|"
    r"does\s+not\s+affect|no\s+impact|immune\s+to)\b|"
    r"(?:영향(?:을)?\s*받지\s*않|영향(?:이)?\s*없|해당하지\s*않|취약하지\s*않)",
    re.IGNORECASE,
)


@lru_cache(maxsize=4096)
def _compiled_word_pattern(term: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![a-z0-9_]){re.escape(term)}(?![a-z0-9_])")


def _extract_positive_text(haystack_lower: str) -> str:
    """Split text once and keep only sentences that do NOT express negation (e.g. 'is not affected')."""
    if not haystack_lower:
        return ""
    pos_sentences: list[str] = []
    for sentence in _SENTENCE_SPLIT_RE.split(haystack_lower):
        s = sentence.strip()
        if not s:
            continue
        if _NEGATION_RE.search(s):
            continue
        pos_sentences.append(s)
    return "\n".join(pos_sentences)


def _term_in_positive_text(term: str, positive_text: str) -> bool:
    """Fast check whether term appears in pre-filtered positive_text with word boundaries."""
    t = term.strip().lower()
    if not t or t not in positive_text:
        return False
    if any("\uac00" <= ch <= "\ud7a3" for ch in t):
        return True
    return bool(_compiled_word_pattern(t).search(positive_text))


def _term_in_text(term: str, haystack_lower: str) -> bool:
    """Check whether a product term appears with clean word/token boundaries,
    ignoring sentences that explicitly state the product is NOT affected."""
    t = term.strip().lower()
    if not t or t not in haystack_lower:
        return False
    positive_text = _extract_positive_text(haystack_lower)
    return _term_in_positive_text(t, positive_text)


def _package_priority(pkg: dict[str, Any]) -> tuple[int, int, str]:
    """Prefer canonical base packages (e.g. 'openssl') over auxiliary ones ('openssl-fips-provider', '-devel')."""
    name = (pkg.get("package_name") or "").lower()
    prod = (pkg.get("normalized_product") or "").lower()
    if name == prod:
        rank = 0
    elif name in {f"{prod}-server", f"{prod}-core", f"{prod}-libs"}:
        rank = 1
    elif any(bad in name for bad in ("fips", "devel", "doc", "help", "debug", "test")):
        rank = 3
    else:
        rank = 2
    return (rank, len(name), name)


def _load_enabled_profiles() -> list[dict[str, Any]]:
    with db.connection() as conn:
        profiles = conn.execute(
            "SELECT id, tag, description FROM asset_profiles WHERE enabled = 1 ORDER BY tag ASC"
        ).fetchall()
        result: list[dict[str, Any]] = []
        for p in profiles:
            pkgs = conn.execute(
                """
                SELECT raw_line, package_name, normalized_product, version, release, arch
                FROM asset_packages
                WHERE profile_id = ?
                """,
                (p["id"],),
            ).fetchall()
            pkgs_sorted = sorted((dict(r) for r in pkgs), key=_package_priority)
            # Deduplicate to one canonical representative per (normalized_product, version)
            # and build fast lookup indexes for O(1) CPE matching & fast text matching
            canonical_by_prod: dict[str, dict[str, Any]] = {}
            by_term: dict[str, list[dict[str, Any]]] = {}
            for pkg in pkgs_sorted:
                prod = pkg["normalized_product"]
                if not prod or prod in IGNORED_PRODUCTS:
                    continue
                terms = get_search_terms(prod)
                if not terms:
                    continue
                if prod not in canonical_by_prod:
                    pkg_entry = {**pkg, "_terms": terms}
                    canonical_by_prod[prod] = pkg_entry
                    for tok in set(terms) | {prod}:
                        by_term.setdefault(tok, []).append(pkg_entry)
            result.append(
                {
                    "id": p["id"],
                    "tag": p["tag"],
                    "description": p["description"],
                    "packages": list(canonical_by_prod.values()),
                    "by_term": by_term,
                }
            )
        return result


def _display_product_name(product: str) -> str:
    pretty = {
        "openssl": "OpenSSL",
        "openssh": "OpenSSH",
        "httpd": "Apache HTTP Server",
        "nginx": "Nginx",
        "kernel": "Linux Kernel",
        "glibc": "glibc",
        "postgresql": "PostgreSQL",
        "mariadb": "MariaDB",
        "mysql": "MySQL",
        "redis": "Redis",
        "curl": "cURL",
        "xz": "XZ Utils",
        "openjdk": "OpenJDK",
        "tomcat": "Apache Tomcat",
        "python3": "Python",
        "nodejs": "Node.js",
        "docker": "Docker",
        "kubernetes": "Kubernetes",
        "sqlite": "SQLite",
        "libxml2": "libxml2",
        "systemd": "systemd",
        "sudo": "sudo",
        "bind": "ISC BIND",
        "samba": "Samba",
        "spring-boot": "Spring Boot",
        "spring-framework": "Spring Framework",
        "spring-security": "Spring Security",
        "log4j": "Apache Log4j",
        "jackson": "Jackson",
        "netty": "Netty",
        "next.js": "Next.js",
        "django": "Django",
        "fastapi": "FastAPI",
    }
    key = (product or "").strip().lower()
    return pretty.get(key, product or "")


def describe_version_range_ko(
    product_display: str,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
    exact_version: str | None = None,
) -> tuple[str, str]:
    """Return (korean_range_desc, update_advice) for a vulnerable version range."""
    if exact_version and exact_version not in {"*", "-"} and not any(
        [version_start_including, version_start_excluding, version_end_including, version_end_excluding]
    ):
        return (
            f"{product_display} {exact_version} 버전에 해당",
            f"{exact_version} 외 패치된 최신 버전으로 업데이트 필요",
        )

    parts: list[str] = []
    if version_start_including:
        parts.append(f"{version_start_including} 이상")
    elif version_start_excluding:
        parts.append(f"{version_start_excluding} 초과")

    advice = ""
    if version_end_excluding:
        parts.append(f"{version_end_excluding} 미만")
        advice = f"{version_end_excluding} 이상 업데이트 필요"
    elif version_end_including:
        parts.append(f"{version_end_including} 이하")
        advice = f"{version_end_including} 초과 버전으로 업데이트 필요"

    if parts:
        return (f"{product_display} {' '.join(parts)}에 해당", advice or "최신 보안 패치 버전으로 업데이트 필요")
    return (f"{product_display} 취약점 영향 대상", "벤더 최신 보안 업데이트 확인 필요")


def format_inequality(
    installed_display: str,
    version_start_including: str | None = None,
    version_start_excluding: str | None = None,
    version_end_including: str | None = None,
    version_end_excluding: str | None = None,
    exact_version: str | None = None,
) -> str:
    if exact_version and exact_version not in {"*", "-"} and not any(
        [version_start_including, version_start_excluding, version_end_including, version_end_excluding]
    ):
        return f"{installed_display} == {exact_version}"
    left = ""
    if version_start_including:
        left = f"{version_start_including} <= "
    elif version_start_excluding:
        left = f"{version_start_excluding} < "
    right = ""
    if version_end_excluding:
        right = f" < {version_end_excluding}"
    elif version_end_including:
        right = f" <= {version_end_including}"
    if left or right:
        return f"{left}{installed_display}{right}"
    return ""


_VER_NUM = r"\d+(?:\.\d+)+[a-zA-Z0-9]*"
_TEXT_RANGE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Korean: "3.5.0 이상 3.5.10 미만" or "3.5.0 이상 ~ 3.5.10 미만"
    (re.compile(rf"(?P<s_inc>{_VER_NUM})\s*이상\s*(?:~|-)?\s*(?P<e_exc>{_VER_NUM})\s*(?:미만|이전)"), "ko_inc_exc"),
    # Korean: "3.5.0 이상 3.5.9 이하" or "3.5.0 ~ 3.5.9"
    (re.compile(rf"(?P<s_inc>{_VER_NUM})\s*(?:이상\s*)?(?:~|부터)\s*(?P<e_inc>{_VER_NUM})\s*(?:이하|까지)?"), "ko_inc_inc"),
    # English: "from 3.5.0 before 3.5.10" / "3.5.0 before 3.5.10" / ">= 3.5.0, < 3.5.10"
    (re.compile(rf"(?:from\s+|>=?\s*)?(?P<s_inc>{_VER_NUM})\s*(?:,\s*)?(?:before|prior\s+to|<)\s*(?P<e_exc>{_VER_NUM})", re.IGNORECASE), "en_inc_exc"),
    # English: "3.5.0 through 3.5.9" / "from 3.5.0 to 3.5.9"
    (re.compile(rf"(?:from\s+)?(?P<s_inc>{_VER_NUM})\s+(?:through|to)\s+(?P<e_inc>{_VER_NUM})", re.IGNORECASE), "en_inc_inc"),
    # Single upper bound: "3.5.10 미만", "before 3.5.10", "prior to 3.5.10"
    (re.compile(rf"(?P<e_exc>{_VER_NUM})\s*(?:미만|이전)"), "ko_exc"),
    (re.compile(rf"(?:before|prior\s+to)\s+(?:version\s+)?(?P<e_exc>{_VER_NUM})", re.IGNORECASE), "en_exc"),
    # Single inclusive upper bound: "3.5.9 이하"
    (re.compile(rf"(?P<e_inc>{_VER_NUM})\s*이하"), "ko_inc"),
]


def extract_text_version_ranges(text: str) -> list[dict[str, Any]]:
    """Extract version ranges mentioned in Korean/English advisory text when structured CPE ranges are absent."""
    if not text:
        return []
    found: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None, str | None]] = set()
    for pat, _ in _TEXT_RANGE_PATTERNS:
        for m in pat.finditer(text):
            gd = m.groupdict()
            s_inc = gd.get("s_inc")
            e_exc = gd.get("e_exc")
            e_inc = gd.get("e_inc")
            key = (s_inc, e_exc, e_inc)
            if key in seen:
                continue
            seen.add(key)
            found.append(
                {
                    "versionStartIncluding": s_inc,
                    "versionStartExcluding": None,
                    "versionEndExcluding": e_exc,
                    "versionEndIncluding": e_inc,
                    "version": "*",
                }
            )
    return found


def _evaluate_text_ranges_for_pkg(pkg: dict[str, Any], text_ranges: list[dict[str, Any]]) -> dict[str, Any] | None:
    """If advisory text mentions version ranges, find one matching the installed package version."""
    installed_ver = (pkg.get("version") or "").strip()
    if not installed_ver or not text_ranges:
        return None
    for rng in text_ranges:
        chk = is_version_in_range(
            installed_ver,
            version_start_including=rng.get("versionStartIncluding"),
            version_start_excluding=rng.get("versionStartExcluding"),
            version_end_including=rng.get("versionEndIncluding"),
            version_end_excluding=rng.get("versionEndExcluding"),
        )
        if chk is True:
            return rng
    return None


def _build_match_record(
    pkg: dict[str, Any],
    prod: str,
    matched_term: str,
    match_type: str,
    rng: dict[str, Any] | None = None,
) -> dict[str, Any]:
    prod_display = _display_product_name(prod)
    s_inc = rng.get("versionStartIncluding") if rng else None
    s_exc = rng.get("versionStartExcluding") if rng else None
    e_inc = rng.get("versionEndIncluding") if rng else None
    e_exc = rng.get("versionEndExcluding") if rng else None
    exact = rng.get("version") if rng else None

    if rng:
        range_ko, update_advice = describe_version_range_ko(prod_display, s_inc, s_exc, e_inc, e_exc, exact)
        fixed_ver = (rng.get("fixed_version") or "").strip()
        if fixed_ver:
            update_advice = f"{fixed_ver} 업데이트 필요"
        ineq_pkg = format_inequality(pkg["raw_line"], s_inc, s_exc, e_inc, e_exc, exact)
        ineq_ver = format_inequality(pkg["version"] or pkg["raw_line"], s_inc, s_exc, e_inc, e_exc, exact)
        range_key = f"{prod}|{s_inc or ''}|{s_exc or ''}|{e_inc or ''}|{e_exc or ''}|{exact or ''}|{fixed_ver}"
        vuln_range_label = rng.get("range_label") or ineq_ver
    else:
        range_ko = f"{prod_display} 관련 보안 공지/설명에 언급됨"
        update_advice = "벤더 보안 권고에서 영향 버전 및 패치 필요 여부 확인 필요"
        ineq_pkg = ""
        ineq_ver = ""
        range_key = f"{prod}|mention"
        vuln_range_label = ""

    return {
        "product": prod,
        "product_display": prod_display,
        "package": pkg["raw_line"],
        "package_name": pkg["package_name"],
        "version": pkg["version"],
        "matched_term": matched_term,
        "match_type": match_type,
        "vulnerable_range": vuln_range_label,
        "range_key": range_key,
        "range_ko": range_ko,
        "update_advice": update_advice,
        "inequality": ineq_pkg,
        "version_inequality": ineq_ver,
    }


def merge_asset_impacts(impact_lists: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Merge asset impacts across multiple CVEs for an article, preferring version_range matches."""
    by_tag: dict[str, dict[str, dict[str, Any]]] = {}
    tag_order: list[str] = []
    for impacts in impact_lists:
        for item in impacts:
            tag = item.get("tag", "")
            if not tag:
                continue
            if tag not in by_tag:
                by_tag[tag] = {}
                tag_order.append(tag)
            for m in item.get("matches") or []:
                prod = m.get("product") or m.get("package_name") or ""
                if not prod:
                    continue
                existing = by_tag[tag].get(prod)
                if not existing or (
                    existing.get("match_type") != "version_range" and m.get("match_type") == "version_range"
                ):
                    by_tag[tag][prod] = m
    return [{"tag": t, "matches": list(by_tag[t].values())} for t in tag_order if by_tag[t]]


def build_asset_impact_groups(affected_assets: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group impacted assets by (product, vulnerable version range) so similar assets like gpu1 & gpu2
    render together with concise update guidance."""
    groups_map: dict[str, dict[str, Any]] = {}
    order: list[str] = []

    for item in affected_assets or []:
        tag = item.get("tag", "")
        triage_info = item.get("triage") if isinstance(item.get("triage"), dict) else None
        has_triage = triage_info is not None or ("triage_status" in item)
        triage_fields: dict[str, Any] = {}
        if has_triage:
            triage_fields = {
                "triage_status": (
                    (triage_info.get("status") if triage_info else None)
                    or item.get("triage_status")
                    or "open"
                ),
                "triage_note": (
                    (triage_info.get("note") if triage_info else item.get("triage_note")) or ""
                ),
                "triage_updated_by": (
                    (triage_info.get("updated_by") if triage_info else item.get("triage_updated_by")) or ""
                ),
                "triage_updated_at": (
                    (triage_info.get("updated_at") if triage_info else item.get("triage_updated_at")) or ""
                ),
            }

        for m in item.get("matches") or []:
            prod = m.get("product") or m.get("package_name") or ""
            prod_display = m.get("product_display") or _display_product_name(prod)
            rkey = m.get("range_key") or f"{prod}|{m.get('vulnerable_range') or 'mention'}"
            if rkey not in groups_map:
                order.append(rkey)
                groups_map[rkey] = {
                    "product": prod,
                    "product_display": prod_display,
                    "range_key": rkey,
                    "range_ko": m.get("range_ko") or f"{prod_display} 관련 보안 공지/설명에 언급됨",
                    "update_advice": m.get("update_advice") or "벤더 보안 권고에서 패치 필요 여부 확인 필요",
                    "match_type": m.get("match_type") or "text_mention",
                    "entries": [],
                }
            grp = groups_map[rkey]
            if m.get("match_type") == "version_range":
                grp["match_type"] = "version_range"

            pkg_full = m.get("package") or m.get("package_name") or ""
            ver = m.get("version") or ""
            ineq_ver = m.get("version_inequality") or ""
            ineq_pkg = m.get("inequality") or ""
            if ineq_ver:
                line = f"{tag}: {pkg_full} 사용중 ({ineq_ver})"
            else:
                line = f"{tag}: {pkg_full} 사용중"
            entry = {
                "tag": tag,
                "package": pkg_full,
                "version": ver,
                "inequality": ineq_pkg,
                "version_inequality": ineq_ver,
                "line": line,
                **triage_fields,
            }
            grp["entries"].append(entry)

    result: list[dict[str, Any]] = []
    for key in order:
        grp = groups_map[key]
        lines = [e["line"] for e in grp["entries"]]
        summary_line = f"→ {grp['range_ko']}. {grp['update_advice']}"
        grp["formatted_block"] = "\n".join([*lines, summary_line])
        result.append(grp)
    return result


def format_asset_impact_report(affected_assets: list[dict[str, Any]]) -> str:
    """Multi-line grouped asset impact report suitable for notifications and CVE detail cards."""
    groups = build_asset_impact_groups(affected_assets)
    if not groups:
        return ""
    return "\n\n".join(g["formatted_block"] for g in groups)


def match_text_against_assets(text: str, profiles: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Match advisory title/summary text against enabled asset profiles (with optional text range detection)."""
    haystack = (text or "").lower()
    if not haystack.strip():
        return []

    if profiles is None:
        profiles = _load_enabled_profiles()
    if not profiles:
        return []

    positive_text = _extract_positive_text(haystack)
    if not positive_text:
        return []
    text_ranges = extract_text_version_ranges(text or "")

    impacts: list[dict[str, Any]] = []
    for prof in profiles:
        matched_by_product: dict[str, dict[str, Any]] = {}
        for pkg in prof["packages"]:
            prod = pkg["normalized_product"]
            if prod in matched_by_product:
                continue
            terms = pkg.get("_terms") or get_search_terms(prod)
            for term in terms:
                if _term_in_positive_text(term, positive_text):
                    matched_rng = _evaluate_text_ranges_for_pkg(pkg, text_ranges)
                    mtype = "version_range" if matched_rng else "text_mention"
                    matched_by_product[prod] = _build_match_record(pkg, prod, term, mtype, matched_rng)
                    break
        if matched_by_product:
            impacts.append(
                {
                    "tag": prof["tag"],
                    "matches": list(matched_by_product.values()),
                }
            )
    return impacts


def match_cve_against_assets(
    cve_data: dict[str, Any],
    related_articles: list[dict[str, Any]] | None = None,
    profiles: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Cross-reference NVD/CVE.org CPE products & version ranges + descriptions against enabled asset profiles."""
    if profiles is None:
        profiles = _load_enabled_profiles()
    if not profiles:
        return []

    affected_products: list[dict[str, Any]] = cve_data.get("affected_products") or []
    combined_text_parts = [cve_data.get("description") or ""]
    for art in related_articles or []:
        combined_text_parts.append(art.get("title") or "")
        combined_text_parts.append(art.get("raw_summary") or "")
    combined_raw = "\n".join(combined_text_parts)
    positive_text = _extract_positive_text(combined_raw.lower())
    text_ranges = extract_text_version_ranges(combined_raw)

    # Pre-compute normalized CPE token sets once per CVE
    cpe_entries: list[tuple[dict[str, Any], str, set[str]]] = []
    for cpe in affected_products:
        cpe_prod_raw = (cpe.get("product") or "").lower().strip()
        cpe_vendor_raw = (cpe.get("vendor") or "").lower().strip()
        if not cpe_prod_raw:
            continue
        cpe_norm = normalize_product_name(cpe_prod_raw.replace("_", "-"))
        cpe_tokens = {cpe_prod_raw, cpe_norm, f"{cpe_vendor_raw} {cpe_prod_raw}".strip()}
        if cpe_prod_raw == "http_server" and cpe_vendor_raw == "apache":
            cpe_tokens.update({"httpd", "apache http server", "apache httpd"})
        if cpe_prod_raw == "linux_kernel" or (cpe_prod_raw == "linux" and cpe_vendor_raw in {"linux", "linux_kernel", ""}):
            cpe_tokens.update({"kernel", "linux kernel"})
        cpe_entries.append((cpe, cpe_prod_raw, cpe_tokens))

    impacts: list[dict[str, Any]] = []
    for prof in profiles:
        matched_by_product: dict[str, dict[str, Any]] = {}
        explicitly_safe_products: set[str] = set()
        by_term = prof.get("by_term")

        # 1. Group matching CPEs by normalized installed product, then evaluate all sibling
        #    version ranges holistically (so multi-branch advisories like Linux Kernel handle
        #    inferred lower bounds and patched minor branches accurately).
        cpes_by_prod: dict[str, tuple[dict[str, Any], str, list[dict[str, Any]]]] = {}
        for cpe, cpe_prod_raw, cpe_tokens in cpe_entries:
            candidate_pkgs: list[dict[str, Any]] = []
            if by_term is not None:
                seen_ids: set[str] = set()
                for tok in cpe_tokens:
                    for pkg in by_term.get(tok, ()):
                        if pkg["normalized_product"] not in seen_ids:
                            seen_ids.add(pkg["normalized_product"])
                            candidate_pkgs.append(pkg)
            else:
                for pkg in prof["packages"]:
                    prod = pkg["normalized_product"]
                    if not prod or prod in IGNORED_PRODUCTS:
                        continue
                    if (set(get_search_terms(prod)) | {prod}) & cpe_tokens:
                        candidate_pkgs.append(pkg)

            for pkg in candidate_pkgs:
                prod = pkg["normalized_product"]
                if prod not in cpes_by_prod:
                    cpes_by_prod[prod] = (pkg, cpe_prod_raw, [])
                cpes_by_prod[prod][2].append(cpe)

        for prod, (pkg, cpe_prod_raw, prod_cpes) in cpes_by_prod.items():
            ver_check, matched_cpe = evaluate_product_ranges(pkg["version"], prod_cpes)
            if ver_check is False:
                explicitly_safe_products.add(prod)
                continue
            match_type = "version_range" if ver_check is True else "cpe_product"
            matched_by_product[prod] = _build_match_record(
                pkg,
                prod,
                cpe_prod_raw,
                match_type,
                matched_cpe if match_type == "version_range" else None,
            )

        explicitly_safe_products -= set(matched_by_product.keys())

        # 2. Text-mention fallback ONLY when structured NVD/CVE.org affected_products are absent.
        # When authoritative CPEs already exist, scanning English prose against 1,600+ RPM names
        # causes false positives (e.g. 'expect', 'requests', 'xml' on OpenSSL/Kernel/Jenkins CVEs).
        if not cpe_entries and positive_text:
            for pkg in prof["packages"]:
                prod = pkg["normalized_product"]
                if not prod or prod in IGNORED_PRODUCTS or prod in matched_by_product or prod in explicitly_safe_products:
                    continue
                terms = pkg.get("_terms") or get_search_terms(prod)
                for term in terms:
                    if _term_in_positive_text(term, positive_text):
                        matched_rng = _evaluate_text_ranges_for_pkg(pkg, text_ranges)
                        mtype = "version_range" if matched_rng else "text_mention"
                        matched_by_product[prod] = _build_match_record(pkg, prod, term, mtype, matched_rng)
                        break

        if matched_by_product:
            impacts.append(
                {
                    "tag": prof["tag"],
                    "matches": list(matched_by_product.values()),
                }
            )
    return impacts


def format_asset_impact_summary(affected_assets: list[dict[str, Any]]) -> str:
    """Format impacted tags into a concise human-readable line."""
    if not affected_assets:
        return ""
    parts: list[str] = []
    for item in affected_assets:
        tag = item.get("tag", "")
        pkgs = [
            f"{m.get('product') or m.get('package_name')} {m.get('version')}".strip()
            for m in (item.get("matches") or [])[:3]
        ]
        suffix = f" ({', '.join(pkgs)})" if pkgs else ""
        parts.append(f"{tag}{suffix}")
    return ", ".join(parts)


def rescan_all_articles() -> dict[str, int]:
    """Re-evaluate affected_assets_json, matched_keywords, and is_urgent on all stored articles
    against current asset profiles and urgency policy, preserving precision cve_cache CPE matches."""
    profiles = _load_enabled_profiles()
    total = 0
    matched_count = 0
    urgent_count = 0
    with db.connection() as conn:
        kw_row = conn.execute("SELECT value FROM app_settings WHERE key = 'urgent_keywords'").fetchone()
        urgent_kw_csv = kw_row["value"] if kw_row else DEFAULT_URGENT_KEYWORDS
        req_row = conn.execute("SELECT value FROM app_settings WHERE key = 'urgent_require_asset_match'").fetchone()
        require_asset_match = (req_row["value"] if req_row else "true").lower() == "true"

        rows = conn.execute("SELECT id, title, raw_summary, cve_ids FROM articles").fetchall()
        cache_rows = conn.execute("SELECT * FROM cve_cache").fetchall()
        cache_by_cve: dict[str, dict[str, Any]] = {}
        for cr in cache_rows:
            cached_dict = dict(cr)
            cached_dict["affected_products"] = [
                p
                for p in db.parse_json_field(cached_dict.get("affected_products_json"), [])
                if not is_git_cpe_entry(p)
            ]
            cache_by_cve[(cr["cve_id"] or "").strip().upper()] = cached_dict

        total = len(rows)
        for row in rows:
            title_str = row["title"] or ""
            summary_str = row["raw_summary"] or ""
            art_dict = {
                "id": row["id"],
                "title": title_str,
                "raw_summary": summary_str,
            }
            has_urgent_kw, matched_kws = detect_urgent_keywords(title_str, summary_str, urgent_kw_csv)
            cve_list = [c.strip().upper() for c in (row["cve_ids"] or "").split(",") if c.strip()]
            cve_impact_lists: list[list[dict[str, Any]]] = []
            any_structured_cpe = False
            has_high_cvss = False

            for cid in cve_list:
                cached_cve = cache_by_cve.get(cid)
                if cached_cve is None:
                    continue
                if is_high_or_critical_cve(cached_cve):
                    has_high_cvss = True
                cve_impacts = match_cve_against_assets(
                    cached_cve,
                    related_articles=[art_dict],
                    profiles=profiles,
                )
                any_structured_cpe = any_structured_cpe or bool(cached_cve.get("affected_products"))
                cve_impact_lists.append(cve_impacts)

            if any_structured_cpe:
                impacts = merge_asset_impacts(cve_impact_lists)
            elif cve_impact_lists:
                text_impacts = match_text_against_assets(
                    f"{title_str}\n{summary_str}",
                    profiles=profiles,
                )
                impacts = merge_asset_impacts([*cve_impact_lists, text_impacts])
            else:
                impacts = match_text_against_assets(
                    f"{title_str}\n{summary_str}",
                    profiles=profiles,
                )

            is_urgent = evaluate_article_urgency(
                has_urgent_keyword=has_urgent_kw,
                has_high_cvss=has_high_cvss,
                affected_assets=impacts,
                require_asset_match=require_asset_match,
            )

            if impacts:
                matched_count += 1
            if is_urgent:
                urgent_count += 1
            conn.execute(
                "UPDATE articles SET affected_assets_json = ?, is_urgent = ?, matched_keywords = ? WHERE id = ?",
                (
                    json.dumps(impacts, ensure_ascii=False),
                    1 if is_urgent else 0,
                    ", ".join(matched_kws),
                    row["id"],
                ),
            )
    db.bump_cve_cache_version()
    return {"total_scanned": total, "matched_articles": matched_count, "urgent_articles": urgent_count}
