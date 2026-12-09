from __future__ import annotations

import re
from dataclasses import dataclass

KNOWN_ARCHES = {
    "x86_64",
    "aarch64",
    "noarch",
    "i686",
    "i386",
    "i586",
    "ppc64le",
    "s390x",
    "armv7hl",
    "arm64",
    "amd64",
    "src",
}

SUBPACKAGE_SUFFIXES = (
    "-libs",
    "-lib",
    "-devel",
    "-common",
    "-core",
    "-server",
    "-clients",
    "-client",
    "-utils",
    "-tools",
    "-headless",
    "-filesystem",
    "-help",
    "-docs",
    "-doc",
    "-data",
    "-base",
    "-bin",
    "-modules",
    "-module",
    "-extras",
    "-extra",
    "-plugins",
    "-plugin",
    "-runtime",
    "-cli",
    "-daemon",
    "-fips",
    "-static",
    "-minimal",
    "-full",
    "-langpack-en",
    "-langpack-ko",
)

# Products with generic names that cause high false-positive rates in security advisories
IGNORED_PRODUCTS = {
    "gpg-pubkey",
    "basesystem",
    "setup",
    "filesystem",
    "info",
    "which",
    "file",
    "findutils",
    "coreutils",
    "rootfiles",
    "redhat-release",
    "rocky-release",
    "almalinux-release",
    "centos-release",
    "oraclelinux-release",
    "tzdata",
    "chkconfig",
    "initscripts",
    "shadow",
    "util-linux",
    "man-db",
    "less",
    "grep",
    "sed",
    "gawk",
    "diffutils",
    "patch",
    "make",
    "time",
    "acl",
    "attr",
    "bc",
    "ed",
    "at",
    "ip",
    "ss",
    "nc",
    "vi",
    "zip",
    "unzip",
    "tree",
    "lsof",
    "hostname",
    "kbd",
    "dracut",
    "rpm",
    "dnf",
    "yum",
    "ca-certificates",
    "crypto-policies",
    "glibc-all-langpacks",
    "langpacks",
    # Common English words / generic library tokens that are also RPM names
    "expect",
    "requests",
    "xml",
    "json",
    "yaml",
    "html",
    "http",
    "screen",
    "watch",
    "dialog",
    "words",
    "units",
    "mail",
    "mailx",
    "passwd",
    "parted",
    "quota",
    "mount",
    "login",
    "audit",
    "bridge",
    "policy",
    "target",
    "clear",
    "reset",
    "banner",
    "sort",
    "split",
    "join",
    "head",
    "tail",
    "ping",
    "host",
    "free",
    "nice",
    "sync",
    "kill",
    "wait",
    "stat",
    "diff",
    "pack",
    "bcc",
    "date",
    "test",
    "check",
    "trace",
    "route",
    "proxy",
    "agent",
    "cache",
    "store",
    "index",
    "query",
    "parse",
    "token",
    "error",
    "debug",
    "print",
    "write",
    "limit",
    "range",
    "value",
    "field",
    "entry",
    "group",
    "users",
    "admin",
    "local",
    "state",
    "event",
    "timer",
    "clock",
    "power",
    "sound",
    "audio",
    "video",
    "image",
    "fonts",
    "theme",
    "icons",
    "color",
    "style",
    "frame",
    "panel",
    "layer",
    "space",
    "block",
    "bytes",
    "count",
    "level",
    "flags",
    "modes",
    "types",
    "names",
    "paths",
    "links",
    "nodes",
    "ports",
    "hosts",
    "zones",
    "rules",
    "tasks",
    "build",
    "start",
    "close",
    "clean",
    "apply",
    "allow",
    "match",
    "valid",
    "empty",
    "fixed",
    "known",
}

# Maps normalized RPM product -> curated terms to search in KISA/BoHoNaRa advisories and NVD CPEs
PRODUCT_ALIASES: dict[str, list[str]] = {
    "httpd": ["httpd", "apache http server", "apache httpd"],
    "kernel": ["linux kernel", "리눅스 커널", "kernel"],
    "openssl": ["openssl"],
    "openssh": ["openssh"],
    "glibc": ["glibc", "gnu c library"],
    "sudo": ["sudo"],
    "nginx": ["nginx"],
    "mariadb": ["mariadb"],
    "mysql": ["mysql"],
    "postgresql": ["postgresql", "postgres"],
    "redis": ["redis"],
    "bind": ["isc bind", "bind 9", "bind9"],
    "curl": ["curl", "libcurl"],
    "expat": ["expat", "libexpat"],
    "zlib": ["zlib"],
    "xz": ["xz utils", "xz-utils", "liblzma"],
    "libxml2": ["libxml2"],
    "libssh": ["libssh"],
    "libssh2": ["libssh2"],
    "libpng": ["libpng"],
    "libwebp": ["libwebp"],
    "libtiff": ["libtiff"],
    "libarchive": ["libarchive"],
    "systemd": ["systemd"],
    "cups": ["cups"],
    "samba": ["samba"],
    "sqlite": ["sqlite"],
    "docker": ["docker", "docker engine", "moby"],
    "containerd": ["containerd"],
    "runc": ["runc"],
    "podman": ["podman"],
    "qemu": ["qemu"],
    "libvirt": ["libvirt"],
    "openjdk": ["openjdk", "java se", "jdk"],
    "tomcat": ["apache tomcat", "tomcat"],
    "python3": ["python", "cpython"],
    "php": ["php"],
    "nodejs": ["node.js", "nodejs"],
    "git": ["git"],
    "vim": ["vim"],
    "bash": ["gnu bash", "bash"],
    "tar": ["gnu tar"],
    "gzip": ["gzip"],
    "rsync": ["rsync"],
    "haproxy": ["haproxy"],
    "keepalived": ["keepalived"],
    "chrony": ["chrony"],
    "ntp": ["ntp", "ntpd"],
    "net-snmp": ["net-snmp", "snmp"],
    "frr": ["frrouting", "frr"],
    "strongswan": ["strongswan"],
    "openvpn": ["openvpn"],
    "wireguard": ["wireguard"],
    "gnutls": ["gnutls"],
    "nss": ["mozilla nss", "nss"],
    "krb5": ["kerberos", "krb5"],
    "openldap": ["openldap"],
    "polkit": ["polkit"],
    "dbus": ["d-bus", "dbus"],
    "grub2": ["grub2", "grub"],
    "firewalld": ["firewalld"],
    "iptables": ["iptables", "netfilter"],
    "nftables": ["nftables", "netfilter"],
    "envoy": ["envoy"],
    "grafana": ["grafana"],
    "prometheus": ["prometheus"],
    "elasticsearch": ["elasticsearch"],
    "kibana": ["kibana"],
    "kafka": ["apache kafka", "kafka"],
    "rabbitmq": ["rabbitmq"],
    "zookeeper": ["apache zookeeper", "zookeeper"],
    "vault": ["hashicorp vault"],
    "consul": ["hashicorp consul"],
    "kubernetes": ["kubernetes", "k8s"],
    "spring-boot": ["spring boot", "spring-boot", "spring_boot", "스프링 부트"],
    "spring-framework": ["spring framework", "spring-framework", "spring_framework", "스프링 프레임워크"],
    "spring-security": ["spring security", "spring-security", "spring_security", "스프링 시큐리티"],
    "spring": ["spring framework", "spring boot", "spring security", "스프링"],
    "log4j": ["log4j", "apache log4j"],
    "jackson": ["jackson-databind", "jackson"],
    "netty": ["netty"],
    "hibernate": ["hibernate"],
    "mybatis": ["mybatis"],
    "struts": ["apache struts", "struts"],
    "next.js": ["next.js", "nextjs"],
    "react": ["react", "reactjs"],
    "django": ["django"],
    "fastapi": ["fastapi"],
    "flask": ["flask"],
    "wordpress": ["wordpress"],
    "jenkins": ["jenkins"],
    "gitlab": ["gitlab"],
    "vmware": ["vmware", "esxi", "vcenter"],
    "synology": ["synology", "dsm"],
}

# Exact RPM pattern: name-version-release(.arch)?
_RPM_NEVRA_RE = re.compile(
    r"^(?:(?P<epoch>\d+):)?(?P<name>[A-Za-z0-9_.+~-]+)-(?P<version>[0-9][A-Za-z0-9._+~]*)-(?P<release>[A-Za-z0-9._+~]+)$"
)
# Non-RPM hyphenated artifact-version: e.g. spring-boot-4.1.1, log4j-core-2.23.1, tomcat-10.1.28
_NAME_DASH_VER_RE = re.compile(
    r"^(?P<name>[A-Za-z][A-Za-z0-9_.+\-]*?)-(?:v)?(?P<version>\d+(?:\.\d+)+(?:[._+-]?[A-Za-z0-9]+)?)$"
)
# pip / npm / docker style: name==ver, name@ver, name:ver
_DELIM_VER_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9_.+/\-]+?)(?:==|@|:)(?:v)?(?P<version>\d+(?:\.\d+)*[A-Za-z0-9._+-]*)$"
)
_JAVA_OPENJDK_RE = re.compile(r"^java-[\d.]+-openjdk")
_VERSIONED_PKG_RE = re.compile(r"^(postgresql|mariadb|mysql|php|python|nodejs|ruby|perl|redis|nginx)[\d.]+$")
_SIMPLE_NAME_VER_RE = re.compile(r"^(?P<name>[A-Za-z0-9_.+/\- ]+?)\s+(?:v)?(?P<version>\d+(?:\.\d+)+[A-Za-z0-9._+-]*)$")


@dataclass
class ParsedPackage:
    raw_line: str
    package_name: str
    normalized_product: str
    version: str
    release: str
    arch: str


def normalize_product_name(package_name: str) -> str:
    """Normalize an RPM or manual package name into a canonical product identifier."""
    name = package_name.strip().lower()
    if not name:
        return ""
    if name.startswith("gpg-pubkey"):
        return "gpg-pubkey"
    if _JAVA_OPENJDK_RE.match(name):
        return "openjdk"
    if name.startswith("docker-ce") or name.startswith("docker-ee") or name == "docker":
        return "docker"
    if name.startswith("containerd"):
        return "containerd"
    if name.startswith("kernel-") or name == "kernel":
        return "kernel"
    if name.startswith("openssh"):
        return "openssh"
    if name.startswith("openssl"):
        return "openssl"
    if name.startswith("httpd"):
        return "httpd"
    if name.startswith("nginx"):
        return "nginx"
    if name.startswith("bind"):
        return "bind"
    if name.startswith("tomcat"):
        return "tomcat"
    if name.startswith("glibc"):
        return "glibc"
    if name.startswith("systemd"):
        return "systemd"
    if name.startswith("samba"):
        return "samba"
    if name.startswith("krb5"):
        return "krb5"
    if name.startswith("grub2"):
        return "grub2"
    if name.startswith("qemu"):
        return "qemu"
    if name.startswith("libvirt"):
        return "libvirt"
    if name.startswith("cups"):
        return "cups"
    if name.startswith("sqlite"):
        return "sqlite"
    if name.startswith("xz"):
        return "xz"
    if name.startswith("libcurl") or name == "curl":
        return "curl"
    if name.startswith("python3.") or name == "python3":
        return "python3"
    if name.startswith("python3-"):
        name = name[len("python3-") :]

    # Common non-RPM application / framework normalizations
    canon_spaces = name.replace("_", "-").replace(" ", "-")
    if canon_spaces.startswith("spring-boot"):
        return "spring-boot"
    if canon_spaces.startswith("spring-security"):
        return "spring-security"
    if canon_spaces.startswith(("spring-framework", "spring-web", "spring-core", "spring-context", "spring-beans")):
        return "spring-framework"
    if canon_spaces.startswith("log4j"):
        return "log4j"
    if canon_spaces.startswith("jackson"):
        return "jackson"
    if canon_spaces.startswith("netty"):
        return "netty"
    if canon_spaces.startswith("hibernate"):
        return "hibernate"
    if canon_spaces in {"next", "nextjs", "next.js"}:
        return "next.js"
    if canon_spaces.startswith("apache-tomcat"):
        return "tomcat"
    if canon_spaces.startswith("apache-struts") or canon_spaces.startswith("struts"):
        return "struts"

    # Strip known subpackage suffixes iteratively
    changed = True
    while changed:
        changed = False
        for suffix in SUBPACKAGE_SUFFIXES:
            if name.endswith(suffix) and len(name) > len(suffix) + 2:
                name = name[: -len(suffix)]
                changed = True
                break

    # Collapse versioned package names like postgresql15 -> postgresql
    m = _VERSIONED_PKG_RE.match(name)
    if m:
        base = m.group(1)
        if base == "python":
            return "python3"
        return base

    return name


def get_search_terms(normalized_product: str) -> list[str]:
    """Return search aliases for a normalized product name."""
    prod = (normalized_product or "").strip().lower()
    if not prod or prod in IGNORED_PRODUCTS or len(prod) < 3:
        return []
    if prod in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[prod]
    return [prod]


def parse_rpm_line(raw_line: str) -> ParsedPackage | None:
    """Parse a single `rpm -qa` line or manual `<product> [version]` line."""
    line = (raw_line or "").strip()
    if not line or line.startswith("#"):
        return None
    # Skip header lines like "Installed Packages" or dpkg headers
    lower = line.lower()
    if lower.startswith(("installed packages", "desired=", "| status=", "+++-")):
        return None

    # Take first whitespace token if it looks like an RPM NEVRA string (e.g. from `rpm -qa` or `yum list`)
    first_token = line.split()[0]
    arch = ""
    candidate = first_token
    if "." in candidate:
        head, tail = candidate.rsplit(".", 1)
        if tail.lower() in KNOWN_ARCHES:
            arch = tail
            candidate = head

    match = _RPM_NEVRA_RE.match(candidate)
    if match:
        pkg_name = match.group("name")
        version = match.group("version")
        release = match.group("release")
        normalized = normalize_product_name(pkg_name)
        if normalized == "gpg-pubkey":
            return None
        return ParsedPackage(
            raw_line=line,
            package_name=pkg_name,
            normalized_product=normalized,
            version=version,
            release=release,
            arch=arch,
        )

    # Non-RPM pip/npm/docker formats: django==5.1.2, next@15.1.0, spring-boot:4.1.1
    m_delim = _DELIM_VER_RE.match(line)
    if m_delim:
        pkg_name = m_delim.group("name").strip()
        version = m_delim.group("version").strip()
        return ParsedPackage(
            raw_line=line,
            package_name=pkg_name,
            normalized_product=normalize_product_name(pkg_name),
            version=version,
            release="",
            arch="",
        )

    # Non-RPM hyphenated artifact-version format: spring-boot-4.1.1, log4j-core-2.23.1, tomcat-10.1.28
    m_dash = _NAME_DASH_VER_RE.match(line)
    if m_dash:
        pkg_name = m_dash.group("name").strip()
        version = m_dash.group("version").strip()
        return ParsedPackage(
            raw_line=line,
            package_name=pkg_name,
            normalized_product=normalize_product_name(pkg_name),
            version=version,
            release="",
            arch="",
        )

    m_simple = _SIMPLE_NAME_VER_RE.match(line)
    if m_simple:
        pkg_name = m_simple.group("name").strip()
        version = m_simple.group("version").strip()
        return ParsedPackage(
            raw_line=line,
            package_name=pkg_name,
            normalized_product=normalize_product_name(pkg_name),
            version=version,
            release="",
            arch="",
        )

    # Plain product name only (e.g., "Apache", "Synology DSM", "OpenSSL")
    return ParsedPackage(
        raw_line=line,
        package_name=line,
        normalized_product=normalize_product_name(line),
        version="",
        release="",
        arch="",
    )


def parse_rpm_list(text: str) -> list[ParsedPackage]:
    """Parse multi-line `rpm -qa` output into deduplicated ParsedPackage entries."""
    seen: set[tuple[str, str, str]] = set()
    results: list[ParsedPackage] = []
    for raw in (text or "").splitlines():
        parsed = parse_rpm_line(raw)
        if not parsed or not parsed.normalized_product:
            continue
        key = (parsed.package_name.lower(), parsed.version, parsed.release)
        if key in seen:
            continue
        seen.add(key)
        results.append(parsed)
    return results
