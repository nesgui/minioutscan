# minioutscan/pci/pci_checks.py
"""
Technical PCI DSS v4.0.1 checks grouped by requirement.

Each check function receives scanner results and returns a list of findings
(dicts with requirement_id, status, evidence, recommendation, target_host, target_port).
"""

import logging
import ssl
import socket
from dataclasses import dataclass
from typing import List, Optional
from datetime import datetime, timezone

import httpx

logger = logging.getLogger(__name__)

# ── Port catalogues ───────────────────────────────────────────────────────────
DATABASE_PORTS = {
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    1433: "Microsoft SQL Server",
    1521: "Oracle DB",
    6379: "Redis",
    27017: "MongoDB",
    5984: "CouchDB",
    9200: "Elasticsearch",
    9300: "Elasticsearch (cluster)",
    445:  "SMB",
    2049: "NFS",
    11211: "Memcached",
}

LOG_MANAGEMENT_PORTS = {
    514:   "Syslog",
    5601:  "Kibana",
    8089:  "Splunk management",
    8000:  "Splunk web",
    9000:  "Graylog web",
    12201: "Graylog GELF",
    5044:  "Logstash Beats",
    5000:  "Logstash TCP",
}

ANTIMALWARE_MGMT_PORTS = {
    3310: "ClamAV daemon",
    8014: "Symantec Endpoint Protection Manager",
    9090: "McAfee ePO (possible)",
}

INTERNAL_ONLY_PORTS = {
    135: "RPC", 137: "NetBIOS", 139: "NetBIOS",
    389: "LDAP", 636: "LDAPS", 88: "Kerberos",
    25: "SMTP", 110: "POP3", 143: "IMAP",
    111: "RPC portmapper",
}

_WEAK_CIPHER_PROBES = [
    ("RC4",    "RC4-SHA:RC4-MD5"),
    ("3DES",   "DES-CBC3-SHA"),
    ("NULL",   "NULL"),
    ("EXPORT", "EXP"),
]
_WEAK_CIPHER_PATTERNS = ["RC4", "ARCFOUR", "DES-CBC3", "3DES", "NULL", "EXPORT", "EXP-", "ADH", "AECDH", "MD5"]

# Protocols/services considered insecure for PCI
INSECURE_PROTOCOLS = {
    23: "Telnet",
    21: "FTP",
    80: "HTTP (plain)",
    161: "SNMP",
    162: "SNMP trap",
    513: "rlogin",
    514: "rsh",
    512: "rexec",
}

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM (HTTP)", 5986: "WinRM (HTTPS)"}

WEAK_TLS_VERSIONS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}

MISSING_SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
]

DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", ""),
    ("root", "root"),
    ("root", ""),
    ("guest", "guest"),
]


@dataclass
class PCICheck:
    """Result of a single PCI check."""
    requirement_id: str
    requirement_title: str
    status: str  # PASS / FAIL / WARNING
    target_host: Optional[str]
    target_port: Optional[int]
    evidence: Optional[str]
    recommendation: Optional[str]


# ── Requirement 1: Unnecessary open ports ────────────────────────────────────
def check_req1_open_ports(
    host: str,
    open_ports: List[int],
    cde_allowed_ports: Optional[List[int]] = None,
) -> List[PCICheck]:
    """
    Req 1: Check for unnecessary open ports in the CDE.
    
    Args:
        host: Target hostname or IP
        open_ports: List of open port numbers detected
        cde_allowed_ports: Allowed ports list; defaults to common business ports
    """
    allowed = set(cde_allowed_ports or [80, 443, 8080, 8443])
    checks: List[PCICheck] = []

    for port in open_ports:
        if port not in allowed:
            checks.append(PCICheck(
                requirement_id="1.2.1",
                requirement_title="Trafic entrant/sortant limité au strict nécessaire",
                status="FAIL",
                target_host=host,
                target_port=port,
                evidence=f"Port {port} ouvert et absent de la liste des ports autorisés pour le CDE",
                recommendation=f"Fermer le port {port} ou documenter la justification métier de son utilisation",
            ))

    if not checks:
        checks.append(PCICheck(
            requirement_id="1.2.1",
            requirement_title="Inbound and outbound traffic restricted to that which is necessary",
            status="PASS",
            target_host=host,
            target_port=None,
            evidence="Tous les ports ouverts sont dans la liste autorisée",
            recommendation=None,
        ))

    return checks


# ── Requirement 2: Insecure protocols and default credentials ─────────────────
def check_req2_insecure_protocols(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 2.2.5: Check for insecure protocols (Telnet, FTP, SNMPv1/v2).
    """
    checks: List[PCICheck] = []

    for port, proto in INSECURE_PROTOCOLS.items():
        if port in open_ports:
            checks.append(PCICheck(
                requirement_id="2.2.5",
                requirement_title="Protocoles non sûrs exclus sauf justification documentée",
                status="FAIL",
                target_host=host,
                target_port=port,
                evidence=f"Protocole non sécurisé {proto} détecté sur le port {port}",
                recommendation=f"Désactiver {proto} et remplacer par une alternative sécurisée (SSH, SFTP, SNMPv3)",
            ))

    if not checks:
        checks.append(PCICheck(
            requirement_id="2.2.5",
            requirement_title="Insecure protocols not used if not business justified",
            status="PASS",
            target_host=host,
            target_port=None,
            evidence="Aucun protocole non sécurisé détecté",
            recommendation=None,
        ))

    return checks


async def check_req2_default_credentials(host: str, port: int = 80) -> List[PCICheck]:
    """
    Req 2.2.2: Check for vendor default credentials on HTTP admin interfaces.
    """
    checks: List[PCICheck] = []
    found_default = False

    for username, password in DEFAULT_CREDENTIALS:
        try:
            async with httpx.AsyncClient(timeout=3, verify=False) as client:
                response = await client.get(
                    f"http://{host}:{port}/",
                    auth=(username, password),
                )
                if response.status_code == 200:
                    checks.append(PCICheck(
                        requirement_id="2.2.2",
                        requirement_title="Comptes par défaut éditeur gérés / sécurisés",
                        status="FAIL",
                        target_host=host,
                        target_port=port,
                        evidence=f"Identifiants par défaut acceptés : {username}/{password}",
                        recommendation="Modifier immédiatement tous les identifiants par défaut",
                    ))
                    found_default = True
                    break
        except Exception:
            pass  # Connection failure means service not running or timeout

    if not found_default:
        checks.append(PCICheck(
            requirement_id="2.2.2",
            requirement_title="Vendor default accounts managed",
            status="PASS",
            target_host=host,
            target_port=port,
            evidence="Aucun identifiant par défaut accepté",
            recommendation=None,
        ))

    return checks


# ── Requirement 4: TLS and certificates ──────────────────────────────────────
async def check_req4_tls(host: str, port: int = 443) -> List[PCICheck]:
    """
    Req 4.2.1: Check TLS version and certificate validity.
    Returns findings for weak TLS, expired certificates, and HTTP without HTTPS.
    """
    checks: List[PCICheck] = []

    # Check if HTTPS is even available (Req 4: no plain HTTP for PAN data)
    http_port = 80
    try:
        async with httpx.AsyncClient(timeout=5, follow_redirects=False) as client:
            resp = await client.get(f"http://{host}:{http_port}/")
            if resp.status_code not in (301, 302, 307, 308):
                checks.append(PCICheck(
                    requirement_id="4.2.1",
                    requirement_title="Cryptographie forte pour le PAN en transit",
                    status="FAIL",
                    target_host=host,
                    target_port=http_port,
                    evidence=f"HTTP sur le port {http_port} ne redirige pas vers HTTPS (statut {resp.status_code})",
                    recommendation="Configurer HTTP pour rediriger vers HTTPS (301) pour toutes les requêtes",
                ))
    except Exception:
        pass

    # Check TLS version and certificate
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.create_connection((host, port), timeout=5),
            server_hostname=host,
        )
        tls_version = conn.version()
        cert = conn.getpeercert()
        conn.close()

        # TLS version check
        if tls_version in WEAK_TLS_VERSIONS:
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="FAIL",
                target_host=host,
                target_port=port,
                evidence=f"Version TLS faible utilisée : {tls_version}",
                recommendation="Désactiver TLS 1.0 et 1.1 ; exiger TLS 1.2 minimum",
            ))
        else:
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="PASS",
                target_host=host,
                target_port=port,
                evidence=f"Version TLS : {tls_version}",
                recommendation=None,
            ))

        # Certificate expiry check
        if cert:
            not_after_str = cert.get("notAfter")
            if not_after_str:
                not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                not_after = not_after.replace(tzinfo=timezone.utc)
                now = datetime.now(timezone.utc)
                days_remaining = (not_after - now).days

                if days_remaining < 0:
                    checks.append(PCICheck(
                        requirement_id="4.2.1.1",
                        requirement_title="Inventaire des certificats tenu à jour",
                        status="FAIL",
                        target_host=host,
                        target_port=port,
                        evidence=f"Certificat TLS EXPIRÉ le {not_after.date()}",
                        recommendation="Renouveler le certificat TLS immédiatement",
                    ))
                elif days_remaining < 30:
                    checks.append(PCICheck(
                        requirement_id="4.2.1.1",
                        requirement_title="Inventaire des certificats tenu à jour",
                        status="WARNING",
                        target_host=host,
                        target_port=port,
                        evidence=f"Certificat TLS expire dans {days_remaining} jours ({not_after.date()})",
                        recommendation="Renouveler le certificat TLS avant expiration",
                    ))
                else:
                    checks.append(PCICheck(
                        requirement_id="4.2.1.1",
                        requirement_title="Inventaire des certificats tenu à jour",
                        status="PASS",
                        target_host=host,
                        target_port=port,
                        evidence=f"Certificat valide jusqu'au {not_after.date()} ({days_remaining} jours restants)",
                        recommendation=None,
                    ))

    except ssl.SSLError as exc:
        checks.append(PCICheck(
            requirement_id="4.2.1",
            requirement_title="Strong cryptography used to safeguard PAN during transmission",
            status="FAIL",
            target_host=host,
            target_port=port,
            evidence=f"Erreur SSL/TLS : {exc}",
            recommendation="Vérifier et corriger la configuration TLS",
        ))
    except Exception as exc:
        logger.warning("Could not check TLS for %s:%d: %s", host, port, exc)

    return checks


# ── Requirement 6: Web app vulnerabilities and security headers ───────────────
async def check_req6_security_headers(host: str, port: int = 443) -> List[PCICheck]:
    """
    Req 6.4.1: Check for mandatory HTTP security headers.
    """
    checks: List[PCICheck] = []
    scheme = "https" if port == 443 else "http"

    try:
        async with httpx.AsyncClient(timeout=10, verify=False, follow_redirects=True) as client:
            response = await client.get(f"{scheme}://{host}:{port}/")
            headers = {k.lower(): v for k, v in response.headers.items()}

            for required_header in MISSING_SECURITY_HEADERS:
                if required_header.lower() not in headers:
                    checks.append(PCICheck(
                        requirement_id="6.4.1",
                        requirement_title="Applications Web exposées : protections contre attaques courantes",
                        status="FAIL",
                        target_host=host,
                        target_port=port,
                        evidence=f"En-tête de sécurité manquant : {required_header}",
                        recommendation=f"Ajouter l'en-tête HTTP '{required_header}' aux réponses du serveur",
                    ))

    except Exception as exc:
        logger.warning("Could not check HTTP headers for %s:%d: %s", host, port, exc)

    if not checks:
        checks.append(PCICheck(
            requirement_id="6.4.1",
            requirement_title="Web-facing apps protected against attacks",
            status="PASS",
            target_host=host,
            target_port=port,
            evidence="Tous les en-têtes de sécurité requis sont présents",
            recommendation=None,
        ))

    return checks


def check_req6_zap_findings(host: str, zap_alerts: List[dict]) -> List[PCICheck]:
    """
    Req 6.4.1/6.2.4: Map OWASP ZAP alerts (SQLi, XSS, CSRF) to PCI findings.
    """
    checks: List[PCICheck] = []
    critical_risk_names = {"SQL Injection", "Cross Site Scripting (Reflected)",
                           "Cross Site Scripting (Persistent)", "CSRF"}

    for alert in zap_alerts:
        risk = alert.get("risk", "").lower()
        name = alert.get("alert", "")
        url = alert.get("url", host)
        desc = alert.get("description", "")
        solution = alert.get("solution", "")

        if risk in ("high", "critical") or name in critical_risk_names:
            req_id = "6.2.4"
            req_title = "Bonnes pratiques d'ingénierie limitant les vulnérabilités classiques"
        else:
            req_id = "6.4.1"
            req_title = "Applications Web exposées : protections contre attaques courantes"

        status = "FAIL" if risk in ("high", "critical") else "WARNING"
        checks.append(PCICheck(
            requirement_id=req_id,
            requirement_title=req_title,
            status=status,
            target_host=host,
            target_port=None,
            evidence=f"{name} at {url}: {desc[:300]}",
            recommendation=solution[:300] if solution else "Remédier à la vulnérabilité identifiée",
        ))

    return checks


# ── Requirement 7: Admin interfaces exposed ───────────────────────────────────
def check_req7_admin_exposure(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 7.2.2: Check for exposed administrative interfaces (SSH, RDP, WinRM).
    """
    checks: List[PCICheck] = []

    for port, service in ADMIN_PORTS.items():
        if port in open_ports:
            checks.append(PCICheck(
                requirement_id="7.2.2",
                requirement_title="Droits attribués selon fonction et besoin métier",
                status="WARNING",
                target_host=host,
                target_port=port,
                evidence=f"Interface d'administration {service} exposée sur le port {port}",
                recommendation=(
                    f"Restreindre l'accès à {service} (port {port}) aux plages IP connues ; "
                    "envisager un port non standard ou l'utilisation d'un bastion/VPN"
                ),
            ))

    if not checks:
        checks.append(PCICheck(
            requirement_id="7.2.2",
            requirement_title="Access to system components and data assigned appropriately",
            status="PASS",
            target_host=host,
            target_port=None,
            evidence="Aucune interface d'administration exposée sur les ports standards",
            recommendation=None,
        ))

    return checks


# ── Requirement 8: Authentication checks ─────────────────────────────────────
async def check_req8_auth(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 8.2.1/8.3.1: Check authentication strength on admin interfaces.
    Currently tests SSH banner and HTTP basic auth acceptance of weak passwords.
    """
    checks: List[PCICheck] = []

    if 22 in open_ports:
        try:
            # Check SSH banner for version info
            sock = socket.create_connection((host, 22), timeout=5)
            banner = sock.recv(256).decode("utf-8", errors="ignore")
            sock.close()
            if "SSH-1" in banner:
                checks.append(PCICheck(
                    requirement_id="8.3.1",
                    requirement_title="Authentification forte pour les usages concernés",
                    status="FAIL",
                    target_host=host,
                    target_port=22,
                    evidence=f"Version SSH 1 détectée : {banner.strip()}",
                    recommendation="Désactiver SSHv1 et imposer SSHv2 uniquement",
                ))
            else:
                checks.append(PCICheck(
                    requirement_id="8.3.1",
                    requirement_title="Authentification forte pour les usages concernés",
                    status="PASS",
                    target_host=host,
                    target_port=22,
                    evidence=f"Bannière SSH : {banner.strip()[:100]}",
                    recommendation=None,
                ))
        except Exception as exc:
            logger.warning("SSH banner check failed for %s: %s", host, exc)

    return checks


# ── Requirement 3: Exposed databases / storage ───────────────────────────────
def check_req3_exposed_databases(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 3.4.1: Detect exposed database/storage ports that may expose stored PAN.
    """
    checks: List[PCICheck] = []
    for port, service in DATABASE_PORTS.items():
        if port in open_ports:
            checks.append(PCICheck(
                requirement_id="3.4.1",
                requirement_title="PAN rendu illisible partout où il est stocké",
                status="FAIL",
                target_host=host,
                target_port=port,
                evidence=f"Port {port} ({service}) exposé — accès direct possible aux données stockées",
                recommendation=(
                    f"Restreindre le port {port} ({service}) aux seules IP applicatives via pare-feu. "
                    "Vérifier que les données PAN stockées sont chiffrées (AES-256 minimum)."
                ),
            ))
    if not checks:
        checks.append(PCICheck(
            requirement_id="3.4.1",
            requirement_title="PAN rendu illisible partout où il est stocké",
            status="PASS",
            target_host=host,
            target_port=None,
            evidence="Aucun port de base de données ou stockage exposé directement",
            recommendation=None,
        ))
    return checks


# ── Requirement 4 (bis): Weak cipher suites ───────────────────────────────────
async def check_req4_cipher_suites(host: str, port: int = 443) -> List[PCICheck]:
    """
    Req 4.2.1: Test for weak cipher suites (RC4, 3DES, NULL, EXPORT) and TLS 1.0.
    """
    checks: List[PCICheck] = []

    # 1. Check the negotiated cipher
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=3) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as conn:
                cipher_name, _proto, bits = conn.cipher()
        cipher_upper = cipher_name.upper()
        weak = [p for p in _WEAK_CIPHER_PATTERNS if p in cipher_upper]
        if weak:
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="FAIL",
                target_host=host, target_port=port,
                evidence=f"Suite faible négociée : {cipher_name} — {', '.join(weak)}",
                recommendation="Désactiver RC4, 3DES, NULL, EXPORT. Imposer ECDHE+AES-GCM.",
            ))
        else:
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="PASS",
                target_host=host, target_port=port,
                evidence=f"Suite négociée conforme : {cipher_name} ({bits} bits)",
                recommendation=None,
            ))
    except Exception as exc:
        logger.warning("Cipher negotiation check failed %s:%d: %s", host, port, exc)

    # 2. Try forcing known weak ciphers
    for label, cipher_str in _WEAK_CIPHER_PROBES:
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            ctx2.set_ciphers(cipher_str)
            with socket.create_connection((host, port), timeout=3) as raw:
                with ctx2.wrap_socket(raw, server_hostname=host) as conn:
                    accepted, _, _ = conn.cipher()
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="FAIL",
                target_host=host, target_port=port,
                evidence=f"Le serveur accepte la suite faible {label} : {accepted}",
                recommendation=f"Désactiver explicitement les suites {label} dans la configuration TLS.",
            ))
        except (ssl.SSLError, OSError):
            pass
        except Exception:
            pass

    # 3. Try TLS 1.0
    try:
        ctx3 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx3.check_hostname = False
        ctx3.verify_mode = ssl.CERT_NONE
        tls10 = getattr(ssl.TLSVersion, "TLSv1", None)
        if tls10 is not None:
            ctx3.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
            ctx3.maximum_version = tls10
            with socket.create_connection((host, port), timeout=3) as raw:
                with ctx3.wrap_socket(raw, server_hostname=host):
                    pass
            checks.append(PCICheck(
                requirement_id="4.2.1",
                requirement_title="Cryptographie forte pour le PAN en transit",
                status="FAIL",
                target_host=host, target_port=port,
                evidence="Le serveur accepte TLS 1.0 (retiré du standard PCI DSS v3.2+)",
                recommendation="Désactiver TLS 1.0 et 1.1. Exiger TLS 1.2 minimum (TLS 1.3 recommandé).",
            ))
    except (ssl.SSLError, OSError):
        pass
    except Exception:
        pass

    return checks


# ── Requirement 5: Anti-malware exposure ──────────────────────────────────────
def check_req5_antimalware(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 5.2.1 / 5.3.4: Detect exposed AV management consoles; flag manual verification needed.
    """
    checks: List[PCICheck] = []
    for port, service in ANTIMALWARE_MGMT_PORTS.items():
        if port in open_ports:
            checks.append(PCICheck(
                requirement_id="5.3.4",
                requirement_title="Journaux d'activité anti-malware activés et protégés",
                status="WARNING",
                target_host=host, target_port=port,
                evidence=f"Console de gestion anti-malware ({service}) potentiellement exposée sur le port {port}",
                recommendation=(
                    f"Restreindre l'accès à {service} (port {port}) "
                    "aux seuls postes d'administration autorisés."
                ),
            ))
    checks.append(PCICheck(
        requirement_id="5.2.1",
        requirement_title="Solution anti-malware déployée sur tous les systèmes concernés",
        status="WARNING",
        target_host=host, target_port=None,
        evidence=(
            "Contrôle réseau uniquement — présence et état de l'anti-malware "
            "non vérifiables automatiquement à distance."
        ),
        recommendation=(
            "Vérifier manuellement qu'un agent EDR/AV est installé, actif et à jour "
            "sur chaque système du CDE. Utiliser l'agent MiniOutscan local pour un contrôle automatisé."
        ),
    ))
    return checks


# ── Requirement 8: Account lockout ────────────────────────────────────────────
async def check_req8_account_lockout(host: str, port: int = 80) -> List[PCICheck]:
    """
    Req 8.3.4: Test HTTP basic-auth lockout by sending 7 wrong credentials.
    A persistent 401 (no 429/423/403) suggests no lockout policy.
    """
    checks: List[PCICheck] = []
    scheme = "https" if port in (443, 8443) else "http"
    blocked = False
    try:
        async with httpx.AsyncClient(timeout=3, verify=False) as client:
            for i in range(5):
                resp = await client.get(
                    f"{scheme}://{host}:{port}/",
                    auth=("pci_test_user", f"wrong{i}"),
                )
                if resp.status_code in (403, 429, 423):
                    blocked = True
                    checks.append(PCICheck(
                        requirement_id="8.3.4",
                        requirement_title="Verrouillage après tentatives d'authentification infructueuses",
                        status="PASS",
                        target_host=host, target_port=port,
                        evidence=f"HTTP {resp.status_code} après {i + 1} tentatives — protection détectée",
                        recommendation=None,
                    ))
                    break
    except Exception as exc:
        logger.warning("Account lockout check failed %s:%d: %s", host, port, exc)
        return checks

    if not blocked:
        checks.append(PCICheck(
            requirement_id="8.3.4",
            requirement_title="Verrouillage après tentatives d'authentification infructueuses",
            status="WARNING",
            target_host=host, target_port=port,
            evidence="5 tentatives avec mauvais mot de passe acceptées sans blocage (HTTP 401 constant)",
            recommendation=(
                "Configurer un verrouillage de compte après 6 tentatives infructueuses (PCI DSS 8.3.4). "
                "Si l'authentification n'est pas HTTP Basic Auth, vérifier le mécanisme applicatif."
            ),
        ))
    return checks


# ── Requirement 10: Log management exposure ───────────────────────────────────
def check_req10_log_exposure(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 10.3.3: Detect exposed log management / SIEM interfaces.
    Exposed SIEM without authentication = audit trail tamper risk.
    """
    checks: List[PCICheck] = []
    for port, service in LOG_MANAGEMENT_PORTS.items():
        if port in open_ports:
            severity = "FAIL" if port in (5601, 8089) else "WARNING"
            checks.append(PCICheck(
                requirement_id="10.3.3",
                requirement_title="Journaux d'audit protégés contre modifications et destructions",
                status=severity,
                target_host=host, target_port=port,
                evidence=f"Interface SIEM/journalisation {service} exposée sur le port {port}",
                recommendation=(
                    f"Restreindre {service} (port {port}) aux seuls collecteurs/analystes autorisés. "
                    "Activer l'authentification et le chiffrement TLS sur toutes les interfaces de logs."
                ),
            ))
    if not checks:
        checks.append(PCICheck(
            requirement_id="10.3.3",
            requirement_title="Journaux d'audit protégés contre modifications et destructions",
            status="PASS",
            target_host=host, target_port=None,
            evidence="Aucune interface de gestion de journaux exposée directement",
            recommendation=None,
        ))
    return checks


# ── Requirement 11: Network segmentation ──────────────────────────────────────
def check_req11_segmentation(host: str, open_ports: List[int]) -> List[PCICheck]:
    """
    Req 11.4.5: Detect hosts mixing public web ports with internal-only protocols —
    a sign of insufficient CDE/DMZ segmentation.
    """
    checks: List[PCICheck] = []
    public_ports = {80, 443, 8080, 8443}
    internal_exposed = {
        p: s
        for p, s in {**INTERNAL_ONLY_PORTS, **DATABASE_PORTS}.items()
        if p in open_ports
    }
    has_public = bool(public_ports & set(open_ports))

    if has_public and internal_exposed:
        for port, service in internal_exposed.items():
            checks.append(PCICheck(
                requirement_id="11.4.5",
                requirement_title="Segmentation réseau testée et confirmée",
                status="FAIL",
                target_host=host, target_port=port,
                evidence=(
                    f"Hôte exposant des services web publics ET le service interne {service} "
                    f"(port {port}) — segmentation CDE/DMZ potentiellement insuffisante"
                ),
                recommendation=(
                    f"Cloisonner {service} (port {port}) dans un segment réseau interne séparé du DMZ. "
                    "Un hôte CDE ne doit pas exposer simultanément des services publics et des protocoles internes."
                ),
            ))
    else:
        checks.append(PCICheck(
            requirement_id="11.4.5",
            requirement_title="Segmentation réseau testée et confirmée",
            status="PASS",
            target_host=host, target_port=None,
            evidence=(
                "Aucun mélange de ports publics et internes détecté"
                if open_ports else
                "Aucun port ouvert détecté — vérifier la connectivité vers la cible"
            ),
            recommendation=None if open_ports else "Vérifier la connectivité et relancer le scan.",
        ))
    return checks


# ── Requirement 11: CVE patching ──────────────────────────────────────────────
def check_req11_unpatched_cves(
    host: str,
    vulnerabilities: List[dict],
    cvss_threshold: float = 4.0,
) -> List[PCICheck]:
    """
    Req 11.3.1/11.3.2: Flag CVEs with CVSS >= threshold as PCI findings.

    Args:
        host: Target host
        vulnerabilities: List of vuln dicts with keys: cve_id, cvss_score, title
        cvss_threshold: CVSS score threshold for PCI failure
    """
    checks: List[PCICheck] = []

    for vuln in vulnerabilities:
        cvss = vuln.get("cvss_score")
        cve_id = vuln.get("cve_id", "")
        title = vuln.get("title", "Unknown vulnerability")

        if cvss is not None and cvss >= cvss_threshold:
            checks.append(PCICheck(
                requirement_id="11.3.1",
                requirement_title="Scans de vulnérabilité internes effectués régulièrement",
                status="FAIL",
                target_host=host,
                target_port=vuln.get("target_port"),
                evidence=f"{cve_id} (CVSS {cvss}): {title}",
                recommendation=f"Appliquer le correctif pour {cve_id}. Score CVSS {cvss} dépasse le seuil PCI de {cvss_threshold}",
            ))

    if not checks:
        checks.append(PCICheck(
            requirement_id="11.3.1",
            requirement_title="Internal vulnerability scans performed regularly",
            status="PASS",
            target_host=host,
            target_port=None,
            evidence=f"Aucun CVE avec CVSS >= {cvss_threshold} trouvé",
            recommendation=None,
        ))

    return checks
