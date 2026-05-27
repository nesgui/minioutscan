# minioutscan/agent/compliance_collectors.py
"""Contrôles de conformité locale (poste) — rapport pour MiniOutscan (texte français)."""

from __future__ import annotations

import logging
import platform
import re
from datetime import datetime
import shutil
import subprocess
from typing import Any, Dict, List

logger = logging.getLogger(__name__)


def _run(cmd: List[str], *, timeout: int = 45) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "not_found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except Exception as exc:
        return 1, "", str(exc)


def _windows_installed_on_sort_key(installed_on: object) -> datetime:
    """Classe les QFE même quand InstalledOn est localisé (chaîne non triable lexicographiquement)."""
    raw = installed_on
    if raw is None:
        return datetime.min
    if isinstance(raw, datetime):
        return raw
    s = str(raw).strip()
    if not s:
        return datetime.min
    fmts = (
        "%Y-%m-%dT%H:%M:%S",        # ISO 8601 (WUA COM output)
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%d/%m/%Y %H:%M:%S",        # FR locale 24h
        "%d/%m/%Y",
        "%m/%d/%Y %H:%M:%S",        # US locale 24h (Get-HotFix Windows 11)
        "%m/%d/%Y %I:%M:%S %p",     # US locale 12h AM/PM
        "%m/%d/%Y",
        "%d.%m.%Y",
    )
    for fmt in fmts:
        try:
            return datetime.strptime(s[:32], fmt)
        except ValueError:
            continue
    return datetime.min


def collect_recent_updates_summary(
    system: str, missing_patches: List[dict], installed_windows_hotfixes: List[dict],
) -> List[str]:
    """Trois dernières mises à jour pertinentes affichées côté interface."""
    rows: List[str] = []
    if system == "Windows" and installed_windows_hotfixes:
        sorted_p = sorted(
            installed_windows_hotfixes,
            key=lambda x: _windows_installed_on_sort_key(x.get("installed_on")),
            reverse=True,
        )[:3]
        for p in sorted_p:
            kb = p.get("kb_id")
            kb_s = str(kb).strip() if kb not in (None, "") else "?"
            when = p.get("installed_on")
            when_s = str(when).strip() if when not in (None, "") else "?"
            desc = (p.get("description") or "").strip()
            rows.append(f"Correctif Windows {kb_s} ({when_s}) — {desc}" if desc else f"Correctif Windows {kb_s} ({when_s})")
    elif missing_patches:
        for p in missing_patches[:3]:
            pkg = p.get("package") or p.get("kb_id") or "?"
            ver = p.get("new_version") or ""
            desc = p.get("description") or "Mise à jour du système en attente"
            rows.append(f"{desc} — {pkg} {ver}".strip())

    if system == "Windows" and not rows:
        rows.append(
            "Aucun correctif listé (Get-HotFix/WMI). Relancez l’agent en administrateur "
            "ou vérifiez que PowerShell n’est pas restreint par stratégie."
        )
    while len(rows) < 3:
        rows.append("—")
    return rows[:3]


def _firewall_findings_linux() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if shutil.which("ufw"):
        code, stdout, _ = _run(["ufw", "status"])
        low = stdout.lower()
        if code == 0 and "inactive" in low:
            out.append({
                "title": "Pare-feu (UFW) inactif",
                "description": "Le pare-feu UFW est désactivé. Le trafic entrant peut être trop permissif.",
                "severity": "HIGH",
                "category": "firewall",
            })
        elif code == 0 and "active" in low:
            pass
        return out
    if shutil.which("firewall-cmd"):
        code, stdout, _ = _run(["firewall-cmd", "--state"])
        if code == 0 and "running" not in stdout.lower():
            out.append({
                "title": "FirewallD ne semble pas actif",
                "description": f"État rapporté : {stdout.strip() or '—'}",
                "severity": "HIGH",
                "category": "firewall",
            })
        return out
    _, stdout, _ = _run(["iptables", "-S"], timeout=10)
    if stdout.strip():
        pass
    return out


def _firewall_findings_windows() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    code, stdout, _ = _run(
        ["netsh", "advfirewall", "show", "allprofiles"],
        timeout=30,
    )
    if code != 0:
        out.append({
            "title": "État du pare-feu Windows non vérifiable",
            "description": "La commande netsh n’a pas pu confirmer l’activation du pare-feu Windows.",
            "severity": "MEDIUM",
            "category": "firewall",
        })
        return out
    tl = stdout.lower()
    # French / English installs
    if "désactivé" in tl or " désactivée" in tl or "disabled" in tl or "state off" in tl:
        neg = tl.count("désactiv") + tl.count("disabled") + tl.count("state off")
        if neg >= 1:
            out.append({
                "title": "Au moins un profil pare-feu Windows semble désactivé",
                "description": "Vérifiez le Pare-feu Windows Defender dans les stratégies de sécurité.",
                "severity": "HIGH",
                "category": "firewall",
            })
    return out


def disk_encryption_findings(system: str) -> List[Dict[str, Any]]:
    """Heuristiques : aide à la priorisation (pas un audit matériel certifié)."""    
    out: List[Dict[str, Any]] = []
    if system == "Windows":
        code, stdout, stderr = _run(["manage-bde", "-status", "C:"], timeout=45)
        combo = (stderr or "") + (stdout or "")
        combo_lc = combo.lower()
        # Accès refusé : message EN/FR + bannière manage-bde sur la même sortie
        if (
            "access a required resource was denied" in combo_lc
            or "administrative rights" in combo_lc
            or "elevated command prompt" in combo_lc
            or ("was denied" in combo_lc and "bitlocker drive encryption" in combo_lc)
            or ("refusé" in combo_lc and "bitlocker" in combo_lc)
            or ("accès" in combo_lc and "refusé" in combo_lc)
        ):
            return [{
                "title": "BitLocker (C:) : contrôle impossible sans droits administrateur",
                "description": (
                    "Windows a refusé l’exécution complète de manage-bde (accès système réservé "
                    "aux administrateurs). Relancez MiniOutscanAgent en « Exécuter en tant "
                    "qu’administrateur » pour confirmer l’état du chiffrement."
                ),
                "severity": "INFO",
                "category": "disk_encryption",
                "solution": (
                    "Clic droit sur MiniOutscanAgent.exe → Exécuter en tant qu’administrateur, "
                    "puis relancer une collecte (once = true dans l’INI)."
                ),
            }]
        if code != 0 and not stdout.strip():
            return [{
                "title": "Impossible de lire BitLocker sur le volume C:",
                "description": combo[:500] or "Exécutez l’agent en administrateur ou vérifiez que BitLocker est disponible.",
                "severity": "LOW",
                "category": "disk_encryption",
            }]
        tl = stdout.lower()
        if "fully encrypted" in tl or "chiffrement intégral" in tl or "encryption is in progress" in tl:
            return []
        if "protection off" in tl or "protection désactivée" in tl or "not protected" in tl or "protection status: off" in tl:
            out.append({
                "title": "Volume système non protégé par BitLocker (ou protection désactivée)",
                "description": "Les données au repos peuvent être lues hors ligne. Activez BitLocker conformément à votre politique.",
                "severity": "HIGH",
                "category": "disk_encryption",
            })
        elif stdout.strip():
            if "was denied" in combo_lc and ("bitlocker" in combo_lc or "manage-bde" in combo_lc):
                return [{
                    "title": "BitLocker (C:) : contrôle impossible sans droits administrateur",
                    "description": (
                        "Windows a refusé l’exécution complète de manage-bde (accès système réservé "
                        "aux administrateurs). Relancez MiniOutscanAgent en « Exécuter en tant "
                        "qu’administrateur » pour confirmer l’état du chiffrement."
                    ),
                    "severity": "INFO",
                    "category": "disk_encryption",
                    "solution": (
                        "Clic droit sur MiniOutscanAgent.exe → Exécuter en tant qu’administrateur, "
                        "puis relancer une collecte (once = true dans l’INI)."
                    ),
                }]
            out.append({
                "title": "État BitLocker à confirmer manuellement pour C:",
                "description": stdout[:900],
                "severity": "LOW",
                "category": "disk_encryption",
            })
        return out

    code, dm, _ = _run(["lsblk", "-d", "-o", "TYPE", "-n"])
    lines = dm.lower().splitlines()
    if any("crypt" in ln for ln in lines):
        return []

    _, src, _ = _run(["findmnt", "-n", "-o", "SOURCE", "/"], timeout=10)
    s = src.strip()
    if s.startswith("/dev/mapper/"):
        return []
    if s.startswith("/dev/") and "mapper" not in s:
        out.append({
            "title": "Racine sur volume bloc — chiffrement LUKS/DM non observé lors de ce contrôle",
            "description": f"Montage : {s}. À confirmer avec votre gestionnaire d’images (possible FDE niveau hyperviseur).",
            "severity": "MEDIUM",
            "category": "disk_encryption",
        })
    return out


def password_policy_findings(system: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if system == "Windows":
        code, stdout, _ = _run(["net", "accounts"], timeout=20)
        if code != 0:
            return [{
                "title": "Politique de mot de passe Windows non lisible",
                "description": "net accounts a échoué — exécution en administrateur peut être requise.",
                "severity": "LOW",
                "category": "password_policy",
            }]
        min_len_match = re.search(
            r"Longueur minimale.*?(\d+)\s|Minimum password length\s+(\d+)",
            stdout,
            re.I,
        )
        n = None
        if min_len_match:
            n = next((int(x) for x in min_len_match.groups() if x), None)
        if n is not None and n < 12:
            out.append({
                "title": "Longueur minimale des mots de passe trop faible pour une politique stricte",
                "description": f"Valeur actuelle rapportée : {n} caractères (PCI / bonnes pratiques : au moins 12–14 selon votre politique).",
                "severity": "MEDIUM",
                "category": "password_policy",
            })
        elif n is None and "mot de passe" not in stdout.lower() and "password" not in stdout.lower():
            out.append({
                "title": "Paramètres de politique locale des mots de passe non analysables",
                "description": stdout[:400],
                "severity": "LOW",
                "category": "password_policy",
            })
        return out

    try:
        with open("/etc/login.defs") as fp:
            text = fp.read()
    except OSError:
        return [{
            "title": "Impossible de lire /etc/login.defs pour la politique de mots de passe",
            "description": "—",
            "severity": "LOW",
            "category": "password_policy",
        }]
    m = re.search(r"PASS_MIN_LEN\s+(\d+)", text)
    if m and int(m.group(1)) < 8:
        out.append({
            "title": "/etc/login.defs : PASS_MIN_LEN inférieure à une politique commune (8)",
            "description": f"Valeur lue : {m.group(1)}. Ajustez login.defs ou PAM (pam_pwquality).",
            "severity": "MEDIUM",
            "category": "password_policy",
        })
    return out


def pending_updates_severity(system: str, missing_patches_count: int) -> List[Dict[str, Any]]:
    if missing_patches_count <= 10:
        return []
    return [{
        "title": "Volume important de mises à jour en attente",
        "description": f"{missing_patches_count} correctifs ou paquets en attente. Risque accru de vulnérabilités exploitables.",
        "severity": "MEDIUM",
        "category": "compliance_updates",
    }]


def build_compliance_bundle(
    system: str,
    missing_patches: List[dict],
    installed_windows_hotfixes: List[dict],
) -> tuple[List[str], List[Dict[str, Any]]]:
    findings: List[Dict[str, Any]] = []

    findings.extend(password_policy_findings(system))
    findings.extend(disk_encryption_findings(system))
    if system == "Windows":
        findings.extend(_firewall_findings_windows())
    else:
        findings.extend(_firewall_findings_linux())
    findings.extend(pending_updates_severity(system, len(missing_patches)))

    recent = collect_recent_updates_summary(system, missing_patches, installed_windows_hotfixes)
    return recent, findings
