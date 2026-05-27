# minioutscan/agent/endpoint_agent.py
"""
MiniOutscan Endpoint Agent.

Lightweight Python agent installed on Windows/Linux endpoints.
Collects security-relevant data and ships it to the central API.

Usage:
    python endpoint_agent.py --api-url https://minioutscan.internal --secret <secret>
    python endpoint_agent.py --api-url https://minioutscan.internal --secret <secret> --once

    Double-clic (exe PyInstaller) : fichier MiniOutscanAgent.ini avec api_url et secret
    (voir MiniOutscanAgent.ini.example). Emplacements : dossier de l EXE, ou dossier parent
    (ex. agent/ si l EXE est sous agent/dist/).

"""

import argparse
import configparser
import csv
import io
import json
import logging
import os
import platform
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import httpx

try:
    from compliance_collectors import build_compliance_bundle
except ImportError:
    from agent.compliance_collectors import build_compliance_bundle

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

COLLECT_INTERVAL_SECONDS = 86400  # 24 hours
INI_FILENAME = "MiniOutscanAgent.ini"


def agent_base_dir() -> Path:
    """Répertoire de l’exe (mode PyInstaller) ou du dossier contenant endpoint_agent.py."""
    if getattr(sys, "frozen", False) and getattr(sys, "executable", None):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _candidate_ini_paths() -> List[Path]:
    """Ordre : dossier de l exe (PyInstaller) ou script ; puis dossier parent (exe sous dist/)."""
    base = agent_base_dir()
    paths: List[Path] = [base / INI_FILENAME]
    if getattr(sys, "frozen", False):
        paths.append(base.parent / INI_FILENAME)
    return paths


def resolve_ini_path() -> Optional[Path]:
    """Premier fichier INI présent parmi les emplacements pris en charge."""
    for p in _candidate_ini_paths():
        if p.is_file():
            return p
    return None


def load_minioutscan_ini() -> Dict[str, object]:
    """Lit MiniOutscanAgent.ini (emplacements multiples si exe dans dist/)."""
    path = resolve_ini_path()
    if path is None:
        return {}
    cp = configparser.ConfigParser(interpolation=None)
    try:
        cp.read(path, encoding="utf-8")
    except configparser.Error as exc:
        logger.warning("INI illisible %s : %s", path, exc)
        return {}
    if "agent" not in cp:
        logger.warning(
            'Fichier %s sans section [agent] — vérifiez le format.',
            path,
        )
        return {}
    sec = cp["agent"]
    out: Dict[str, object] = {}

    api = (sec.get("api_url") or sec.get("api-url") or "").strip()
    if api:
        out["api_url"] = api
    secret = (sec.get("secret") or "").strip()
    if secret:
        out["secret"] = secret

    once_raw = (sec.get("once") or "").strip().lower()
    if once_raw in ("1", "true", "oui", "yes"):
        out["once"] = True
    elif once_raw in ("0", "false", "non", "no"):
        out["once"] = False

    interval_raw = (sec.get("interval") or "").strip()
    if interval_raw.isdigit():
        out["interval"] = int(interval_raw)

    logger.info("Configuration lue depuis %s", path)
    return out


# ── Collectors ────────────────────────────────────────────────────────────────
def get_hostname() -> str:
    return socket.gethostname()


def get_os_info() -> dict:
    """Return OS name and version."""
    return {
        "os": platform.system(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
    }


def get_ip_addresses() -> List[str]:
    """Return all non-loopback IPv4 addresses."""
    try:
        hostname = socket.gethostname()
        ips = socket.getaddrinfo(hostname, None)
        return list({info[4][0] for info in ips if ":" not in info[4][0] and info[4][0] != "127.0.0.1"})
    except Exception:
        return []


def get_installed_software_linux() -> List[dict]:
    """Get installed packages on Linux via dpkg or rpm."""
    packages = []
    try:
        # Debian/Ubuntu
        result = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
            capture_output=True, text=True, timeout=30
        )
        for line in result.stdout.strip().split("\n"):
            parts = line.split("\t")
            if len(parts) == 2:
                packages.append({"name": parts[0], "version": parts[1], "has_known_cve": False})
    except FileNotFoundError:
        try:
            # RHEL/CentOS
            result = subprocess.run(
                ["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}\n"],
                capture_output=True, text=True, timeout=30
            )
            for line in result.stdout.strip().split("\n"):
                parts = line.split("\t")
                if len(parts) == 2:
                    packages.append({"name": parts[0], "version": parts[1], "has_known_cve": False})
        except Exception as exc:
            logger.warning("Could not retrieve installed software: %s", exc)
    except Exception as exc:
        logger.warning("dpkg-query error: %s", exc)

    return packages


def get_installed_software_windows() -> List[dict]:
    """Get installed software on Windows via registry."""
    packages = []
    try:
        import winreg
        key_paths = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ]
        for key_path in key_paths:
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                    for i in range(winreg.QueryInfoKey(key)[0]):
                        try:
                            subkey_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, subkey_name) as subkey:
                                try:
                                    name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                                    version = winreg.QueryValueEx(subkey, "DisplayVersion")[0]
                                    packages.append({
                                        "name": name,
                                        "version": version,
                                        "has_known_cve": False,
                                    })
                                except FileNotFoundError:
                                    pass
                        except Exception:
                            pass
            except Exception:
                pass
    except ImportError:
        logger.info("winreg not available (non-Windows platform)")
    return packages


def get_missing_patches_linux() -> List[dict]:
    """Get upgradable packages on Linux via apt or dnf/yum."""
    patches = []

    # Debian / Ubuntu — apt list --upgradable
    try:
        result = subprocess.run(
            ["apt-get", "-s", "upgrade"],
            capture_output=True, text=True, timeout=60,
            env={**__import__("os").environ, "DEBIAN_FRONTEND": "noninteractive"},
        )
        # Each "Inst <pkg> [current] (<new> ...)" line is an upgradable package
        for line in result.stdout.splitlines():
            if line.startswith("Inst "):
                parts = line.split()
                pkg_name = parts[1] if len(parts) > 1 else line
                new_version = None
                # Format: Inst pkg [old_ver] (new_ver ...)
                for i, token in enumerate(parts):
                    if token.startswith("(") and i > 1:
                        new_version = token.lstrip("(")
                        break
                patches.append({
                    "kb_id": None,
                    "package": pkg_name,
                    "new_version": new_version,
                    "description": f"Upgradable package: {pkg_name}",
                    "cve_id": None,
                    "cvss_score": None,
                })
        if patches:
            return patches
    except FileNotFoundError:
        pass  # apt-get not available, try dnf/yum
    except Exception as exc:
        logger.warning("apt-get upgrade simulation error: %s", exc)

    # RHEL / CentOS / Fedora — dnf check-update or yum check-update
    for cmd in (["dnf", "check-update"], ["yum", "check-update"]):
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=60,
            )
            # dnf/yum returns exit code 100 when updates are available — not an error
            for line in result.stdout.splitlines():
                parts = line.split()
                # Output format: <pkg.arch>  <new_version>  <repo>
                if len(parts) >= 2 and "." in parts[0] and not line.startswith(" "):
                    pkg_name = parts[0]
                    new_version = parts[1]
                    patches.append({
                        "kb_id": None,
                        "package": pkg_name,
                        "new_version": new_version,
                        "description": f"Upgradable package: {pkg_name}",
                        "cve_id": None,
                        "cvss_score": None,
                    })
            return patches
        except FileNotFoundError:
            continue
        except Exception as exc:
            logger.warning("%s error: %s", cmd[0], exc)
            continue

    return patches


def _subprocess_win_kwargs(timeout: int = 120) -> dict:
    kw: dict = {
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if platform.system() == "Windows" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW
    return kw


def _run_console_output_windows(cmd: List[str], *, timeout: int = 60) -> str:
    """
    Sortie console Windows avec repli cp1252/cp850 si l outil n émet pas d UTF-8.
    Utile pour netstat / outils hérités.
    """
    kw: dict = {"capture_output": True, "timeout": timeout}
    if platform.system() == "Windows" and hasattr(subprocess, "CREATE_NO_WINDOW"):
        kw["creationflags"] = subprocess.CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, **kw)
    except Exception as exc:
        logger.debug("console cmd %s: %s", cmd[0] if cmd else "?", exc)
        return ""
    blob = p.stdout or b""
    if not isinstance(blob, (bytes, bytearray)):
        return str(blob).strip()
    for enc in ("utf-8", "cp65001", "cp1252", "cp850"):
        try:
            return blob.decode(enc, errors="strict").strip()
        except (UnicodeDecodeError, LookupError):
            continue
    return blob.decode("utf-8", errors="replace").strip()


def _get_hotfixes_powershell_tsv() -> List[dict]:
    """Get-HotFix via sortie TSV (évite les séparateurs CSV selon la locale française)."""
    patches: List[dict] = []
    cmd_text = (
        "$tab=[char]9; "
        "$rows=@(Get-HotFix -ErrorAction SilentlyContinue | Select-Object -First 120); "
        "foreach ($x in $rows) { "
        "$d=([string]$x.Description) -replace '[\\r\\n\\t]',' '; "
        "Write-Output ([string]$x.HotFixID + $tab + $d + $tab + [string]$x.InstalledOn) "
        "}"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(),
        )
        buf = (result.stdout or "").strip()
        if not buf:
            logger.debug(
                "PowerShell Get-HotFix TSV vide (code=%s stderr=%s)",
                result.returncode,
                (result.stderr or "")[:400],
            )
            return patches
        for raw in buf.splitlines():
            line = raw.lstrip("\ufeff").strip()
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            kb = parts[0].strip()
            desc = parts[1].strip() if len(parts) > 1 else ""
            inst = parts[2].strip() if len(parts) > 2 else ""
            if not kb or kb.lower() == "hotfixid":
                continue
            patches.append({
                "kb_id": kb,
                "description": desc or None,
                "installed_on": inst or None,
                "cve_id": None,
                "cvss_score": None,
            })
    except FileNotFoundError:
        logger.debug("powershell.exe introuvable")
    except Exception as exc:
        logger.warning("PowerShell Get-HotFix TSV: %s", exc)
    return patches


def _get_hotfixes_wmic() -> List[dict]:
    """Secours si PowerShell échoue (WMIC retiré sur certaines éditions Windows 11)."""
    patches: List[dict] = []
    try:
        result = subprocess.run(
            ["wmic", "qfe", "get", "HotFixID,Description,InstalledOn", "/format:csv"],
            **_subprocess_win_kwargs(),
        )
        buf = (result.stdout or "").lstrip("\ufeff").strip()
        if not buf:
            return patches
        lines = [ln for ln in buf.splitlines() if ln.strip()]
        if not lines:
            return patches
        for row in csv.DictReader(io.StringIO("\n".join(lines))):
            kb = (row.get("HotFixID") or "").strip()
            if not kb or kb.lower() == "hotfixid":
                continue
            patches.append({
                "kb_id": kb,
                "description": (row.get("Description") or "").strip() or None,
                "installed_on": (row.get("InstalledOn") or "").strip() or None,
                "cve_id": None,
                "cvss_score": None,
            })
    except FileNotFoundError:
        pass
    except Exception as exc:
        logger.debug("WMIC qfe: %s", exc)
    return patches


def _get_hotfixes_cim_tsv() -> List[dict]:
    """Secours : Win32_QuickFixEngineering via CIM (souvent meilleur que Get-HotFix sur certaines éditions)."""
    patches: List[dict] = []
    cmd_text = (
        "$tab=[char]9; "
        "$r=@(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction SilentlyContinue); "
        "foreach ($x in $r) { "
        "$d=(([string]$x.Description) -replace '[\\r\\n\\t]',' '); "
        "Write-Output (([string]$x.HotFixID)+$tab+$d+$tab+([string]$x.InstalledOn)) "
        "}"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(),
        )
        buf = (result.stdout or "").strip()
        if not buf:
            return patches
        for raw in buf.splitlines():
            line = raw.lstrip("\ufeff").strip()
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            kb = parts[0].strip()
            desc = parts[1].strip() if len(parts) > 1 else ""
            inst = parts[2].strip() if len(parts) > 2 else ""
            if not kb or kb.lower() == "hotfixid":
                continue
            patches.append({
                "kb_id": kb,
                "description": desc or None,
                "installed_on": inst or None,
                "cve_id": None,
                "cvss_score": None,
            })
    except Exception as exc:
        logger.debug("Get-CimInstance QFE: %s", exc)
    return patches


def _get_windows_update_history_tsv() -> List[dict]:
    """
    Historique des installations Windows Update (COM WUA).
    Sur Windows 10/11 récents, Win32_QuickFixEngineering est souvent incomplet ; WUA reste une source utile.
    """
    patches: List[dict] = []
    cmd_text = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "try {"
        " $s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); "
        " $n=[int]$s.GetTotalHistoryCount(); "
        " if ($n -le 0) { exit 0 }; "
        " $scan=[Math]::Min($n,150); "
        " $c=0; "
        " for ($i=$n-1; $i -ge [Math]::Max(0,$n-$scan); $i--) { "
        "  $h=@($s.QueryHistory($i,1))[0]; if ($null -eq $h) { continue }; "
        "  if ([int]$h.Operation -ne 1) { continue }; "
        "  $rc=[int]$h.ResultCode; "
        "  if ($rc -ne 2 -and $rc -ne 3) { continue }; "
        "  $t=([string]$h.Title) -replace '\r|\n|\t',' '; "
        "  $d=$h.Date.ToString('s'); "
        "  Write-Output ($d+'`t'+$t+'`t'+$rc); "
        "  $c++; if ($c -ge 50) { break } }"
        " } catch { exit 1 }"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(timeout=120),
        )
        buf = (result.stdout or "").strip()
        if not buf:
            logger.debug(
                "WUA history vide (code=%s stderr=%s)",
                result.returncode,
                (result.stderr or "")[:300],
            )
            return patches
        kb_re = re.compile(r"\bKB[\s\-]?(\d+)\b", re.I)
        for raw in buf.splitlines():
            line = raw.lstrip("\ufeff").strip()
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            date_s, title = parts[0].strip(), parts[1].strip()
            if not title:
                continue
            mkb = kb_re.search(title)
            kb_id = f"KB{mkb.group(1)}" if mkb else "Windows Update"
            patches.append({
                "kb_id": kb_id,
                "description": title or None,
                "installed_on": date_s or None,
                "cve_id": None,
                "cvss_score": None,
            })
    except FileNotFoundError:
        logger.debug("powershell.exe introuvable (WUA)")
    except Exception as exc:
        logger.warning("Windows Update history (COM): %s", exc)
    return patches


def _get_updates_event_log() -> List[dict]:
    """
    Recupère les mises à jour installées depuis l'Event Log système.
    Event ID 19 = Windows Update installation réussie (WindowsUpdateClient).
    Ne nécessite PAS les droits administrateur — fonctionne sur Windows 10/11.
    """
    patches: List[dict] = []
    cmd_text = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$tab=[char]9; "
        "try { "
        "$evts = Get-WinEvent -LogName 'System' -MaxEvents 1000 -ErrorAction SilentlyContinue "
        "  | Where-Object { $_.Id -eq 19 -and $_.ProviderName -match 'WindowsUpdateClient' }; "
        "if ($null -eq $evts) { exit 0 }; "
        "foreach ($e in ($evts | Select-Object -First 10)) { "
        "  $msg = ($e.Message -split [char]10)[0] -replace '[\\r\\t]',' '; "
        "  $kb = if ($e.Message -match '(KB\\d+)') { $matches[1] } else { 'Windows Update' }; "
        "  Write-Output ($e.TimeCreated.ToString('s') + $tab + $kb + $tab + $msg) "
        "} } catch { exit 1 }"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(timeout=60),
        )
        buf = (result.stdout or "").strip()
        if not buf:
            return patches
        for raw in buf.splitlines():
            line = raw.lstrip("﻿").strip()
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) < 2:
                continue
            date_s = parts[0].strip()
            kb_id = parts[1].strip() if len(parts) > 1 else "Windows Update"
            desc = parts[2].strip() if len(parts) > 2 else ""
            patches.append({
                "kb_id": kb_id,
                "description": desc or None,
                "installed_on": date_s or None,
                "cve_id": None,
                "cvss_score": None,
            })
    except FileNotFoundError:
        logger.debug("powershell.exe introuvable (Event Log)")
    except Exception as exc:
        logger.warning("Event Log updates: %s", exc)
    return patches


def get_missing_patches_windows() -> List[dict]:
    """
    Correctifs KB installés — tente plusieurs méthodes par ordre de fiabilité.
    Sur Windows 11 22H2+, Get-HotFix/WMI est souvent vide ; l'Event Log est le
    seul accès fiable sans droits administrateur.
    """
    patches: List[dict] = []
    try:
        import wmi

        c = wmi.WMI()
        update_searcher = c.Win32_QuickFixEngineering()
        for patch in update_searcher:
            patches.append({
                "kb_id": patch.HotFixID,
                "description": patch.Description,
                "installed_on": str(patch.InstalledOn),
                "cve_id": None,
                "cvss_score": None,
            })
    except ImportError:
        logger.debug("wmi module not available — trying PowerShell Get-HotFix")
    except Exception as exc:
        logger.warning("WMI error getting patches: %s — trying PowerShell", exc)

    if patches:
        return patches
    ps = _get_hotfixes_powershell_tsv()
    if ps:
        logger.info("Windows hotfixes: %d via PowerShell (TSV)", len(ps))
        return ps
    cim = _get_hotfixes_cim_tsv()
    if cim:
        logger.info("Windows hotfixes: %d via Win32_QuickFixEngineering (CIM)", len(cim))
        return cim
    wm = _get_hotfixes_wmic()
    if wm:
        logger.info("Windows hotfixes: %d via WMIC", len(wm))
        return wm
    wua = _get_windows_update_history_tsv()
    if wua:
        logger.info("Windows updates: %d via historique Windows Update (COM)", len(wua))
        return wua
    # Dernier recours : Event Log — fonctionne sans admin sur Windows 10/11
    evts = _get_updates_event_log()
    if evts:
        logger.info("Windows updates: %d via Event Log (ID 19)", len(evts))
        return evts
    return []


def collect_tcp_listen_ports_local() -> List[int]:
    """
    Ports TCP en LISTEN sur la machine de l agent (instantané local).
    Distinct du scan Nmap (réseau) : permet d afficher au moins une vue utile même sans audit netsec.
    """
    out: List[int] = []
    if platform.system() == "Windows":
        dotnet_ps = (
            "[System.Net.NetworkInformation.IPGlobalProperties]::GetActiveTcpListeners() "
            "| ForEach-Object { $_.Port } | Sort-Object -Unique "
            "| ForEach-Object { [string]$PSItem }"
        )
        for label, snippet in (
            ("IPGlobalProperties", dotnet_ps),
            (
                "Get-NetTCPConnection",
                "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue "
                "| ForEach-Object { $_.LocalPort } | Sort-Object -Unique "
                "| ForEach-Object { [string]$PSItem }",
            ),
        ):
            if out:
                break
            try:
                r = subprocess.run(
                    ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", snippet],
                    **_subprocess_win_kwargs(timeout=90),
                )
                txt = (r.stdout or "").strip()
                if txt:
                    logger.debug("ports collectés via %s", label)
                for ln in txt.splitlines():
                    s = ln.strip().lstrip("\ufeff")
                    if s.isdigit():
                        p = int(s)
                        if 1 <= p <= 65535:
                            out.append(p)
            except Exception as exc:
                logger.debug("écoute TCP (%s): %s", label, exc)

        if not out:
            try:
                ntxt = _run_console_output_windows(["cmd", "/c", "netstat", "-ano"], timeout=60)
                listen_re = re.compile(r":(\d{1,5})(?:\s|$)")
                listen_hint = re.compile(r"(LISTEN|ÉCOUT|ECOUTE)", re.I)
                for line in ntxt.splitlines():
                    lu = line.upper()
                    if "TCP" not in lu or not listen_hint.search(line):
                        continue
                    for m in listen_re.finditer(line):
                        p = int(m.group(1))
                        if 1 <= p <= 65535:
                            out.append(p)
            except Exception as exc:
                logger.debug("netstat ports: %s", exc)

        return sorted(set(out))[:240]

    try:
        r = subprocess.run(
            ["ss", "-tln", "-H"],
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        tok_re = re.compile(r":(\d{1,5})(?:\s|$)")
        for line in (r.stdout or "").splitlines():
            m = tok_re.findall(line)
            for g in m:
                p = int(g)
                if 1 <= p <= 65535:
                    out.append(p)
    except FileNotFoundError:
        logger.debug("ss -tln indisponible")
    except Exception as exc:
        logger.debug("ss -tln: %s", exc)

    return sorted(set(out))[:240]


def get_active_services_linux() -> List[str]:
    """Get list of active systemd services."""
    try:
        result = subprocess.run(
            ["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain"],
            capture_output=True, text=True, timeout=20,
        )
        services = []
        for line in result.stdout.strip().split("\n"):
            parts = line.split()
            if parts and parts[0].endswith(".service"):
                services.append(parts[0])
        return services
    except Exception as exc:
        logger.warning("Could not list services: %s", exc)
        return []


def get_active_services_windows() -> List[str]:
    """Services Windows en cours d'exécution via PowerShell Get-Service."""
    cmd_text = (
        "Get-Service -ErrorAction SilentlyContinue "
        "| Where-Object { $_.Status -eq 'Running' } "
        "| Sort-Object DisplayName "
        "| ForEach-Object { $_.DisplayName + '|' + $_.Name }"
    )
    services: List[str] = []
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(timeout=60),
        )
        for raw in (result.stdout or "").splitlines():
            line = raw.lstrip("﻿").strip()
            if line and "|" in line:
                display, name = line.split("|", 1)
                display, name = display.strip(), name.strip()
                label = f"{display} ({name})" if display and name and display != name else (display or name)
                if label:
                    services.append(label)
    except Exception as exc:
        logger.warning("get_active_services_windows: %s", exc)
    return services


def get_local_accounts_linux() -> List[str]:
    """Return non-system local user accounts (UID >= 1000)."""
    accounts = []
    try:
        with open("/etc/passwd") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) >= 3 and int(parts[2]) >= 1000:
                    accounts.append(parts[0])
    except Exception as exc:
        logger.warning("Could not read /etc/passwd: %s", exc)
    return accounts


def get_local_accounts_windows() -> List[str]:
    """Comptes locaux Windows via PowerShell Get-LocalUser."""
    cmd_text = (
        "$tab=[char]9; "
        "Get-LocalUser -ErrorAction SilentlyContinue "
        "| ForEach-Object { "
        "  $en = if ($_.Enabled) { 'Actif' } else { 'Désactivé' }; "
        "  Write-Output ($_.Name + $tab + $en) "
        "}"
    )
    accounts: List[str] = []
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd_text],
            **_subprocess_win_kwargs(timeout=30),
        )
        for raw in (result.stdout or "").splitlines():
            line = raw.lstrip("﻿").strip()
            if not line:
                continue
            parts = line.split("\t", 1)
            name = parts[0].strip()
            status = parts[1].strip() if len(parts) > 1 else ""
            if name:
                accounts.append(f"{name} ({status})" if status else name)
    except Exception as exc:
        logger.warning("get_local_accounts_windows: %s", exc)

    if not accounts:
        # Repli : net user (toujours disponible)
        try:
            out = _run_console_output_windows(["net", "user"], timeout=20)
            capture = False
            for line in out.splitlines():
                if "----" in line:
                    capture = True
                    continue
                if capture and line.strip():
                    if "La commande" in line or "The command" in line:
                        break
                    for tok in line.split():
                        tok = tok.strip()
                        if tok:
                            accounts.append(tok)
        except Exception as exc:
            logger.debug("net user fallback: %s", exc)

    return accounts


# ── Report assembly ───────────────────────────────────────────────────────────
def collect_report() -> dict:
    """Collect all endpoint data and return as a dict payload."""
    system = platform.system()
    hostname = get_hostname()
    os_info = get_os_info()
    ips = get_ip_addresses()

    if system == "Windows":
        software = get_installed_software_windows()
        patches = get_missing_patches_windows()
        services = get_active_services_windows()
        accounts = get_local_accounts_windows()
    else:
        software = get_installed_software_linux()
        patches = get_missing_patches_linux()
        services = get_active_services_linux()
        accounts = get_local_accounts_linux()

    # Conformité : sur Windows « missing_patches » contient les hotfixes installés (WMI) ;
    # sur Linux les mises à jour en attente.
    missing_pkg = patches if system != "Windows" else []
    installed_win = patches if system == "Windows" else []
    recent_updates, compliance_findings = build_compliance_bundle(
        system, missing_pkg, installed_win
    )

    listening = collect_tcp_listen_ports_local()

    return {
        "hostname": hostname,
        "os": os_info["os"],
        "os_version": os_info["os_version"],
        "ip_addresses": ips,
        "installed_software": software,
        "missing_patches": patches,
        "recent_system_updates": recent_updates,
        "compliance_findings": compliance_findings,
        "active_services": services,
        "local_accounts": accounts,
        "tcp_listen_ports": listening,
        "vulnerabilities": [],  # CVE optionnel enrichi côté serveur
        "collection_time": datetime.now(timezone.utc).isoformat(),
    }


def ship_report(api_url: str, secret: str, payload: dict) -> bool:
    """POST the report to the central MiniOutscan API."""
    endpoint = f"{api_url.rstrip('/')}/agent/report"
    headers = {
        "Content-Type": "application/json",
        "X-Agent-Secret": secret,
    }
    try:
        response = httpx.post(endpoint, json=payload, headers=headers, timeout=30)
        if response.status_code in (200, 201):
            logger.info("Report shipped successfully to %s", endpoint)
            return True
        else:
            logger.error("Server returned status %d: %s", response.status_code, response.text)
            return False
    except Exception as exc:
        logger.error("Failed to ship report to %s: %s", endpoint, exc)
        return False


def _pause_console_if_frozen() -> None:
    """
    Garder la console ouverte après un double-clic sur l exe (PyInstaller).
    Définir MINIOUTSCAN_AGENT_NO_PAUSE=1 pour la tâche planifiée / scripts sans interaction.
    """
    if os.environ.get("MINIOUTSCAN_AGENT_NO_PAUSE", "").strip() in ("1", "true", "yes", "oui"):
        return
    if not getattr(sys, "frozen", False):
        return
    if sys.stdin is None or not sys.stdin.isatty():
        return
    try:
        print("\n" + "=" * 60)
        input("MiniOutscan Agent — Appuyez sur Entree pour fermer cette fenetre… ")
    except (EOFError, OSError):
        pass


# ── Entry point ───────────────────────────────────────────────────────────────
def main() -> None:
    ini_settings = load_minioutscan_ini()

    parser = argparse.ArgumentParser(description="MiniOutscan Endpoint Agent")
    parser.add_argument("--api-url", default=None, help="MiniOutscan API base URL (sinon clé api_url dans INI)")
    parser.add_argument("--secret", default=None, help="Agent shared secret (sinon clé secret dans INI)")
    parser.add_argument("--once", action="store_true", help="Run once and exit")
    parser.add_argument("--interval", type=int, default=None,
                        help="Collection interval in seconds (default: 86400 ou clé interval dans INI)")
    args = parser.parse_args()

    api_url = args.api_url or ini_settings.get("api_url")
    secret = args.secret or ini_settings.get("secret")
    if not api_url or not secret:
        searched = "; ".join(str(p) for p in _candidate_ini_paths())
        parser.error(
            "Indiquez --api-url et --secret sur la ligne de commande, "
            "ou créez MiniOutscanAgent.ini (section [agent], clés api_url et secret). "
            f"Emplacements essayés / attendus : {searched}"
        )

    interval = args.interval if args.interval is not None else ini_settings.get("interval")
    if interval is None:
        interval = COLLECT_INTERVAL_SECONDS
    once = args.once or (ini_settings.get("once") is True)

    logger.info("MiniOutscan Agent starting on host: %s", get_hostname())

    while True:
        try:
            logger.info("Collecting endpoint data...")
            report = collect_report()
            logger.info(
                "Collected: %d software entries, %d patches, %d services",
                len(report["installed_software"]),
                len(report["missing_patches"]),
                len(report["active_services"]),
            )
            ship_report(api_url, secret, report)
        except Exception as exc:
            logger.error("Agent collection/ship error: %s", exc)

        if once:
            break

        logger.info("Sleeping for %d seconds until next collection...", interval)
        time.sleep(interval)


if __name__ == "__main__":
    try:
        main()
    finally:
        _pause_console_if_frozen()
