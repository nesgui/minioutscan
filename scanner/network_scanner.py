# minioutscan/scanner/network_scanner.py
"""Network scanner using python-nmap: host discovery, port scan, service and OS fingerprinting."""

import concurrent.futures
import ipaddress
import logging
import socket
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional

import nmap

from config import settings

logger = logging.getLogger(__name__)


@dataclass
class ServiceInfo:
    """Detected service on an open port."""
    port: int
    protocol: str  # tcp / udp
    state: str
    name: str
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    cpe: Optional[str] = None


@dataclass
class ScannedHost:
    """Result of a host scan."""
    ip: str
    hostname: Optional[str]
    state: str  # up / down
    os_guess: Optional[str]
    os_accuracy: Optional[int]
    open_ports: List[int] = field(default_factory=list)
    services: List[ServiceInfo] = field(default_factory=list)


class NetworkScanner:
    """Async-friendly wrapper around python-nmap for network discovery and enumeration."""

    def __init__(self) -> None:
        self._nm = nmap.PortScanner()

    # Ports pertinents pour un scan PCI DSS (évite de scanner tous les ports)
    PCI_PORT_LIST = (
        "21,22,23,25,80,88,110,111,135,137,138,139,143,161,162,"
        "389,443,445,512,513,514,636,1433,1521,2049,3306,3310,3389,"
        "5432,5601,5984,5985,5986,6379,8000,8014,8080,8089,8443,"
        "9000,9090,9200,9300,11211,12201,27017"
    )

    def scan_hosts_pci(self, target: str) -> List["ScannedHost"]:
        """Scan rapide ciblé sur les ports PCI DSS uniquement (timeout 60s, T4)."""
        return self.scan_hosts(
            target,
            port_range=self.PCI_PORT_LIST,
            arguments="-sT -Pn --host-timeout 60s --max-retries 1 -T4",
        )

    def scan_hosts(
        self,
        target: str,
        port_range: Optional[str] = None,
        arguments: str = "-sT -Pn -sV --host-timeout 300s --max-retries 2",
    ) -> List[ScannedHost]:
        """
        Scan a target (IP, CIDR, hostname) and return detailed host information.

        Par défaut : scan TCP « connect » (-sT) sans privilèges root, compatible worker Docker.
        (Évite -O / SYN qui échouent souvent sans capabilities réseau avancées.)

        Args:
            target: IP address, CIDR range (e.g. 192.168.1.0/24), or hostname
            port_range: Port range string (e.g. "1-5500"). Defaults to config value.
            arguments: Additional Nmap arguments

        Returns:
            List of ScannedHost objects
        """
        ports = port_range or settings.SCAN_DEFAULT_PORT_RANGE
        full_args = f"-p {ports} {arguments}"

        logger.info("Starting Nmap scan on %s with args: %s", target, full_args)
        try:
            self._nm.scan(hosts=target, arguments=full_args, sudo=False)
        except nmap.PortScannerError as exc:
            logger.error("Nmap scan error for %s: %s", target, exc)
            raise
        except Exception as exc:
            logger.error("Unexpected error during Nmap scan: %s", exc)
            raise

        return self._parse_results()

    def discover_hosts(self, network: str) -> List[str]:
        """
        Perform a ping sweep to discover live hosts on a network.

        Args:
            network: CIDR notation, e.g. '192.168.1.0/24'

        Returns:
            List of live IP addresses
        """
        logger.info("Ping sweep on network: %s", network)
        try:
            self._nm.scan(hosts=network, arguments="-sn")
        except Exception as exc:
            logger.error("Ping sweep error: %s", exc)
            return []

        return [host for host in self._nm.all_hosts() if self._nm[host].state() == "up"]

    # Ports testés pour détecter qu'un hôte est actif (TCP connect)
    _PROBE_PORTS = (80, 443, 22, 135, 445, 3389, 8080, 8443)
    _PROBE_TIMEOUT = 0.4   # secondes par tentative
    _PROBE_WORKERS = 150   # threads parallèles

    def _probe_host(self, ip: str) -> Optional[dict]:
        """Tente une connexion TCP sur plusieurs ports pour détecter si l'hôte est actif."""
        for port in self._PROBE_PORTS:
            try:
                with socket.create_connection((ip, port), timeout=self._PROBE_TIMEOUT):
                    hostname = self._reverse_lookup(ip)
                    return {"ip": ip, "hostname": hostname}
            except OSError:
                continue
        return None

    @staticmethod
    def _reverse_lookup(ip: str) -> Optional[str]:
        try:
            name = socket.gethostbyaddr(ip)[0]
            return name if name != ip else None
        except socket.herror:
            return None

    def discover_hosts_fast(self, network: str) -> List[dict]:
        """
        Découverte rapide par connexions TCP parallèles (sans nmap, sans root).
        Retourne [{ip, hostname}] pour chaque hôte actif.
        """
        logger.info("Fast socket sweep on %s", network)
        try:
            net = ipaddress.IPv4Network(network, strict=False)
        except ValueError:
            return []

        hosts = [str(h) for h in net.hosts()]
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self._PROBE_WORKERS) as ex:
            futures = {ex.submit(self._probe_host, ip): ip for ip in hosts}
            for fut in concurrent.futures.as_completed(futures):
                res = fut.result()
                if res:
                    results.append(res)

        results.sort(key=lambda h: list(map(int, h["ip"].split("."))))
        return results

    def discover_hosts_detailed(self, network: str) -> List[dict]:
        """
        Ping sweep returning ip + hostname for each live host.

        Args:
            network: CIDR notation, e.g. '192.168.1.0/24'

        Returns:
            List of dicts: [{ip, hostname}]
        """
        logger.info("Ping sweep (detailed) on network: %s", network)
        try:
            # -sn : pas de port scan  |  -T5 : timing agressif
            # --host-timeout 2s : abandonne un hôte après 2s
            # --max-rtt-timeout 500ms / --max-retries 0 : pas de retry
            self._nm.scan(
                hosts=network,
                arguments="-sn -T5 --host-timeout 2s --max-rtt-timeout 500ms --max-retries 0",
            )
        except Exception as exc:
            logger.error("Ping sweep error: %s", exc)
            return []

        results = []
        for host in self._nm.all_hosts():
            if self._nm[host].state() == "up":
                hostnames = self._nm[host].hostnames()
                hostname = hostnames[0].get("name") if hostnames else None
                results.append({"ip": host, "hostname": hostname or None})
        return results

    def _parse_results(self) -> List[ScannedHost]:
        """Parse nmap scan results into ScannedHost objects."""
        hosts: List[ScannedHost] = []

        for ip in self._nm.all_hosts():
            host_data = self._nm[ip]
            state = host_data.state()

            # Hostname
            hostname = None
            hostnames = host_data.hostnames()
            if hostnames:
                hostname = hostnames[0].get("name")

            # OS detection
            os_guess = None
            os_accuracy = None
            osmatch_list = host_data.get("osmatch", [])
            if osmatch_list:
                best = osmatch_list[0]
                os_guess = best.get("name")
                os_accuracy = int(best.get("accuracy", 0))

            services: List[ServiceInfo] = []
            open_ports: List[int] = []

            for proto in host_data.all_protocols():
                for port in host_data[proto].keys():
                    port_data = host_data[proto][port]
                    port_state = port_data.get("state", "")
                    if port_state == "open":
                        open_ports.append(port)
                        services.append(ServiceInfo(
                            port=port,
                            protocol=proto,
                            state=port_state,
                            name=port_data.get("name", ""),
                            product=port_data.get("product") or None,
                            version=port_data.get("version") or None,
                            extra_info=port_data.get("extrainfo") or None,
                            cpe=port_data.get("cpe") or None,
                        ))

            hosts.append(ScannedHost(
                ip=ip,
                hostname=hostname,
                state=state,
                os_guess=os_guess,
                os_accuracy=os_accuracy,
                open_ports=sorted(open_ports),
                services=services,
            ))
            logger.info(
                "Host %s (%s): state=%s, open_ports=%s",
                ip, hostname or "N/A", state, open_ports[:20],
            )

        return hosts


# Module-level scanner singleton
network_scanner = NetworkScanner()
