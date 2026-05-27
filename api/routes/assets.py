# minioutscan/api/routes/assets.py
"""CRUD routes for assets and asset groups."""

import asyncio
import ipaddress
import json
import logging
import re
import socket
import subprocess
import sys
from typing import List, Optional

import psutil
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from api.dependencies import get_db, get_current_user, require_analyst
from api.json_util import safe_json_list
from models.asset import Asset, AssetGroup, AssetCriticality
from models.user import User
from scanner.network_scanner import network_scanner

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/assets", tags=["assets"])


# ── Schemas ───────────────────────────────────────────────────────────────────
class AssetCreate(BaseModel):
    ip: Optional[str] = None
    hostname: Optional[str] = None
    domain: Optional[str] = None
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    tags: Optional[List[str]] = None
    description: Optional[str] = None
    is_in_cde: bool = False


class AssetUpdate(BaseModel):
    ip: Optional[str] = None
    hostname: Optional[str] = None
    domain: Optional[str] = None
    criticality: Optional[AssetCriticality] = None
    tags: Optional[List[str]] = None
    description: Optional[str] = None
    is_in_cde: Optional[bool] = None


class AssetResponse(BaseModel):
    id: int
    ip: Optional[str]
    hostname: Optional[str]
    domain: Optional[str]
    criticality: AssetCriticality
    tags: Optional[List[str]]
    description: Optional[str]
    is_in_cde: bool

    model_config = {"from_attributes": True}


class NetworkHostResponse(BaseModel):
    ip: str
    hostname: Optional[str] = None


class GroupCreate(BaseModel):
    name: str
    description: Optional[str] = None
    asset_ids: Optional[List[int]] = None


class GroupResponse(BaseModel):
    id: int
    name: str
    description: Optional[str]
    asset_count: int

    model_config = {"from_attributes": True}


# ── Assets ────────────────────────────────────────────────────────────────────
@router.get("", response_model=List[AssetResponse])
async def list_assets(
    criticality: Optional[AssetCriticality] = Query(None),
    is_in_cde: Optional[bool] = Query(None),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[AssetResponse]:
    """Return all assets with optional filters."""
    q = select(Asset)
    if criticality:
        q = q.where(Asset.criticality == criticality)
    if is_in_cde is not None:
        q = q.where(Asset.is_in_cde == is_in_cde)
    result = await db.execute(q)
    assets = result.scalars().all()

    def _to_response(a: Asset) -> AssetResponse:
        tags = safe_json_list(a.tags, context=f"asset[{a.id}].tags")
        return AssetResponse(
            id=a.id, ip=a.ip, hostname=a.hostname, domain=a.domain,
            criticality=a.criticality, tags=tags,
            description=a.description, is_in_cde=a.is_in_cde,
        )

    return [_to_response(a) for a in assets]


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
async def create_asset(
    body: AssetCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> AssetResponse:
    """Create a new asset."""
    if not body.ip and not body.hostname and not body.domain:
        raise HTTPException(status_code=400, detail="At least one of ip, hostname, domain is required")

    asset = Asset(
        ip=body.ip,
        hostname=body.hostname,
        domain=body.domain,
        criticality=body.criticality,
        tags=json.dumps(body.tags) if body.tags else None,
        description=body.description,
        is_in_cde=body.is_in_cde,
    )
    db.add(asset)
    try:
        await db.commit()
        await db.refresh(asset)
    except Exception as exc:
        await db.rollback()
        logger.error("Failed to create asset: %s", exc)
        raise HTTPException(status_code=500, detail="Erreur lors de la création de l'asset.")
    logger.info("Created asset id=%d", asset.id)
    tags = safe_json_list(asset.tags, context=f"asset[{asset.id}].tags")
    return AssetResponse(
        id=asset.id, ip=asset.ip, hostname=asset.hostname, domain=asset.domain,
        criticality=asset.criticality, tags=tags,
        description=asset.description, is_in_cde=asset.is_in_cde,
    )


@router.put("/{asset_id}", response_model=AssetResponse)
async def update_asset(
    asset_id: int,
    body: AssetUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> AssetResponse:
    """Update an existing asset."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")

    for field, value in body.model_dump(exclude_none=True).items():
        if field == "tags":
            setattr(asset, field, json.dumps(value))
        else:
            setattr(asset, field, value)

    try:
        await db.commit()
        await db.refresh(asset)
    except Exception as exc:
        await db.rollback()
        logger.error("Failed to update asset %d: %s", asset_id, exc)
        raise HTTPException(status_code=500, detail="Erreur lors de la mise à jour de l'asset.")
    tags = safe_json_list(asset.tags, context=f"asset[{asset.id}].tags")
    return AssetResponse(
        id=asset.id, ip=asset.ip, hostname=asset.hostname, domain=asset.domain,
        criticality=asset.criticality, tags=tags,
        description=asset.description, is_in_cde=asset.is_in_cde,
    )


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: int,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> None:
    """Delete an asset."""
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    asset = result.scalar_one_or_none()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    try:
        await db.delete(asset)
        await db.commit()
    except Exception as exc:
        await db.rollback()
        logger.error("Failed to delete asset %d: %s", asset_id, exc)
        raise HTTPException(status_code=500, detail="Erreur lors de la suppression de l'asset.")
    logger.info("Deleted asset id=%d", asset_id)


# ── Network Discovery ─────────────────────────────────────────────────────────
_VIRTUAL_IFACE_PREFIXES = ("lo", "docker", "virbr", "vbox", "vmnet", "br-", "veth", "dummy", "tun", "tap", "wsl")
_PING_CONCURRENCY = 80     # pings simultanés
_PING_TIMEOUT = 1.5        # secondes par ping subprocess
_TCP_PORTS = (80, 443, 22, 135, 445, 3389, 8080)
_TCP_TIMEOUT = 0.4
_TCP_CONCURRENCY = 150
_DISCOVERY_TIMEOUT = 30


def _get_best_local_subnet() -> Optional[str]:
    """Subnet de la première interface physique non-virtuelle, plafonné à /24."""
    for iface, addrs in psutil.net_if_addrs().items():
        if any(iface.lower().startswith(p) for p in _VIRTUAL_IFACE_PREFIXES):
            continue
        for addr in addrs:
            if addr.family != socket.AF_INET:
                continue
            ip, mask = addr.address, addr.netmask
            if not ip or not mask or ip.startswith("127.") or ip.startswith("169.254."):
                continue
            try:
                net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                if net.prefixlen < 24:
                    net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                logger.info("Interface sélectionnée : %s → subnet %s", iface, net)
                return str(net)
            except ValueError:
                continue
    return None


def _arp_hosts(subnet: str) -> List[dict]:
    """Lit le cache ARP du système pour trouver des hôtes connus sur le subnet."""
    try:
        out = subprocess.check_output(
            ["arp", "-a"] if sys.platform == "win32" else ["arp", "-n"],
            text=True, timeout=5,
        )
        net = ipaddress.IPv4Network(subnet, strict=False)
        # Windows: "  192.168.1.1    aa-bb-cc-dd-ee-ff  dynamic"
        # Linux:   "192.168.1.1 ether aa:bb:cc:dd:ee:ff C eth0"
        pattern = r"(\d{1,3}(?:\.\d{1,3}){3})"
        hosts = []
        for ip in re.findall(pattern, out):
            try:
                if ipaddress.IPv4Address(ip) in net:
                    hosts.append({"ip": ip, "hostname": None})
            except ValueError:
                pass
        logger.info("ARP cache : %d hôtes trouvés sur %s", len(hosts), subnet)
        return hosts
    except Exception as exc:
        logger.warning("ARP lookup failed: %s", exc)
        return []


async def _ping_ip(ip: str, sem: asyncio.Semaphore) -> Optional[str]:
    """Ping ICMP via subprocess asyncio. Retourne l'IP si l'hôte répond."""
    async with sem:
        if sys.platform == "win32":
            cmd = ["ping", "-n", "1", "-w", "800", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=_PING_TIMEOUT)
            return ip if proc.returncode == 0 else None
        except Exception:
            return None


async def _tcp_probe_ip(ip: str, sem: asyncio.Semaphore) -> Optional[str]:
    """Tente une connexion TCP sur ports courants. Retourne l'IP si un port répond."""
    async with sem:
        for port in _TCP_PORTS:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=_TCP_TIMEOUT
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return ip
            except Exception:
                continue
    return None


async def _resolve_hostname(ip: str, loop: asyncio.AbstractEventLoop) -> Optional[str]:
    try:
        name, *_ = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
        return name if name != ip else None
    except Exception:
        return None


@router.get("/network-hosts", response_model=List[NetworkHostResponse])
async def discover_network_hosts(
    subnet: Optional[str] = Query(None, description="CIDR ex: 192.168.1.0/24"),
    _: User = Depends(get_current_user),
) -> List[NetworkHostResponse]:
    """Découverte des hôtes actifs : ARP cache + ping ICMP + TCP probe."""
    if subnet:
        try:
            ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            raise HTTPException(status_code=400, detail="Subnet CIDR invalide")
        target = subnet
    else:
        target = _get_best_local_subnet()
        if not target:
            raise HTTPException(status_code=404, detail="Aucune interface réseau locale détectée.")

    logger.info("Découverte réseau sur %s", target)
    net = ipaddress.IPv4Network(target, strict=False)
    all_ips = [str(h) for h in net.hosts()]
    loop = asyncio.get_event_loop()

    # ── Étape 1 : ARP cache (instantané) ──────────────────────────────────────
    arp_found: set = {h["ip"] for h in _arp_hosts(target)}

    # ── Étape 2 : Ping ICMP + TCP probe en parallèle ──────────────────────────
    ping_sem = asyncio.Semaphore(_PING_CONCURRENCY)
    tcp_sem = asyncio.Semaphore(_TCP_CONCURRENCY)

    try:
        ping_results, tcp_results = await asyncio.wait_for(
            asyncio.gather(
                asyncio.gather(*[_ping_ip(ip, ping_sem) for ip in all_ips]),
                asyncio.gather(*[_tcp_probe_ip(ip, tcp_sem) for ip in all_ips]),
            ),
            timeout=_DISCOVERY_TIMEOUT,
        )
    except asyncio.TimeoutError:
        logger.warning("Timeout découverte réseau sur %s", target)
        raise HTTPException(status_code=504, detail="Scan réseau trop long, réessayez avec un subnet plus petit.")

    alive_ips = arp_found | {ip for ip in ping_results if ip} | {ip for ip in tcp_results if ip}

    if not alive_ips:
        return []

    # ── Étape 3 : Reverse DNS pour chaque hôte trouvé ─────────────────────────
    sorted_ips = sorted(alive_ips, key=lambda ip: list(map(int, ip.split("."))))
    hostnames = await asyncio.gather(*[_resolve_hostname(ip, loop) for ip in sorted_ips])

    return [
        NetworkHostResponse(ip=ip, hostname=hn)
        for ip, hn in zip(sorted_ips, hostnames)
    ]


# ── Asset Groups ──────────────────────────────────────────────────────────────
@router.get("/groups", response_model=List[GroupResponse])
async def list_groups(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[GroupResponse]:
    """Return all asset groups."""
    result = await db.execute(select(AssetGroup).options(selectinload(AssetGroup.assets)))
    groups = result.scalars().all()
    return [
        GroupResponse(id=g.id, name=g.name, description=g.description, asset_count=len(g.assets))
        for g in groups
    ]


@router.post("/groups", response_model=GroupResponse, status_code=status.HTTP_201_CREATED)
async def create_group(
    body: GroupCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_analyst),
) -> GroupResponse:
    """Create a new asset group."""
    group = AssetGroup(name=body.name, description=body.description)
    if body.asset_ids:
        res = await db.execute(select(Asset).where(Asset.id.in_(body.asset_ids)))
        group.assets = list(res.scalars().all())
    db.add(group)
    await db.commit()
    await db.refresh(group)
    return GroupResponse(id=group.id, name=group.name, description=group.description, asset_count=len(group.assets))
