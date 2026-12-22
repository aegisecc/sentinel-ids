"""IP blocking via ufw or iptables with validation, protected IP allowlist, and TTL expiry."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Awaitable

logger = logging.getLogger(__name__)

CommandRunner = Callable[[list[str]], Awaitable[tuple[int, str, str]]]


async def _default_runner(cmd: list[str]) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=15.0)
    return (
        proc.returncode or 0,
        stdout_b.decode("utf-8", errors="replace"),
        stderr_b.decode("utf-8", errors="replace"),
    )


class IPBlocker:
    """Blocks offending source IPs using ufw or iptables with optional TTL auto-expiry."""

    def __init__(
        self,
        cfg: dict[str, Any],
        protected_ips: list[str] | None = None,
        dry_run: bool = False,
        runner: CommandRunner | None = None,
    ) -> None:
        self.cfg = cfg
        self.backend = str(cfg.get("backend", "ufw")).lower()
        if self.backend not in ("ufw", "iptables"):
            raise ValueError(f"Unsupported ip_block backend: {self.backend!r}")
        self.ttl_seconds = int(cfg.get("ttl_seconds", 0))
        self.dry_run = dry_run
        self._runner = runner or _default_runner

        self._protected_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in protected_ips or ["127.0.0.1", "::1"]:
            try:
                self._protected_nets.append(ipaddress.ip_network(str(entry), strict=False))
            except ValueError:
                logger.warning("Invalid protected_ips entry ignored", extra={"entry": entry})

        self._active_blocks: dict[str, datetime | None] = {}
        self._expiry_tasks: dict[str, asyncio.Task[None]] = {}

    def validate_target_ip(self, raw_ip: str) -> str:
        """Strictly validate target IP and ensure it is not loopback/unspecified/protected."""
        ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError(f"Refusing to block non-routable/special IP: {ip_obj}")
        for net in self._protected_nets:
            if ip_obj in net:
                raise ValueError(f"Refusing to block protected IP: {ip_obj}")
        return str(ip_obj)

    def _build_block_cmd(self, ip: str) -> list[str]:
        if self.backend == "ufw":
            return ["ufw", "deny", "from", ip]
        return ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]

    def _build_unblock_cmd(self, ip: str) -> list[str]:
        if self.backend == "ufw":
            return ["ufw", "delete", "deny", "from", ip]
        return ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]

    async def block_ip(self, raw_ip: str) -> dict[str, Any]:
        """Add deny rule for validated IP and return before/after audit state."""
        ip = self.validate_target_ip(raw_ip)
        before_state = {
            "ip": ip,
            "is_blocked": ip in self._active_blocks,
            "active_block_count": len(self._active_blocks),
        }

        cmd = self._build_block_cmd(ip)
        if not self.dry_run:
            rc, out, err = await self._runner(cmd)
            if rc != 0:
                raise RuntimeError(f"IP block command failed (rc={rc}): {err.strip() or out.strip()}")

        expires_at: datetime | None = None
        if self.ttl_seconds > 0:
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=self.ttl_seconds)
            self._schedule_unblock(ip, self.ttl_seconds)

        self._active_blocks[ip] = expires_at
        after_state = {
            "ip": ip,
            "is_blocked": True,
            "active_block_count": len(self._active_blocks),
            "backend": self.backend,
            "command": cmd,
            "expires_at": expires_at.isoformat() if expires_at else None,
            "dry_run": self.dry_run,
        }
        return {"before": before_state, "after": after_state}

    async def unblock_ip(self, raw_ip: str) -> dict[str, Any]:
        """Remove deny rule for validated IP and return before/after audit state."""
        ip = str(ipaddress.ip_address(str(raw_ip).strip()))
        before_state = {
            "ip": ip,
            "is_blocked": ip in self._active_blocks,
            "active_block_count": len(self._active_blocks),
        }
        cmd = self._build_unblock_cmd(ip)
        if not self.dry_run:
            rc, out, err = await self._runner(cmd)
            if rc != 0:
                raise RuntimeError(f"IP unblock command failed (rc={rc}): {err.strip() or out.strip()}")

        self._active_blocks.pop(ip, None)
        task = self._expiry_tasks.pop(ip, None)
        if task and not task.done():
            task.cancel()

        after_state = {
            "ip": ip,
            "is_blocked": False,
            "active_block_count": len(self._active_blocks),
            "command": cmd,
            "dry_run": self.dry_run,
        }
        return {"before": before_state, "after": after_state}

    def _schedule_unblock(self, ip: str, ttl_seconds: int) -> None:
        existing = self._expiry_tasks.pop(ip, None)
        if existing and not existing.done():
            existing.cancel()

        async def _expire() -> None:
            try:
                await asyncio.sleep(ttl_seconds)
                await self.unblock_ip(ip)
                logger.info("Expired IP block TTL", extra={"ip": ip, "ttl_seconds": ttl_seconds})
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                logger.error("Failed to auto-expire IP block", extra={"ip": ip, "error": str(exc)})

        self._expiry_tasks[ip] = asyncio.create_task(_expire())
