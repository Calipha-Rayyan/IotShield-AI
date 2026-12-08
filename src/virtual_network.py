"""Virtual network controller. Quarantine here ONLY changes simulated state in memory.
It never touches the real network, firewall, routing or any real device."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path

import pandas as pd

from src.feature_engineering import PROFILES

GENESIS_HASH = "0" * 64


class EventLog:
    """Append-only, hash-chained security event history (in memory, optionally mirrored to JSONL).
    Each entry includes the SHA-256 hash of the previous entry (Section VI-D-10)."""

    def __init__(self, path=None):
        self.path = Path(path) if path else None
        self.events: list[dict] = []
        self._last_hash: str = GENESIS_HASH
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _compute_hash(payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def add(self, device_id: str, category: str, message: str, severity: str = "INFO", tick: int | None = None, **extra):
        body = dict(
            seq=len(self.events) + 1,
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=tick,
            device_id=device_id,
            category=category,
            severity=severity,
            message=message,
            prev_hash=self._last_hash,
            **extra,
        )
        entry_hash = self._compute_hash(body)
        ev = dict(body, entry_hash=entry_hash)
        self._last_hash = entry_hash
        self.events.append(ev)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(ev) + "\n")
        return ev

    def verify_integrity(self) -> tuple[bool, int]:
        """Verify the SHA-256 hash chain across all in-memory events. Returns (is_valid, checked_count)."""
        expected_prev = GENESIS_HASH
        for ev in self.events:
            if ev.get("prev_hash") != expected_prev:
                return False, len(self.events)
            body = {k: v for k, v in ev.items() if k != "entry_hash"}
            if self._compute_hash(body) != ev.get("entry_hash"):
                return False, len(self.events)
            expected_prev = ev["entry_hash"]
        return True, len(self.events)

    def clear(self):
        self.events = []
        self._last_hash = GENESIS_HASH

    def to_dataframe(self) -> pd.DataFrame:
        cols = ["timestamp", "tick", "device_id", "severity", "category", "message"]
        return pd.DataFrame(self.events, columns=cols) if self.events else pd.DataFrame(columns=cols)


class VirtualNetwork:
    """Simulated gateway/network controller for the dummy environment."""

    def __init__(self, devices: dict, log: EventLog):
        self.devices = devices
        self.log = log
        self.reset()

    def reset(self):
        self.blocked = {d: dict(events=0, bytes=0.0) for d in self.devices}
        self.preserved = {d: dict(events=0, bytes=0.0) for d in self.devices}
        self.response_history: list[dict] = []
        self.active_isolations: dict[str, dict] = {}  # rollback_handle -> containment/prevention record
        self.targeted_policies: dict[str, dict] = {}  # device_id -> active targeted prevention policy
        self.rate_limits: dict[str, int] = {}          # device_id -> max connections per window
        self.recovery_pending: set[str] = set()
        self._handle_seq: int = 0

    def _next_handle(self, device_id: str) -> str:
        self._handle_seq += 1
        return f"RB-{device_id}-{self._handle_seq:04d}"

    def is_quarantined(self, device_id: str) -> bool:
        return self.devices[device_id].status == "QUARANTINED"

    def is_rate_limited(self, device_id: str) -> bool:
        return self.devices[device_id].status == "RATE_LIMITED"

    def is_protected(self, device_id: str) -> bool:
        return device_id in self.targeted_policies or self.devices[device_id].status == "PROTECTED"

    def is_device_online(self, device_id: str) -> bool:
        """True if device can still perform legitimate operations (ONLINE, PROTECTED, or RATE_LIMITED)."""
        return self.devices[device_id].status in ("ONLINE", "PROTECTED", "RATE_LIMITED")

    def apply_targeted_block(
        self,
        device_id: str,
        policy_type: str,
        target_action: str,
        approved_by: str,
        reason: str,
        tick: int | None = None,
        time_limit_windows: int | None = 20,
        safety_check_passed: bool = True,
    ) -> str | None:
        """Targeted prevention: block only malicious process/file-ops or malicious flows while keeping device ONLINE."""
        dev = self.devices[device_id]
        if dev.status == "QUARANTINED":
            return None
        handle = self._next_handle(device_id)
        expires_tick = (tick + time_limit_windows) if (tick is not None and time_limit_windows) else None
        self.rate_limits.pop(device_id, None)
        dev.status, dev.security_status = "PROTECTED", "PROTECTED"
        dev.activity = "Protected — malicious activity blocked, legitimate ops running"
        rec = dict(
            handle=handle,
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=tick,
            expires_tick=expires_tick,
            device_id=device_id,
            action=policy_type,
            target_action=target_action,
            scope="TARGETED_PREVENTION",
            enforcement_point="ENDPOINT_OS" if getattr(dev, "supports_process_control", False) else "GW-01",
            approved_by=approved_by,
            reason=reason,
            safety_check_passed=safety_check_passed,
            reversible=True,
        )
        self.targeted_policies[device_id] = rec
        self.active_isolations[handle] = rec
        self.response_history.append(rec)
        self.log.add(
            device_id,
            "RESPONSE",
            f"{device_id} TARGETED PREVENTION ({policy_type} at {rec['enforcement_point']}, handle={handle}) "
            f"- {target_action} blocked; legitimate operations preserved. Approved by {approved_by}.",
            "MEDIUM",
            tick,
            rollback_handle=handle,
            action_taken=policy_type,
        )
        return handle

    def rate_limit(
        self,
        device_id: str,
        approved_by: str,
        reason: str,
        tick: int | None = None,
        max_connections: int = 5,
        time_limit_windows: int | None = 20,
    ) -> str | None:
        """Staged response (Step 7 / Table 8): cap outbound connections for a non-critical device."""
        dev = self.devices[device_id]
        if dev.status in ("QUARANTINED", "RATE_LIMITED"):
            return None
        handle = self._next_handle(device_id)
        expires_tick = (tick + time_limit_windows) if (tick is not None and time_limit_windows) else None
        dev.status, dev.security_status = "RATE_LIMITED", "SUSPICIOUS"
        self.rate_limits[device_id] = max_connections
        rec = dict(
            handle=handle,
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=tick,
            expires_tick=expires_tick,
            device_id=device_id,
            action="RATE_LIMIT",
            scope=f"MAX_{max_connections}_CONNS",
            approved_by=approved_by,
            reason=reason,
            reversible=True,
        )
        self.active_isolations[handle] = rec
        self.response_history.append(rec)
        self.log.add(
            device_id,
            "RESPONSE",
            f"{device_id} RATE-LIMITED (max {max_connections} conns/window, handle={handle}, expires_tick={expires_tick}) "
            f"- approved by {approved_by}. {reason}",
            "MEDIUM",
            tick,
            rollback_handle=handle,
        )
        return handle

    def quarantine(
        self,
        device_id: str,
        approved_by: str,
        reason: str,
        tick: int | None = None,
        scope: str = "FULL_ISOLATION",
        time_limit_windows: int | None = 20,
        safety_check_passed: bool = True,
    ) -> bool:
        dev = self.devices[device_id]
        if dev.status == "QUARANTINED":
            return False
        handle = self._next_handle(device_id)
        expires_tick = (tick + time_limit_windows) if (tick is not None and time_limit_windows) else None
        self.rate_limits.pop(device_id, None)
        dev.status, dev.security_status = "QUARANTINED", "QUARANTINED"
        rec = dict(
            handle=handle,
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=tick,
            expires_tick=expires_tick,
            device_id=device_id,
            action="QUARANTINE",
            scope=scope,
            approved_by=approved_by,
            reason=reason,
            safety_check_passed=safety_check_passed,
            reversible=True,
        )
        self.active_isolations[handle] = rec
        self.response_history.append(rec)
        self.log.add(
            device_id,
            "RESPONSE",
            f"{device_id} QUARANTINED (virtual only, handle={handle}, expires_tick={expires_tick}) "
            f"- approved by {approved_by}. {reason}",
            "HIGH",
            tick,
            rollback_handle=handle,
        )
        return True

    def rollback(self, handle: str, by: str = "analyst", tick: int | None = None, backup_verified: bool = True) -> bool:
        """Undo an active containment action by its rollback handle (Step 9)."""
        rec = self.active_isolations.pop(handle, None)
        if rec is None:
            return False
        return self.release(rec["device_id"], by=by, tick=tick, backup_verified=backup_verified, handle=handle)

    def check_expirations(self, current_tick: int) -> list[str]:
        """Auto-rollback any time-limited isolation whose expires_tick has been reached."""
        expired = [
            h for h, rec in self.active_isolations.items()
            if rec.get("expires_tick") is not None and current_tick >= rec["expires_tick"]
        ]
        released: list[str] = []
        for h in expired:
            rec = self.active_isolations.pop(h)
            dev_id = rec["device_id"]
            if self.release(dev_id, by="time_limit_expiry", tick=current_tick, backup_verified=False, handle=h):
                released.append(dev_id)
        return released

    def release(
        self,
        device_id: str,
        by: str = "analyst",
        tick: int | None = None,
        backup_verified: bool = True,
        handle: str | None = None,
    ) -> bool:
        dev = self.devices[device_id]
        if dev.status not in ("QUARANTINED", "RATE_LIMITED", "RECOVERY_PENDING", "PROTECTED"):
            return False
        # Remove any matching active isolation/targeted policy handle for this device
        for h in [k for k, v in self.active_isolations.items() if v["device_id"] == device_id]:
            handle = handle or h
            self.active_isolations.pop(h, None)
        self.targeted_policies.pop(device_id, None)
        self.rate_limits.pop(device_id, None)
        if backup_verified:
            self.recovery_pending.discard(device_id)
            dev.status, dev.security_status = "ONLINE", "HEALTHY"
            dev.activity = "Released - monitoring resumed"
        else:
            self.recovery_pending.add(device_id)
            dev.status, dev.security_status = "RECOVERY_PENDING", "SUSPICIOUS"
            dev.activity = "Recovery pending - restore checks required"
        rec = dict(
            handle=handle,
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=tick,
            device_id=device_id,
            action="RELEASE" if backup_verified else "RECOVERY_PENDING",
            approved_by=by,
            reason="Quarantine lifted after backup/restore check (virtual)" if backup_verified else "Time limit expired; awaiting restore check",
            reversible=True,
        )
        self.response_history.append(rec)
        self.log.add(
            device_id,
            "RESPONSE",
            f"{device_id} {'released from virtual quarantine' if backup_verified else 'moved to recovery_pending'} by {by}"
            + (f" (handle={handle})" if handle else ""),
            "INFO" if backup_verified else "MEDIUM",
            tick,
            rollback_handle=handle,
        )
        return True

    def transmit(self, device_id: str, connections: int, out_bytes: float, tick: int | None = None, mode: str = "normal") -> dict:
        """Simulated outbound traffic of one window.
        - Quarantined devices: 100% blocked.
        - Protected (targeted prevention) devices: malicious excess blocked at GW-01 / endpoint; legitimate baseline delivered!
        - Rate-limited devices: capped to max_connections.
        """
        total_c = int(connections)
        total_b = float(out_bytes)
        if self.is_quarantined(device_id):
            b = self.blocked[device_id]
            b["events"] += total_c
            b["bytes"] += total_b
            self.log.add(
                device_id,
                "BLOCKED",
                f"[BLOCKED_BY_QUARANTINE] Blocked {total_c} simulated outbound connections "
                f"({total_b:,.0f} bytes) from quarantined {device_id}",
                "MEDIUM",
                tick,
                action_taken="BLOCKED_BY_QUARANTINE",
            )
            return dict(
                delivered_connections=0,
                delivered_bytes=0.0,
                blocked_connections=total_c,
                blocked_bytes=total_b,
            )
        if self.is_protected(device_id):
            if mode == "attack":
                prof = PROFILES.get(device_id, {})
                base_c = int(round(prof.get("connection_count", (total_c, 1))[0]))
                base_b = float(prof.get("outbound_bytes", (total_b, 1))[0])
                deliv_c = min(total_c, max(1, base_c))
                deliv_b = round(min(total_b, max(1.0, base_b)), 1)
                blk_c = max(0, total_c - deliv_c)
                blk_b = round(max(0.0, total_b - deliv_b), 1)
                if blk_c == 0 and total_c > 1:
                    deliv_c = max(1, total_c // 2)
                    blk_c = total_c - deliv_c
                if blk_b <= 0.0 and total_b > 100:
                    deliv_b = round(total_b * 0.25, 1)
                    blk_b = round(total_b - deliv_b, 1)
                b = self.blocked[device_id]
                b["events"] += blk_c
                b["bytes"] += blk_b
                p = self.preserved[device_id]
                p["events"] += deliv_c
                p["bytes"] += deliv_b
                pol = self.targeted_policies.get(device_id, {})
                ep = pol.get("enforcement_point", "GW-01")
                self.log.add(
                    device_id,
                    "BLOCKED",
                    f"[TARGETED_BLOCK@{ep}] Blocked {blk_c} malicious connections ({blk_b:,.0f} bytes) from {device_id}; "
                    f"preserved {deliv_c} legitimate connections ({deliv_b:,.0f} bytes)",
                    "MEDIUM",
                    tick,
                    action_taken="TARGETED_BLOCK",
                )
                return dict(
                    delivered_connections=deliv_c,
                    delivered_bytes=deliv_b,
                    blocked_connections=blk_c,
                    blocked_bytes=blk_b,
                )
            p = self.preserved[device_id]
            p["events"] += total_c
            p["bytes"] += total_b
            return dict(
                delivered_connections=total_c,
                delivered_bytes=total_b,
                blocked_connections=0,
                blocked_bytes=0.0,
            )
        if self.is_rate_limited(device_id):
            cap = self.rate_limits.get(device_id, 5)
            if total_c > cap:
                ratio = cap / max(total_c, 1)
                deliv_c = cap
                deliv_b = round(total_b * ratio, 1)
                blk_c = total_c - deliv_c
                blk_b = round(total_b - deliv_b, 1)
                b = self.blocked[device_id]
                b["events"] += blk_c
                b["bytes"] += blk_b
                p = self.preserved[device_id]
                p["events"] += deliv_c
                p["bytes"] += deliv_b
                self.log.add(
                    device_id,
                    "BLOCKED",
                    f"[RATE_LIMITED] Capped {device_id} to {deliv_c}/{total_c} connections; dropped {blk_c} ({blk_b:,.0f} bytes)",
                    "LOW",
                    tick,
                    action_taken="RATE_LIMITED",
                )
                return dict(
                    delivered_connections=deliv_c,
                    delivered_bytes=deliv_b,
                    blocked_connections=blk_c,
                    blocked_bytes=blk_b,
                )
        p = self.preserved[device_id]
        p["events"] += total_c
        p["bytes"] += total_b
        return dict(
            delivered_connections=total_c,
            delivered_bytes=total_b,
            blocked_connections=0,
            blocked_bytes=0.0,
        )