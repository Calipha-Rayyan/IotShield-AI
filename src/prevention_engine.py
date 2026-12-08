"""Dedicated Targeted Prevention Engine for IoTShield AI.

Selects and executes targeted, reversible prevention actions based on:
  - AI/ML detection confidence & behavioral deviation
  - Policy rules & risk classification (LOW / MEDIUM / HIGH / CRITICAL)
  - Device capabilities (Path A: Endpoint OS process/file-op blocking vs Path B: Gateway/network flow blocking)
  - Human-in-the-loop approval for high-impact / critical industrial actions

SAFE SIMULATION ONLY — all actions operate strictly on virtual in-memory state.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any


RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


class PreventionEngine:
    """Evaluates detection events, selects targeted prevention policies, and executes/rolls back actions."""

    def __init__(self, network, log):
        self.network = network
        self.log = log
        self.decisions: list[dict[str, Any]] = []
        self.pending_high_impact: dict[str, dict[str, Any]] = {}

    def reset(self) -> None:
        self.decisions = []
        self.pending_high_impact = {}

    def assess_risk(
        self,
        detection: dict[str, Any],
        device: Any,
        window: dict[str, Any] | None = None,
        streak: int = 1,
    ) -> dict[str, Any]:
        """Evaluate ML confidence, behavioral anomaly, criticality, and network activity into a 4-tier risk."""
        prob = float(detection.get("probability", 0.0))
        beh = detection.get("behaviour_deviation") or {}
        dev_score = float(beh.get("deviation_score", 0.0))
        max_z = float(beh.get("max_z", 0.0))
        criticality = getattr(device, "criticality", "LOW")

        crit_weight = {"LOW": 0.0, "MEDIUM": 0.05, "HIGH": 0.12}.get(criticality, 0.0)
        net_factor = 0.0
        if window:
            fail_rate = float(window.get("failed_connection_rate", 0.0))
            rename_rate = float(window.get("file_rename_rate", 0.0))
            if fail_rate >= 0.12:
                net_factor += 0.05
            if rename_rate >= 8.0:
                net_factor += 0.05

        flagged = detection.get("predicted_class") == "RANSOMWARE_LIKE"
        if flagged:
            raw_score = min(1.0, 0.72 * prob + 0.16 * dev_score + crit_weight + net_factor)
        else:
            # Benign anomaly / normal: keep score bounded below HIGH unless ML itself flags
            raw_score = min(0.49, 0.55 * prob + 0.25 * dev_score)

        if flagged and raw_score >= 0.90 and criticality == "HIGH" and streak >= 2:
            level = "CRITICAL"
        elif flagged and raw_score >= 0.75 and streak >= 2:
            level = "HIGH"
        elif raw_score >= 0.40 or (not flagged and dev_score >= 0.45):
            level = "MEDIUM"
        else:
            level = "LOW"

        reasons = [
            f"ML confidence={prob:.2f} ({detection.get('predicted_class', 'NORMAL')})",
            f"Behavioral deviation={dev_score:.2f} (max z={max_z:.1f}σ)",
            f"Device criticality={criticality}",
        ]
        if window:
            reasons.append(
                f"Network failed_conn={window.get('failed_connection_rate', 0):.3f}, "
                f"file_rename={window.get('file_rename_rate', 0):.1f}/min"
            )
        if not flagged and dev_score >= 0.35:
            reasons.append("No ransomware file-rename/failed-connection signature; treated as benign operational burst")

        return dict(
            risk_level=level,
            risk_score=round(raw_score, 4),
            rationale="; ".join(reasons),
            impact="High operational/safety impact" if criticality == "HIGH" else "Moderate/localized impact",
        )

    @staticmethod
    def identify_malicious_action(
        detection: dict[str, Any],
        device: Any,
        window: dict[str, Any] | None = None,
    ) -> str:
        """Identify the specific simulated malicious action (or benign burst) from telemetry + device capability."""
        if detection.get("predicted_class") != "RANSOMWARE_LIKE":
            return "Benign operational burst (no malicious ransomware action detected)"
        supports_os = getattr(device, "supports_process_control", False)
        rename_rate = float((window or {}).get("file_rename_rate", 0.0))
        fail_rate = float((window or {}).get("failed_connection_rate", 0.0))
        if supports_os:
            if rename_rate >= 5.0:
                return "Simulated unauthorized file-rename process (sim_ransom_crypt) + anomalous outbound flow"
            return "Simulated suspicious endpoint process + unauthorized outbound connection"
        if fail_rate >= 0.10 or rename_rate >= 5.0:
            return "Anomalous outbound C2 / exfiltration flow + unauthorized file-operation burst (monitored at GW-01)"
        return "Suspicious outbound communication flow from embedded/PLC device (monitored at GW-01)"

    def select_policy(
        self,
        risk_assessment: dict[str, Any],
        device: Any,
        malicious_action: str,
    ) -> dict[str, Any]:
        """Select a targeted prevention policy based on risk level and device capabilities."""
        level = risk_assessment["risk_level"]
        criticality = getattr(device, "criticality", "LOW")
        supports_os = getattr(device, "supports_process_control", False)
        is_benign = "Benign operational burst" in malicious_action

        if level == "LOW" or is_benign:
            return dict(
                policy_type="OBSERVE_AND_LOG",
                response_path="MONITOR_ONLY",
                enforcement_point="AI_MONITOR",
                requires_human_approval=False,
                description="No blocking action; benign or low-risk activity logged while traffic continues normally.",
            )

        if level == "MEDIUM":
            if criticality == "HIGH":
                return dict(
                    policy_type="ALERT_OPS_MONITOR",
                    response_path="PATH_B_GATEWAY" if not supports_os else "PATH_A_ENDPOINT",
                    enforcement_point="GW-01" if not supports_os else "ENDPOINT_OS",
                    requires_human_approval=False,
                    description="Alert operations and security team; preserve industrial control traffic without blocking.",
                )
            return dict(
                policy_type="RATE_LIMIT_MONITOR",
                response_path="PATH_A_ENDPOINT" if supports_os else "PATH_B_GATEWAY",
                enforcement_point="ENDPOINT_OS" if supports_os else "GW-01",
                requires_human_approval=True,
                description="Propose mild connection rate cap while keeping legitimate traffic operational.",
            )

        # HIGH or CRITICAL
        if supports_os:
            # Path A — Endpoint-capable device
            return dict(
                policy_type="PROCESS_FILE_BLOCK",
                response_path="PATH_A_ENDPOINT",
                enforcement_point="ENDPOINT_OS",
                requires_human_approval=(level == "CRITICAL" or criticality == "HIGH"),
                description=(
                    "Path A (Endpoint OS): Terminate/block simulated malicious process & unauthorized file operations; "
                    "keep device ONLINE and legitimate services running."
                ),
            )
        # Path B — Embedded / Industrial PLC device
        return dict(
            policy_type="GW_FLOW_BLOCK",
            response_path="PATH_B_GATEWAY",
            enforcement_point="GW-01",
            requires_human_approval=(level == "CRITICAL" or criticality == "HIGH"),
            description=(
                "Path B (Gateway GW-01): Block only malicious outbound flows at GW-01; "
                "preserve legitimate Modbus/OPC-UA control traffic and keep PLC ONLINE."
            ),
        )

    def evaluate_and_plan(
        self,
        detection: dict[str, Any],
        device: Any,
        window: dict[str, Any] | None = None,
        streak: int = 1,
    ) -> dict[str, Any]:
        """Full pipeline: Risk Assessment -> Malicious Action Identification -> Policy Selection."""
        risk = self.assess_risk(detection, device, window, streak=streak)
        action = self.identify_malicious_action(detection, device, window)
        policy = self.select_policy(risk, device, action)
        plan = dict(
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
            tick=(window or {}).get("tick"),
            device_id=device.device_id,
            device_type=device.device_type,
            supports_process_control=getattr(device, "supports_process_control", False),
            risk_level=risk["risk_level"],
            risk_score=risk["risk_score"],
            risk_rationale=risk["rationale"],
            malicious_action=action,
            **policy,
        )
        return plan

    def execute_targeted_prevention(
        self,
        device_id: str,
        plan: dict[str, Any],
        approved_by: str = "analyst",
        tick: int | None = None,
        time_limit_windows: int | None = 20,
    ) -> dict[str, Any]:
        """Execute a targeted prevention policy (never full isolation by default)."""
        policy_type = plan.get("policy_type", "GW_FLOW_BLOCK")
        if policy_type in ("OBSERVE_AND_LOG", "ALERT_OPS_MONITOR"):
            rec = dict(
                executed=False,
                device_id=device_id,
                policy_type=policy_type,
                handle=None,
                device_online=True,
                legitimate_traffic_preserved=True,
                reason=plan.get("description", "Logged without blocking"),
            )
            self.decisions.append(rec)
            self.log.add(
                device_id,
                "PREVENTION",
                f"Policy {policy_type} applied on {device_id}: no traffic blocked; legitimate operations unaffected.",
                "INFO",
                tick,
                action_taken=policy_type,
            )
            return rec

        handle = self.network.apply_targeted_block(
            device_id=device_id,
            policy_type=policy_type,
            target_action=plan.get("malicious_action", "Malicious activity"),
            approved_by=approved_by,
            reason=plan.get("description", "Targeted prevention"),
            tick=tick,
            time_limit_windows=time_limit_windows,
            safety_check_passed=True,
        )
        self.pending_high_impact.pop(device_id, None)
        rec = dict(
            executed=handle is not None,
            device_id=device_id,
            policy_type=policy_type,
            response_path=plan.get("response_path"),
            enforcement_point=plan.get("enforcement_point"),
            handle=handle,
            approved_by=approved_by,
            device_online=self.network.is_device_online(device_id),
            legitimate_traffic_preserved=True,
            tick=tick,
        )
        self.decisions.append(rec)
        return rec

    def request_human_approval(self, device_id: str, plan: dict[str, Any], tick: int | None = None) -> None:
        """Stage a high-impact targeted prevention plan for explicit human approval."""
        self.pending_high_impact[device_id] = plan
        self.log.add(
            device_id,
            "APPROVAL",
            f"Human approval required for {plan['policy_type']} on {device_id} "
            f"(Risk: {plan['risk_level']}, Path: {plan['response_path']})",
            "HIGH" if plan["risk_level"] in ("HIGH", "CRITICAL") else "MEDIUM",
            tick,
        )

    def rollback_prevention(self, handle_or_device: str, by: str = "analyst", tick: int | None = None) -> bool:
        """Roll back an active targeted prevention policy by rollback handle or device ID."""
        if handle_or_device in self.network.active_isolations:
            return self.network.rollback(handle_or_device, by=by, tick=tick, backup_verified=True)
        if handle_or_device in self.network.devices:
            return self.network.release(handle_or_device, by=by, tick=tick, backup_verified=True)
        return False
