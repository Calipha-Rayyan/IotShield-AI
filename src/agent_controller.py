"""AI agent: ML prediction -> risk assessment -> decision -> (approved) virtual quarantine -> evidence log.

Everything the agent does happens inside the virtual environment and is logged and reversible."""
from __future__ import annotations

from copy import deepcopy

from src.prevention_engine import PreventionEngine

# PROTOTYPE CONFIGURATION - these thresholds are chosen by the authors for the demo.
# They are NOT scientifically validated risk weights.
DEFAULT_POLICY = {
    "_note": "Prototype configuration settings, not validated values.",
    "ml_threshold": 0.5,                                   # probability needed to call a window RANSOMWARE_LIKE
    "medium_score": 0.5,                                   # risk score for MEDIUM
    "high_score": 0.85,                                    # risk score for HIGH
    "criticality_bonus": {"LOW": 0.0, "MEDIUM": 0.05, "HIGH": 0.10},  # added when the ML model flags the window
    "deviation_bonus_max": 0.05,                           # max bonus from Step 4 behaviour deviation check
    "confirm_windows": 2,                                  # consecutive flagged windows required before HIGH
    "isolation_time_limit": 20,                            # time-limited isolation in windows (20 * 5s = 100s)
    "auto_quarantine": False,                              # False = human approval required (default)
}

# Fixed auditable policy table (Table 8 in the paper): (risk_level, is_critical) -> (action_code, approval_req, description)
POLICY_TABLE = {
    ("LOW", False): ("LOG_ONLY", "None", "Log only; keep monitoring"),
    ("LOW", True): ("LOG_ONLY", "None", "Log only; keep monitoring"),
    ("MEDIUM", False): ("ALERT_RATE_LIMIT", "Analyst for any limit", "Alert security team; analyst may approve rate limiting"),
    ("MEDIUM", True): ("ALERT_OPS", "N/A (no automatic action)", "Alert security team and operations contact; no automatic action"),
    ("HIGH", False): ("PROPOSE_ISOLATION", "Analyst", "Alert and propose time-limited isolation"),
    ("HIGH", True): (
        "PROPOSE_STAGED_ISOLATION",
        "Analyst and operations/safety contact",
        "Alert and propose staged, limited response; full isolation only after operational-safety check",
    ),
}


class AgentController:
    def __init__(self, detector, network, log, policy: dict | None = None):
        self.detector, self.network, self.log = detector, network, log
        self.policy = deepcopy(DEFAULT_POLICY)
        if policy:
            self.policy.update(policy)
        self.model_version: str = "rf-v1.0-approved"
        self.prevention = PreventionEngine(network, log)
        self.reset()

    def reset(self):
        self.streak: dict[str, int] = {}
        self.processed: dict[str, int] = {}     # last tick already assessed per device
        self.latest: dict[str, dict] = {}
        self.assessments: list[dict] = []
        self.pending: dict[str, dict] = {}      # device_id -> assessment waiting for human approval
        self.alerts: list[dict] = []
        self.review_queue: list[dict] = []      # Step 10: analyst-labelled alerts for offline review
        self.prevention_plans: dict[str, dict] = {}
        self.false_alarm_count: int = 0
        self.true_positive_count: int = 0
        self.prevention.reset()

    # --- risk policy (Steps 5 & 6, Table 8) -------------------------------
    @staticmethod
    def policy_action(risk_level: str, criticality: str) -> tuple[str, str, str]:
        is_critical = criticality == "HIGH"
        return POLICY_TABLE.get((risk_level, is_critical), POLICY_TABLE[("LOW", False)])

    def risk_level(self, prob: float, criticality: str, streak: int, deviation_score: float = 0.0) -> tuple[str, float]:
        p = self.policy
        flagged = prob >= p["ml_threshold"]
        crit_bonus = p["criticality_bonus"].get(criticality, 0.0) if flagged else 0.0
        dev_bonus = (p.get("deviation_bonus_max", 0.0) * min(1.0, max(0.0, deviation_score))) if flagged else 0.0
        score = min(1.0, prob + crit_bonus + dev_bonus)
        if flagged and score >= p["high_score"] and streak >= p["confirm_windows"]:
            return "HIGH", score
        if score >= p["medium_score"]:
            return "MEDIUM", score
        return "LOW", score

    def safety_check(self, device_id: str) -> bool:
        """Operational-safety check before isolating a critical IIoT device (Listing 1, Step 7)."""
        dev = self.network.devices.get(device_id)
        if dev is None:
            return False
        # In this safe simulation, operational-safety check verifies that an operations contact is registered
        return bool(getattr(dev, "operations_contact", ""))

    def assess(self, device_id: str, window: dict) -> dict:
        dev = self.network.devices[device_id]
        det = self.detector.predict_window(window, device_id)
        beh = det.get("behaviour_deviation") or {}
        dev_score = float(beh.get("deviation_score", 0.0))
        flagged = det["predicted_class"] == "RANSOMWARE_LIKE"
        self.streak[device_id] = self.streak.get(device_id, 0) + 1 if flagged else 0
        level, score = self.risk_level(det["probability"], dev.criticality, self.streak[device_id], dev_score)
        action_code, approval_req, action_desc = self.policy_action(level, dev.criticality)
        plan = self.prevention.evaluate_and_plan(det, dev, window, streak=self.streak[device_id])
        self.prevention_plans[device_id] = plan
        a = dict(
            tick=window["tick"],
            device_id=device_id,
            criticality=dev.criticality,
            operations_contact=getattr(dev, "operations_contact", ""),
            risk_level=level,
            risk_score=round(score, 4),
            streak=self.streak[device_id],
            policy_action=action_code,
            approval_required=approval_req,
            policy_description=action_desc,
            prevention_plan=plan,
            **det,
        )
        prev_level = self.latest.get(device_id, {}).get("risk_level", "LOW")
        self.latest[device_id] = a
        self.assessments.append(a)
        if dev.status not in ("QUARANTINED", "PROTECTED"):
            dev.security_status = "SUSPICIOUS" if level in ("MEDIUM", "HIGH") else "HEALTHY"
        if level == "MEDIUM" and prev_level == "LOW" and dev.status == "ONLINE":
            self._raise_medium_alert(a)
        elif level == "HIGH" and dev.status not in ("QUARANTINED", "PROTECTED") and device_id not in self.pending:
            self._raise_alert(a)
        return a

    def _raise_medium_alert(self, a: dict):
        d = a["device_id"]
        feats = ", ".join(f"{f['feature']} (z={f['z_score']})" for f in a["top_features"]) or "n/a"
        self.alerts.append(a)
        ops_note = f" | ops_contact={a['operations_contact']}" if a["criticality"] == "HIGH" else ""
        self.log.add(
            d,
            "ALERT",
            f"MEDIUM risk ({a['policy_action']}): {a['predicted_class']} p={a['probability']:.3f}, "
            f"criticality={a['criticality']}{ops_note}. Top features: {feats}",
            "MEDIUM",
            a["tick"],
        )

    def _raise_alert(self, a: dict):
        d = a["device_id"]
        feats = ", ".join(f"{f['feature']} (z={f['z_score']})" for f in a["top_features"]) or "n/a"
        self.alerts.append(a)
        self.log.add(
            d,
            "ALERT",
            f"HIGH risk ({a['policy_action']}): {a['predicted_class']} p={a['probability']:.3f}, "
            f"criticality={a['criticality']}. Top features: {feats}",
            "HIGH",
            a["tick"],
        )
        if self.policy["auto_quarantine"]:
            self.network.quarantine(
                d,
                "AUTO-MODE (explicitly enabled)",
                "High ransomware-like risk",
                a["tick"],
                time_limit_windows=self.policy.get("isolation_time_limit", 20),
                safety_check_passed=self.safety_check(d),
            )
        else:
            self.pending[d] = a
            self.log.add(
                d,
                "APPROVAL",
                f"Quarantine of {d} requested ({a['approval_required']}) - waiting for analyst approval",
                "HIGH",
                a["tick"],
            )

    # --- monitoring loop --------------------------------------------------
    def evaluate_new(self, env) -> list[dict]:
        """Assess every telemetry window not assessed yet, in time order. Quarantined devices are skipped."""
        out = []
        for d in env.devices:
            for w in env.windows_for(d):
                if w["tick"] <= self.processed.get(d, 0):
                    continue
                self.processed[d] = w["tick"]
                if self.network.is_quarantined(d):
                    continue
                out.append(self.assess(d, w))
        return out

    # --- human-in-the-loop actions (Steps 7, 9, 10) -----------------------
    def approve(self, device_id: str, by: str = "analyst", tick: int | None = None, ops_contact: str | None = None) -> bool:
        a = self.pending.pop(device_id, None)
        if a is None:
            return False
        if not self.safety_check(device_id):
            self.log.add(device_id, "APPROVAL", f"Operational-safety check FAILED for {device_id}; staying at alert level", "HIGH", tick or a["tick"])
            return False
        approver = f"{by} + {ops_contact}" if ops_contact else by
        return self.network.quarantine(
            device_id,
            approver,
            "High ransomware-like risk (approved)",
            tick or a["tick"],
            time_limit_windows=self.policy.get("isolation_time_limit", 20),
            safety_check_passed=True,
        )

    def approve_rate_limit(self, device_id: str, by: str = "analyst", tick: int | None = None, max_connections: int = 5) -> str | None:
        return self.network.rate_limit(
            device_id,
            by,
            "Staged rate-limit containment (approved)",
            tick=tick,
            max_connections=max_connections,
            time_limit_windows=self.policy.get("isolation_time_limit", 20),
        )

    def reject(self, device_id: str, by: str = "analyst") -> bool:
        a = self.pending.pop(device_id, None)
        if a:
            self.log.add(device_id, "APPROVAL", f"Quarantine of {device_id} REJECTED by {by}", "INFO", a["tick"])
        return a is not None

    def release(self, device_id: str, by: str = "analyst", backup_verified: bool = True) -> bool:
        return self.network.release(device_id, by, backup_verified=backup_verified)

    def approve_targeted(self, device_id: str, by: str = "analyst", tick: int | None = None) -> dict | None:
        """Approve and execute targeted prevention (Path A endpoint or Path B gateway) keeping device ONLINE."""
        plan = self.prevention_plans.get(device_id)
        if plan is None:
            dev = self.network.devices.get(device_id)
            if dev is None:
                return None
            det = self.latest.get(device_id, {"predicted_class": "RANSOMWARE_LIKE", "probability": 0.85})
            plan = self.prevention.evaluate_and_plan(det, dev, streak=self.streak.get(device_id, 2))
        self.pending.pop(device_id, None)
        return self.prevention.execute_targeted_prevention(
            device_id,
            plan,
            approved_by=by,
            tick=tick,
            time_limit_windows=self.policy.get("isolation_time_limit", 20),
        )

    def reject_targeted(self, device_id: str, by: str = "analyst") -> bool:
        p = self.prevention.pending_high_impact.pop(device_id, None)
        a = self.pending.pop(device_id, None)
        if p or a:
            self.log.add(device_id, "APPROVAL", f"Targeted prevention for {device_id} REJECTED by {by}", "INFO", (a or p or {}).get("tick"))
            return True
        return False

    def rollback_targeted(self, handle_or_device: str, by: str = "analyst", tick: int | None = None) -> bool:
        return self.prevention.rollback_prevention(handle_or_device, by=by, tick=tick)

    def label_alert(self, alert_index: int, label: str, analyst: str = "analyst", notes: str = "") -> dict | None:
        """Step 10: Analyst labels an alert as TRUE_POSITIVE or FALSE_ALARM for offline model review."""
        if alert_index < 0 or alert_index >= len(self.alerts):
            return None
        norm = label.upper()
        if norm not in ("TRUE_POSITIVE", "FALSE_ALARM"):
            raise ValueError(f"Unsupported alert label: {label!r}")
        a = self.alerts[alert_index]
        if norm == "FALSE_ALARM":
            self.false_alarm_count += 1
        else:
            self.true_positive_count += 1
        entry = dict(
            alert_index=alert_index,
            device_id=a["device_id"],
            tick=a["tick"],
            risk_level=a["risk_level"],
            probability=a["probability"],
            label=norm,
            analyst=analyst,
            notes=notes,
        )
        self.review_queue.append(entry)
        self.log.add(
            a["device_id"],
            "FEEDBACK",
            f"Alert #{alert_index + 1} labelled {norm} by {analyst} (queued for offline model review)",
            "INFO",
            a["tick"],
        )
        return entry

    def threat_level(self) -> str:
        order = {"LOW": 0, "MEDIUM": 1, "HIGH": 2}
        live = [
            a["risk_level"]
            for d, a in self.latest.items()
            if not self.network.is_quarantined(d) and not self.network.is_protected(d)
        ]
        lv = max(live, key=order.get) if live else "LOW"
        if lv == "LOW":
            if any(self.network.is_quarantined(d) for d in self.network.devices):
                return "CONTAINED"
            if any(self.network.is_protected(d) for d in self.network.devices):
                return "PROTECTED"
        return lv