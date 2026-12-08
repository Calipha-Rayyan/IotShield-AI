"""Interactive & Animated Visualizations for IoTShield AI (Porcelain Plum Edition).

All visualizations are driven directly by authoritative backend simulation state
(DemoSession / VirtualEnvironment / PreventionEngine) — never random animations.
Supports a `reduced_motion` static fallback for accessibility.
"""
from __future__ import annotations

from html import escape
import json
from typing import Any


def _packet_state_for_device(dev_id: str, dev: Any, snap: dict[str, Any]) -> dict[str, Any]:
    """Derive packet animation state, color, label, and blocking status from actual simulation state."""
    w = dev.last_window or {}
    det = snap.get("latest_detections", {}).get(dev_id, {})
    risk = det.get("risk_level", "LOW")
    mode = w.get("mode", "normal")
    blk_c = int(w.get("blocked_connections", 0))
    deliv_c = int(w.get("delivered_connections", 0))

    if dev.status == "QUARANTINED":
        return dict(
            flow="blocked_full",
            color="#AC3C53",
            legit_flow=False,
            packet_type="Quarantined Outbound (Rejected)",
            traffic_status="BLOCKED_BY_QUARANTINE",
            risk=risk,
            blocked_count=blk_c,
            delivered_count=0,
        )
    if dev.status == "PROTECTED":
        return dict(
            flow="targeted_split",
            color="#AC3C53",
            legit_flow=True,
            packet_type=(
                "Modbus/TCP + Anomalous C2"
                if dev_id == "PLC-01"
                else ("RTSP Stream + Sim-Crypt" if dev_id == "CAM-01" else "Telemetry + Blocked Flow")
            ),
            traffic_status="MALICIOUS_BLOCKED_LEGIT_PRESERVED",
            risk=risk,
            blocked_count=blk_c,
            delivered_count=deliv_c,
        )
    if mode == "attack" or risk in ("HIGH", "CRITICAL"):
        return dict(
            flow="malicious",
            color="#E11D48",
            legit_flow=True,
            packet_type="Ransomware-like Burst + Exfil",
            traffic_status="MALICIOUS_ACTIVE",
            risk=risk if risk != "LOW" else "HIGH",
            blocked_count=0,
            delivered_count=deliv_c,
        )
    if mode == "benign_anomaly" or risk == "MEDIUM":
        return dict(
            flow="suspicious",
            color="#D97706",
            legit_flow=True,
            packet_type="Elevated Sync / Burst",
            traffic_status="SUSPICIOUS_MONITORED",
            risk="MEDIUM",
            blocked_count=0,
            delivered_count=deliv_c,
        )
    proto = getattr(dev, "allowed_protocols", ("Telemetry",))[0]
    return dict(
        flow="normal",
        color="#10B981",
        legit_flow=True,
        packet_type=f"{proto} Normal Telemetry",
        traffic_status="NORMAL_DELIVERED",
        risk="LOW",
        blocked_count=0,
        delivered_count=deliv_c,
    )


def render_animated_network_topology(env: Any, snap: dict[str, Any], reduced_motion: bool = False) -> str:
    """Render an animated SVG/HTML IoT/IIoT network topology + AI pipeline driven by real simulation state."""
    devs = env.devices
    states = {d_id: _packet_state_for_device(d_id, dev, snap) for d_id, dev in devs.items()}
    anim_class = "reduced-motion" if reduced_motion else "animated-on"

    total_deliv = sum(int((d.last_window or {}).get("delivered_connections", 0)) for d in devs.values())
    total_blk = int(snap.get("blocked_events", 0))
    total_pres = int(snap.get("preserved_events", 0))
    susp_count = sum(1 for s in states.values() if s["flow"] in ("suspicious", "malicious"))
    tick = int(snap.get("tick", 0))

    # Coordinates in 880x360 SVG canvas:
    # GW-01 at (440, 72)
    # PLC-01 at (160, 240), CAM-01 at (440, 240), TEMP-01 at (720, 240)
    node_pos = {
        "PLC-01": (160, 235),
        "CAM-01": (440, 235),
        "TEMP-01": (720, 235),
    }
    gw_x, gw_y = 440, 74

    def _badge_color(dev):
        if dev.status == "QUARANTINED":
            return "#AC3C53", "#FCECEF", "QUARANTINED"
        if dev.status == "PROTECTED":
            return "#7566A8", "#F1EEF8", "PROTECTED (ONLINE)"
        if dev.security_status == "SUSPICIOUS":
            return "#D97706", "#FEF3C7", "SUSPICIOUS"
        return "#10B981", "#ECFDF5", "ONLINE · HEALTHY"

    links_svg = []
    packets_svg = []
    shields_svg = []

    for idx, dev_id in enumerate(("PLC-01", "CAM-01", "TEMP-01")):
        x1, y1 = node_pos[dev_id]
        st = states[dev_id]
        stroke_col = st["color"]
        if st["flow"] == "targeted_split":
            stroke_col = "#10B981"

        # Base link line
        links_svg.append(
            f'<line x1="{x1}" y1="{y1 - 36}" x2="{gw_x}" y2="{gw_y + 34}" '
            f'stroke="{stroke_col}" stroke-width="2.5" stroke-opacity="0.45" '
            f'stroke-dasharray="6 4" />'
        )

        # Midpoint for prevention boundary shield
        mx = (x1 + gw_x) / 2
        my = ((y1 - 36) + (gw_y + 34)) / 2

        tooltip = escape(
            f"{dev_id} → GW-01 | {st['packet_type']} | Status: {st['traffic_status']} | Risk: {st['risk']}"
        )

        if not reduced_motion and tick > 0:
            # Legitimate green packet traveling all the way to GW-01
            if st["legit_flow"]:
                dur = 2.4 + idx * 0.35
                packets_svg.append(
                    f'<g class="pkt-group"><title>{tooltip}</title>'
                    f'<circle r="6" fill="#10B981" stroke="#FFFFFF" stroke-width="1.5">'
                    f'<animateMotion dur="{dur:.2f}s" repeatCount="indefinite" '
                    f'path="M {x1},{y1 - 36} L {gw_x},{gw_y + 34}" />'
                    f'</circle></g>'
                )

            # Malicious / Suspicious / Blocked packet
            if st["flow"] in ("malicious", "suspicious"):
                dur_m = 1.6 + idx * 0.2
                pcol = "#E11D48" if st["flow"] == "malicious" else "#F59E0B"
                packets_svg.append(
                    f'<g class="pkt-group"><title>{tooltip}</title>'
                    f'<circle r="7" fill="{pcol}" stroke="#FFFFFF" stroke-width="1.5">'
                    f'<animateMotion dur="{dur_m:.2f}s" repeatCount="indefinite" '
                    f'path="M {x1},{y1 - 36} L {gw_x},{gw_y + 34}" />'
                    f'</circle></g>'
                )
            elif st["flow"] in ("targeted_split", "blocked_full"):
                # Red malicious packet visibly stops at prevention boundary (mx, my)!
                packets_svg.append(
                    f'<g class="pkt-group"><title>{tooltip}</title>'
                    f'<circle r="7" fill="#E11D48" stroke="#FFFFFF" stroke-width="1.5">'
                    f'<animateMotion dur="1.7s" repeatCount="indefinite" '
                    f'path="M {x1},{y1 - 36} L {mx:.1f},{my:.1f}" />'
                    f'</circle></g>'
                )

        if st["flow"] in ("targeted_split", "blocked_full"):
            shields_svg.append(
                f'<g transform="translate({mx:.1f}, {my:.1f})">'
                f'<circle r="14" fill="#68435F" stroke="#FFFFFF" stroke-width="2" />'
                f'<text x="0" y="4" text-anchor="middle" fill="#FFFFFF" font-size="11" font-weight="700">✕</text>'
                f'<rect x="18" y="-11" width="112" height="22" rx="6" fill="#3D3342" fill-opacity="0.92" />'
                f'<text x="74" y="4" text-anchor="middle" fill="#FDE68A" font-size="10" font-weight="600">'
                f'{"BLOCKED @ GW-01" if st["flow"] == "targeted_split" else "QUARANTINED"}'
                f'</text></g>'
            )

    nodes_svg = []
    # GW-01 node
    gw = devs["GW-01"]
    gw_col, gw_bg, gw_lbl = _badge_color(gw)
    nodes_svg.append(
        f'<g transform="translate({gw_x}, {gw_y})">'
        f'<rect x="-115" y="-36" width="230" height="72" rx="14" fill="#1E1B2E" stroke="#7566A8" stroke-width="2.4" />'
        f'<circle cx="-88" cy="0" r="14" fill="#7566A8" fill-opacity="0.25" stroke="#A78BFA" stroke-width="1.5" />'
        f'<text x="-88" y="4" text-anchor="middle" fill="#E9D5FF" font-size="11" font-weight="700">GW</text>'
        f'<text x="12" y="-8" text-anchor="middle" fill="#FFFFFF" font-size="13.5" font-weight="700">GW-01 · Network Gateway</text>'
        f'<text x="12" y="10" text-anchor="middle" fill="#CBD5E1" font-size="10.5">Policy Enforcement Boundary</text>'
        f'<text x="12" y="25" text-anchor="middle" fill="{gw_col}" font-size="10" font-weight="700">{gw_lbl}</text>'
        f'</g>'
    )

    dev_titles = {
        "PLC-01": ("PLC-01 · Industrial PLC", "Embedded / Gateway-Protected", "PLC"),
        "CAM-01": ("CAM-01 · Security Camera", "Endpoint OS / Process-Capable", "CAM"),
        "TEMP-01": ("TEMP-01 · Temp Sensor", "Embedded / Gateway-Protected", "SNS"),
    }
    for dev_id, (x, y) in node_pos.items():
        dev = devs[dev_id]
        col, bg, lbl = _badge_color(dev)
        title, sub, short = dev_titles[dev_id]
        st = states[dev_id]
        pulse_cls = "pulse-ring" if (not reduced_motion and tick > 0) else ""
        nodes_svg.append(
            f'<g transform="translate({x}, {y})">'
            f'<rect class="{pulse_cls}" x="-118" y="-36" width="236" height="84" rx="14" '
            f'fill="#1E1B2E" stroke="{col}" stroke-width="2.2" />'
            f'<circle cx="-88" cy="-4" r="15" fill="{col}" fill-opacity="0.22" stroke="{col}" stroke-width="1.5" />'
            f'<text x="-88" y="0" text-anchor="middle" fill="#FFFFFF" font-size="10.5" font-weight="700">{short}</text>'
            f'<text x="16" y="-12" text-anchor="middle" fill="#FFFFFF" font-size="13" font-weight="700">{escape(title)}</text>'
            f'<text x="16" y="5" text-anchor="middle" fill="#94A3B8" font-size="10">{escape(sub)}</text>'
            f'<text x="16" y="22" text-anchor="middle" fill="{col}" font-size="10.5" font-weight="700">{lbl}</text>'
            f'<text x="16" y="38" text-anchor="middle" fill="#CBD5E1" font-size="9.5">'
            f'Deliv: {st["delivered_count"]} conn · Blk: {st["blocked_count"]} conn</text>'
            f'</g>'
        )

    # Bottom AI Pipeline strip inside SVG
    pipeline_steps = [
        ("AI Monitoring", tick > 0),
        ("AI Detection Engine", len(snap.get("latest_detections", {})) > 0),
        ("Risk Assessment", len(snap.get("prevention_plans", {})) > 0),
        ("Targeted Prevention", snap.get("protected_devices", 0) > 0 or snap.get("quarantined_devices", 0) > 0),
        ("Security Event Log", len(snap.get("current_events", [])) > 0),
    ]
    pipe_svg = []
    for i, (pname, active) in enumerate(pipeline_steps):
        px = 26 + i * 170
        p_fill = "#68435F" if active else "#1E1B2E"
        p_stroke = "#B45D7A" if active else "#475569"
        pipe_svg.append(
            f'<rect x="{px}" y="305" width="148" height="36" rx="9" fill="{p_fill}" stroke="{p_stroke}" stroke-width="1.5" />'
            f'<text x="{px + 74}" y="327" text-anchor="middle" fill="#FFFFFF" font-size="11" font-weight="600">{pname}</text>'
        )
        if i < len(pipeline_steps) - 1:
            pipe_svg.append(
                f'<line x1="{px + 148}" y1="323" x2="{px + 170}" y2="323" stroke="#94A3B8" stroke-width="2" />'
            )

    html = f"""
    <style>
      .net-wrap {{
        font-family: 'Aptos', 'Segoe UI', sans-serif;
        background: linear-gradient(145deg, #161324 0%, #221B35 100%);
        border: 1px solid #3E3356;
        border-radius: 16px;
        padding: 14px 16px;
        color: #F8FAFC;
      }}
      .net-stats {{
        display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between;
        margin-bottom: 10px; padding-bottom: 10px; border-bottom: 1px solid #332948;
      }}
      .net-stat {{
        background: rgba(255,255,255,0.05); border: 1px solid rgba(255,255,255,0.1);
        border-radius: 10px; padding: 6px 12px; font-size: 12px;
      }}
      .net-stat b {{ font-size: 14px; margin-left: 6px; }}
      .legend-row {{
        display: flex; flex-wrap: wrap; gap: 14px; font-size: 11.5px; color: #CBD5E1; margin-top: 8px;
      }}
      .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; }}
      .animated-on .pulse-ring {{ animation: glowPulse 2.4s ease-in-out infinite; }}
      @keyframes glowPulse {{
        0%, 100% {{ stroke-opacity: 0.85; }}
        50% {{ stroke-opacity: 1; filter: drop-shadow(0 0 6px rgba(180,93,122,0.55)); }}
      }}
    </style>
    <div class="net-wrap {anim_class}">
      <div class="net-stats">
        <div class="net-stat">Window: <b>#{tick}</b></div>
        <div class="net-stat">Delivered (Latest): <b style="color:#34D399;">{total_deliv} conn</b></div>
        <div class="net-stat">Legitimate Preserved: <b style="color:#34D399;">{total_pres:,} conn</b></div>
        <div class="net-stat">Malicious Blocked: <b style="color:#FB7185;">{total_blk:,} conn</b></div>
        <div class="net-stat">Suspicious/Active Threats: <b style="color:#FBBF24;">{susp_count}</b></div>
      </div>
      <svg viewBox="0 0 880 355" width="100%" height="360" xmlns="http://www.w3.org/2000/svg">
        {''.join(links_svg)}
        {''.join(packets_svg)}
        {''.join(shields_svg)}
        {''.join(nodes_svg)}
        {''.join(pipe_svg)}
      </svg>
      <div class="legend-row">
        <span><span class="dot" style="background:#10B981;"></span>Normal / Legitimate Traffic (Continues)</span>
        <span><span class="dot" style="background:#F59E0B;"></span>Suspicious / Benign Burst</span>
        <span><span class="dot" style="background:#E11D48;"></span>Ransomware-like Traffic</span>
        <span><span class="dot" style="background:#68435F; border:1px solid #fff;"></span>Blocked at Prevention Boundary</span>
      </div>
    </div>
    """
    return html


def render_ai_architecture_diagram() -> str:
    """Render an academic-grade AI Agent Architecture Diagram showing Path A, Path B, and Human Approval."""
    return """
    <style>
      .arch-box {
        font-family: 'Aptos', 'Segoe UI', sans-serif;
        background: #FFFFFF;
        border: 1px solid #E3DCE6;
        border-radius: 16px;
        padding: 18px;
        color: #3D3342;
      }
      .arch-title { font-size: 16px; font-weight: 700; color: #68435F; margin-bottom: 4px; }
      .arch-sub { font-size: 12.5px; color: #746A78; margin-bottom: 14px; }
    </style>
    <div class="arch-box">
      <div class="arch-title">IoTShield AI — Intelligent Detection & Targeted Prevention Architecture</div>
      <div class="arch-sub">Dual-path response separating Endpoint OS controls (Path A) from Gateway/PLC flow enforcement (Path B) with Human-in-the-Loop approval.</div>
      <svg viewBox="0 0 920 430" width="100%" height="430" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1 L 10 5 L 0 9 z" fill="#68435F" />
          </marker>
        </defs>

        <!-- Layer 1-3 Top Row -->
        <rect x="20" y="20" width="190" height="78" rx="12" fill="#F7F4F8" stroke="#68435F" stroke-width="1.8" />
        <text x="115" y="44" text-anchor="middle" fill="#68435F" font-size="12" font-weight="700">1. IoT/IIoT Device Layer</text>
        <text x="115" y="63" text-anchor="middle" fill="#3D3342" font-size="10.5">PLC-01 · CAM-01 · TEMP-01</text>
        <text x="115" y="80" text-anchor="middle" fill="#746A78" font-size="10">GW-01 Network Gateway</text>

        <line x1="210" y1="59" x2="248" y2="59" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="250" y="20" width="200" height="78" rx="12" fill="#F7F4F8" stroke="#68435F" stroke-width="1.8" />
        <text x="350" y="44" text-anchor="middle" fill="#68435F" font-size="12" font-weight="700">2. Traffic &amp; Telemetry</text>
        <text x="350" y="63" text-anchor="middle" fill="#3D3342" font-size="10.5">5s Window Collector</text>
        <text x="350" y="80" text-anchor="middle" fill="#746A78" font-size="10">Packets, Bytes, File Ops</text>

        <line x1="450" y1="59" x2="488" y2="59" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="490" y="20" width="200" height="78" rx="12" fill="#F7F4F8" stroke="#68435F" stroke-width="1.8" />
        <text x="590" y="44" text-anchor="middle" fill="#68435F" font-size="12" font-weight="700">3. Feature Extraction</text>
        <text x="590" y="63" text-anchor="middle" fill="#3D3342" font-size="10.5">8 Behavioral Features</text>
        <text x="590" y="80" text-anchor="middle" fill="#746A78" font-size="10">Conn, Fail Rate, Rename Rate</text>

        <line x1="690" y1="59" x2="728" y2="59" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="730" y="20" width="170" height="78" rx="12" fill="#F1EEF8" stroke="#7566A8" stroke-width="2" />
        <text x="815" y="44" text-anchor="middle" fill="#7566A8" font-size="12" font-weight="700">4. AI/ML Detection</text>
        <text x="815" y="63" text-anchor="middle" fill="#3D3342" font-size="10.5">Random Forest</text>
        <text x="815" y="80" text-anchor="middle" fill="#746A78" font-size="10">Confidence + Class</text>

        <!-- Down to Layer 5-7 -->
        <line x1="815" y1="98" x2="815" y2="136" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="680" y="138" width="220" height="76" rx="12" fill="#F1EEF8" stroke="#7566A8" stroke-width="1.8" />
        <text x="790" y="162" text-anchor="middle" fill="#7566A8" font-size="12" font-weight="700">5. Behavioral Analysis</text>
        <text x="790" y="180" text-anchor="middle" fill="#3D3342" font-size="10.5">Per-Device Baseline Z-Score</text>
        <text x="790" y="197" text-anchor="middle" fill="#746A78" font-size="10">Distinguishes Benign Bursts</text>

        <line x1="680" y1="176" x2="622" y2="176" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="380" y="138" width="240" height="76" rx="12" fill="#FDF5E6" stroke="#8F5D17" stroke-width="1.8" />
        <text x="500" y="162" text-anchor="middle" fill="#8F5D17" font-size="12" font-weight="700">6. Risk &amp; Decision Engine</text>
        <text x="500" y="180" text-anchor="middle" fill="#3D3342" font-size="10.5">LOW / MEDIUM / HIGH / CRITICAL</text>
        <text x="500" y="197" text-anchor="middle" fill="#746A78" font-size="10">Confidence + Criticality + Impact</text>

        <line x1="380" y1="176" x2="322" y2="176" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="20" y="138" width="300" height="76" rx="12" fill="#FCECEF" stroke="#AC3C53" stroke-width="2" />
        <text x="170" y="162" text-anchor="middle" fill="#AC3C53" font-size="12" font-weight="700">7. Targeted Prevention Coordinator</text>
        <text x="170" y="180" text-anchor="middle" fill="#3D3342" font-size="10.5">Selects Path A or Path B Policy</text>
        <text x="170" y="197" text-anchor="middle" fill="#746A78" font-size="10">Human Approval Gate for High-Impact</text>

        <!-- Path A & Path B -->
        <line x1="110" y1="214" x2="110" y2="255" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />
        <line x1="250" y1="214" x2="430" y2="255" stroke="#68435F" stroke-width="2" marker-end="url(#arrow)" />

        <rect x="20" y="258" width="280" height="76" rx="12" fill="#EAF5F1" stroke="#26765F" stroke-width="1.8" />
        <text x="160" y="280" text-anchor="middle" fill="#26765F" font-size="11.5" font-weight="700">Path A: Endpoint-Capable (CAM-01)</text>
        <text x="160" y="298" text-anchor="middle" fill="#3D3342" font-size="10">Block Malicious Process &amp; File Renames</text>
        <text x="160" y="315" text-anchor="middle" fill="#26765F" font-size="10" font-weight="600">Legitimate Stream Continues · Device ONLINE</text>

        <rect x="320" y="258" width="300" height="76" rx="12" fill="#EAF5F1" stroke="#26765F" stroke-width="1.8" />
        <text x="470" y="280" text-anchor="middle" fill="#26765F" font-size="11.5" font-weight="700">Path B: Embedded / PLC (PLC-01)</text>
        <text x="470" y="298" text-anchor="middle" fill="#3D3342" font-size="10">GW-01 Blocks Only Malicious Outbound Flows</text>
        <text x="470" y="315" text-anchor="middle" fill="#26765F" font-size="10" font-weight="600">Modbus/OPC-UA Preserved · PLC ONLINE</text>

        <!-- Human Approval Gate -->
        <rect x="640" y="258" width="260" height="76" rx="12" fill="#FDF5E6" stroke="#8F5D17" stroke-width="1.8" stroke-dasharray="5 3" />
        <text x="770" y="280" text-anchor="middle" fill="#8F5D17" font-size="11.5" font-weight="700">Human Approval Gate</text>
        <text x="770" y="298" text-anchor="middle" fill="#3D3342" font-size="10">Required for CRITICAL / High-Impact Actions</text>
        <text x="770" y="315" text-anchor="middle" fill="#746A78" font-size="10">Approve · Reject · Reversible Rollback</text>

        <!-- Component 8 Bottom -->
        <rect x="20" y="356" width="880" height="54" rx="12" fill="#F0EAF3" stroke="#68435F" stroke-width="1.8" />
        <text x="460" y="379" text-anchor="middle" fill="#68435F" font-size="12" font-weight="700">8. Evidence Logging, Recovery &amp; Feedback</text>
        <text x="460" y="397" text-anchor="middle" fill="#3D3342" font-size="10.5">SHA-256 Hash-Chained Event Log · Rollback Handles · Analyst True-Positive / False-Alarm Review Queue</text>
      </svg>
    </div>
    """


def render_animated_decision_workflow(snap: dict[str, Any], reduced_motion: bool = False) -> str:
    """Render the 11-stage animated AI Agent Decision Workflow driven by current simulation state."""
    tick = int(snap.get("tick", 0))
    latest = snap.get("latest_detections", {})
    plans = snap.get("prevention_plans", {})
    has_attack = any(
        d.get("predicted_class") == "RANSOMWARE_LIKE" for d in latest.values()
    ) or snap.get("suspicious_devices", 0) > 0
    is_protected = snap.get("protected_devices", 0) > 0 or snap.get("quarantined_devices", 0) > 0
    has_blocked = snap.get("blocked_events", 0) > 0

    if is_protected and has_blocked:
        active_idx = 10  # Stage 11: Security Logging & Feedback (all complete)
    elif is_protected:
        active_idx = 9   # Verify Legitimate Operations
    elif snap.get("pending_approval"):
        active_idx = 7   # Select Prevention Policy / waiting approval
    elif has_attack:
        active_idx = 6   # Identify Malicious Activity
    elif latest:
        active_idx = 4   # Behavioral Analysis
    elif tick > 0:
        active_idx = 2   # Preprocessing & Feature Extraction
    else:
        active_idx = 0   # IoT/IIoT Monitoring

    stages = [
        ("1. IoT/IIoT Monitoring", "Watch 4 virtual devices"),
        ("2. Traffic & Telemetry", "Collect 5s windows"),
        ("3. Feature Extraction", "Extract 8 indicators"),
        ("4. AI/ML Detection", "Random Forest scoring"),
        ("5. Behavioral Analysis", "Baseline Z-score check"),
        ("6. Risk Assessment", "4-tier risk & rationale"),
        ("7. Identify Malicious Act", "Pinpoint process / flow"),
        ("8. Select Policy", "Path A OS or Path B GW"),
        ("9. Targeted Blocking", "Stop malicious ops only"),
        ("10. Verify Legit Ops", "Device ONLINE & traffic OK"),
        ("11. Logging & Feedback", "SHA-256 audit & rollback"),
    ]

    cards = []
    for i, (title, sub) in enumerate(stages):
        if i < active_idx or (active_idx == 10 and i == 10):
            cls = "wf-done"
            badge = "DONE"
        elif i == active_idx:
            cls = "wf-active" if not reduced_motion else "wf-active-static"
            badge = "ACTIVE"
        else:
            cls = "wf-pending"
            badge = "PENDING"
        cards.append(
            f'<div class="wf-card {cls}">'
            f'<div class="wf-badge">{badge}</div>'
            f'<div class="wf-t">{escape(title)}</div>'
            f'<div class="wf-s">{escape(sub)}</div>'
            f'</div>'
        )

    return f"""
    <style>
      .wf-wrap {{
        font-family: 'Aptos', 'Segoe UI', sans-serif;
        background: #FFFFFF; border: 1px solid #E3DCE6; border-radius: 14px; padding: 14px;
      }}
      .wf-grid {{
        display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 8px;
      }}
      .wf-card {{
        border-radius: 10px; padding: 9px 10px; border: 1px solid #E3DCE6; background: #F7F4F8;
      }}
      .wf-done {{ background: #EAF5F1; border-color: #B6DCD0; }}
      .wf-done .wf-badge {{ color: #26765F; }}
      .wf-active {{
        background: #F1EEF8; border: 2px solid #68435F;
        animation: wfPulse 1.8s ease-in-out infinite;
      }}
      .wf-active-static {{ background: #F1EEF8; border: 2px solid #68435F; }}
      .wf-active .wf-badge, .wf-active-static .wf-badge {{ color: #68435F; }}
      .wf-pending {{ opacity: 0.72; }}
      .wf-badge {{ font-size: 9.5px; font-weight: 800; letter-spacing: 0.05em; margin-bottom: 3px; color: #746A78; }}
      .wf-t {{ font-size: 12px; font-weight: 700; color: #3D3342; line-height: 1.25; }}
      .wf-s {{ font-size: 10.5px; color: #746A78; margin-top: 2px; }}
      @keyframes wfPulse {{
        0%, 100% {{ box-shadow: 0 0 0 0 rgba(104,67,95,0.25); }}
        50% {{ box-shadow: 0 0 0 5px rgba(104,67,95,0.08); }}
      }}
    </style>
    <div class="wf-wrap">
      <div class="wf-grid">{''.join(cards)}</div>
    </div>
    """
