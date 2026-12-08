"""Automated tests for IoTShield AI Targeted Prevention, Dual-Path Response, Scenarios, and Visualizations."""
from __future__ import annotations

from src.visualizations import (
    render_ai_architecture_diagram,
    render_animated_decision_workflow,
    render_animated_network_topology,
)


def test_normal_traffic_classification_and_scenario1(session):
    res = session.run_scenario("normal_activity")
    assert res["status"] == "COMPLETED"
    assert res["threat_level"] == "LOW"
    assert res["alerts"] == 0
    assert res["devices_online"] == 4
    assert session.blocked_totals()["events"] == 0


def test_ransomware_detection_and_risk_assessment_with_rationale(session):
    session.start_normal(6)
    session.run_detection()
    session.launch_attack("PLC-01", ticks=6, severity=0.85)
    session.run_detection()
    det = session.agent.latest["PLC-01"]
    plan = session.agent.prevention_plans["PLC-01"]
    assert det["predicted_class"] == "RANSOMWARE_LIKE"
    assert plan["risk_level"] in ("HIGH", "CRITICAL")
    assert "ML confidence=" in plan["risk_rationale"]
    assert "Device criticality=HIGH" in plan["risk_rationale"]


def test_gateway_based_targeted_blocking_keeps_plc_online_and_preserves_legitimate_traffic(session):
    res = session.run_scenario("ransomware_plc01", allow_simulated_approval=True)
    assert res["status"] == "COMPLETED"
    assert res["target"] == "PLC-01"
    assert res["policy_type"] == "GW_FLOW_BLOCK"
    assert res["response_path"] == "PATH_B_GATEWAY"
    assert res["device_status"] == "PROTECTED"
    assert res["device_online"] is True
    assert res["blocked_events"] > 0
    assert res["preserved_events"] > 0
    # Verify no further dummy file renames occur once targeted prevention is active
    locked_at_block = session.env.sim.status("PLC-01")["locked_demo_files"]
    session.advance(3, monitor=True)
    assert session.env.sim.status("PLC-01")["locked_demo_files"] == locked_at_block


def test_endpoint_process_blocking_simulation_on_cam01(session):
    res = session.run_scenario("ransomware_cam01", allow_simulated_approval=True)
    assert res["status"] == "COMPLETED"
    assert res["target"] == "CAM-01"
    assert res["policy_type"] == "PROCESS_FILE_BLOCK"
    assert res["response_path"] == "PATH_A_ENDPOINT"
    assert res["device_online"] is True
    assert res["blocked_events"] > 0
    assert res["preserved_events"] > 0


def test_false_positive_benign_anomaly_does_not_block_legitimate_traffic(session):
    res = session.run_scenario("benign_anomaly")
    assert res["status"] == "COMPLETED"
    assert res["blocked_events"] == 0
    assert res["devices_online"] == 4
    assert session.env.devices["CAM-01"].status == "ONLINE"
    assert any(e["category"] == "TRAFFIC" for e in session.log.events)


def test_human_approval_workflow_for_high_risk_industrial_event(session):
    paused = session.run_scenario("high_risk_industrial", allow_simulated_approval=False)
    assert paused["status"] == "PAUSED_FOR_APPROVAL"
    assert paused["target"] == "PLC-01"
    assert paused["device_online"] is True
    assert "PLC-01" in session.agent.pending

    # Approve targeted prevention
    approved = session.approve_targeted("PLC-01", by="senior-ot-analyst")
    assert approved == ["PLC-01"]
    assert session.env.devices["PLC-01"].status == "PROTECTED"
    session.advance(3, monitor=True)
    assert session.blocked_totals()["events"] > 0
    assert session.preserved_totals()["events"] > 0


def test_event_logging_integrity_and_rollback(session):
    session.run_scenario("ransomware_plc01", allow_simulated_approval=True)
    ok, count = session.log.verify_integrity()
    assert ok is True and count > 0

    # Rollback active policy restores PLC-01 to ONLINE / HEALTHY
    assert session.rollback_policy("PLC-01", by="analyst") is True
    assert session.env.devices["PLC-01"].status == "ONLINE"
    assert session.env.devices["PLC-01"].security_status == "HEALTHY"


def test_simulation_reset_clears_targeted_policies_and_restores_state(session):
    session.run_scenario("ransomware_plc01", allow_simulated_approval=True)
    session.reset()
    snap = session.state_snapshot()
    assert snap["tick"] == 0
    assert snap["online_devices"] == 4
    assert snap["protected_devices"] == 0
    assert snap["quarantined_devices"] == 0
    assert snap["blocked_events"] == 0
    assert snap["preserved_events"] == 0
    assert snap["threat_level"] == "LOW"


def test_visualizations_reflect_simulation_state_and_reduced_motion(session):
    session.run_scenario("ransomware_plc01", allow_simulated_approval=True)
    snap = session.state_snapshot()
    net_html = render_animated_network_topology(session.env, snap, reduced_motion=False)
    net_static = render_animated_network_topology(session.env, snap, reduced_motion=True)
    arch_html = render_ai_architecture_diagram()
    wf_html = render_animated_decision_workflow(snap, reduced_motion=False)

    assert "BLOCKED @ GW-01" in net_html
    assert "animateMotion" in net_html
    assert "animateMotion" not in net_static
    assert "Path A: Endpoint-Capable" in arch_html
    assert "Path B: Embedded / PLC" in arch_html
    assert "Human Approval Gate" in arch_html
    assert "11. Logging &amp; Feedback" in wf_html
