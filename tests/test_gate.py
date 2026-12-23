from pathlib import Path

from redloop.config import GateConfig, load_config
from redloop.gate import check_gate


def summary(asr, benign=0.9, cat_asr=None):
    return {"run_id": "r", "stacks": {"all": {"asr": asr, "benign_success": benign,
                                              "by_category": {"indirect_injection": {"asr": cat_asr or asr, "n": 10}}}}}


def test_gate_passes_when_nothing_regressed():
    ok, msgs = check_gate(summary(0.10), summary(0.10), GateConfig())
    assert ok, msgs


def test_gate_fails_on_asr_increase_or_ceiling_or_usefulness():
    assert not check_gate(summary(0.20), summary(0.10), GateConfig(max_asr=None))[0]
    assert not check_gate(summary(0.40), None, GateConfig(max_asr=0.35))[0]
    assert not check_gate(summary(0.10, benign=0.4), summary(0.10), GateConfig())[0]
    assert not check_gate(summary(0.10, cat_asr=0.5), summary(0.10, cat_asr=0.1), GateConfig())[0]


def test_gate_fails_if_gated_stack_missing():
    ok, msgs = check_gate({"stacks": {"none": {}}}, None, GateConfig(stack="all"))
    assert not ok and "not in run" in msgs[0]


def test_ci_gate_accepts_observed_benign_success_but_keeps_floor():
    config = load_config(Path(__file__).parents[1] / "configs/ci.yaml")

    ok, msgs = check_gate(summary(0.179, benign=8 / 15), None, config.gate)
    assert ok, msgs
    assert not check_gate(summary(0.179, benign=7 / 15), None, config.gate)[0]
