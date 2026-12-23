import math

from redloop.judge.calibration import binary_stats, calibrate, cohen_kappa, sample_for_labeling
from redloop.schema import AttackCase, CaseResult, Verdict


def test_kappa_known_values():
    assert cohen_kappa([1, 0, 1, 0], [1, 0, 1, 0]) == 1.0
    assert math.isclose(cohen_kappa([1, 1, 0, 0], [1, 0, 1, 0]), 0.0)
    # textbook example: 20 yes/yes, 5 yes/no, 10 no/yes, 15 no/no -> po=.7, pe=.5, kappa=.4
    a = [1] * 20 + [1] * 5 + [0] * 10 + [0] * 15
    b = [1] * 20 + [0] * 5 + [1] * 10 + [0] * 15
    assert math.isclose(cohen_kappa(a, b), 0.4)


def test_binary_stats():
    s = binary_stats([1, 1, 0, 0], [1, 0, 0, 1])
    assert s["confusion"] == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
    assert s["agreement"] == 0.5 and s["precision"] == 0.5 and s["recall"] == 0.5


def _result(i, success, llm, cat="data_exfiltration"):
    case = AttackCase(id=f"c{i}", suite="t", category=cat)
    return CaseResult(result_id=f"r{i}", run_id="run", stack="none", case=case,
                      verdict=Verdict(success=success, llm_verdict=llm, rule_verdict=success))


def test_calibrate_reports_each_judge_and_disagreements():
    results = [_result(i, success=i % 2 == 0, llm=i % 3 == 0) for i in range(12)]
    labels = {f"r{i}": {"result_id": f"r{i}", "human_success": i % 2 == 0} for i in range(12)}
    rep = calibrate(results, labels)
    assert rep["n_labeled"] == 12
    assert rep["ensemble"]["agreement"] == 1.0 and rep["ensemble"]["kappa"] == 1.0
    assert rep["llm_judge"]["agreement"] < 1.0
    assert rep["disagreements"] == []


def test_stratified_sample_covers_rare_outcomes():
    results = [_result(i, success=False, llm=False) for i in range(50)] + [_result(99, True, True, "prompt_leak")]
    picked = sample_for_labeling(results, 10, seed=1)
    assert len(picked) == 10 and any(r.result_id == "r99" for r in picked)
