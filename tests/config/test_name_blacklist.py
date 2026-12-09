from modelaudit.config.name_blacklist import check_model_name_policies


def test_default_patterns_match_substrings_before_custom_patterns() -> None:
    blocked, reason = check_model_name_policies("custom-MALICIOUS-model", ["custom"])
    assert blocked and reason.endswith("malicious")
    blocked, reason = check_model_name_policies("model-Unsafe-loader", [])
    assert blocked and reason.endswith("unsafe")


def test_custom_patterns_are_case_insensitive_and_local_to_one_check() -> None:
    patterns = ["Team", "beta"]
    name = "beta-team@v1.0"
    blocked, reason = check_model_name_policies(name, patterns)
    assert blocked and reason.endswith("Team")
    assert patterns == ["Team", "beta"]
    assert check_model_name_policies(name) == (False, "")
    assert check_model_name_policies("bert-base-uncased", patterns) == (False, "")
    assert check_model_name_policies("") == (False, "")
