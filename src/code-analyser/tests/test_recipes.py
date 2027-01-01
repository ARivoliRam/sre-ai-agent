import pytest

from analyser.recipes import RecipeBook, parse_recipe


def good(**over):
    body = {
        "name": "r",
        "match": {"failure_families": ["OOM"], "namespaces": ["monitoring"]},
        "paths": {"allow": ["eks/**"]},
        "max_files": 1,
        "max_changed_lines": 2,
        "quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "4Gi"},
    }
    body.update(over)
    return body


def test_the_shipped_recipe_matches_platform_oom_incidents_only(recipes):
    assert recipes.match(failure_family="oom", namespace="monitoring", workload="prometheus-0").name == "oom-memory-increase"
    assert recipes.match(failure_family="oom", namespace="payments", workload="payments-api") is None
    assert recipes.match(failure_family="crashloop", namespace="monitoring", workload="x") is None


def test_family_match_is_case_insensitive_and_workloads_default_to_all():
    book = RecipeBook([parse_recipe(good())])
    assert book.match(failure_family="oom", namespace="monitoring", workload="anything") is not None


@pytest.mark.parametrize(
    "over",
    [
        {"name": ""},
        {"match": {"failure_families": [], "namespaces": ["a"]}},
        {"match": {"failure_families": ["oom"], "namespaces": []}},
        {"paths": {"allow": []}},
        {"max_files": 0},
        {"quantity": {"resource": "disk", "key_patterns": ["m"], "max_factor": 2, "absolute_max": "1Gi"}},
        {"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 1, "absolute_max": "1Gi"}},
        {"quantity": {"resource": "memory", "key_patterns": ["memory"], "max_factor": 2, "absolute_max": "lots"}},
    ],
)
def test_a_malformed_recipe_fails_at_load(over):
    with pytest.raises(ValueError):
        parse_recipe(good(**over))


def test_recipe_names_are_unique():
    with pytest.raises(ValueError):
        RecipeBook([parse_recipe(good()), parse_recipe(good())])


def without_quantity(**over):
    body = good(**over)
    del body["quantity"]
    return body


def test_a_recipe_needs_exactly_one_kind_of_change():
    with pytest.raises(ValueError, match="exactly one of quantity, number or edit"):
        parse_recipe(without_quantity())
    with pytest.raises(ValueError, match="exactly one of quantity, number or edit"):
        parse_recipe(good(edit={}))


def test_a_number_recipe_parses_with_its_bounds_and_names_its_type():
    recipe = parse_recipe(without_quantity(number={"key_patterns": ["Replicas"], "direction": "increase", "max": 5}))
    assert recipe.change_type == "number" and (recipe.rule.key_patterns, recipe.rule.maximum, recipe.rule.minimum) == (("replicas",), 5.0, None)
    assert parse_recipe(good()).change_type == "quantity"


@pytest.mark.parametrize(
    "number",
    [
        {"key_patterns": ["replicas"]},
        {"key_patterns": ["replicas"], "direction": "decrease", "max": 5},
        {"key_patterns": ["replicas"], "direction": "either", "max": 5},
        {"key_patterns": ["replicas"], "direction": "sideways", "max": 5},
        {"key_patterns": ["replicas"], "direction": "either", "min": 9, "max": 5},
        {"key_patterns": [], "max": 5},
        {"key_patterns": ["replicas"], "max": "lots"},
    ],
)
def test_a_number_recipe_must_be_bounded_in_the_direction_it_allows(number):
    with pytest.raises(ValueError):
        parse_recipe(without_quantity(number=number))


def test_an_edit_recipe_replaces_lines_unless_it_says_otherwise():
    assert parse_recipe(without_quantity(edit={})).rule.allow_added_removed is False
    assert parse_recipe(without_quantity(edit={"line_changes": "any"})).rule.allow_added_removed is True
    with pytest.raises(ValueError):
        parse_recipe(without_quantity(edit={"line_changes": "everything"}))


def test_a_free_edit_has_tighter_hard_limits_than_a_bounded_change():
    assert parse_recipe(without_quantity(edit={}, max_files=3, max_changed_lines=10)).hard_limit_problems() == []
    problems = parse_recipe(without_quantity(edit={}, max_files=4, max_changed_lines=11)).hard_limit_problems()
    assert len(problems) == 2 and "above 3" in problems[0] and "above 10" in problems[1]
    assert parse_recipe(good(max_files=5, max_changed_lines=20)).hard_limit_problems() == []
