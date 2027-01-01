import pytest

from analyser.guard import (
    ALWAYS_DENY,
    EditRule,
    FileChange,
    NumberRule,
    QuantityRule,
    expand_environment,
    parse_quantity_text,
    path_allowed,
    validate,
)

RULE = QuantityRule("memory", ("memory",), 2.0, parse_quantity_text("8Gi", "memory"))
ALLOW = ("eks/*.tf", "eks/files/**", "eks/env/{environment}/vars.tfvars")


def check(changes, **overrides):
    args = dict(allow=ALLOW, deny=("eks/docs/**",), max_files=2, max_changed_lines=4, rule=RULE)
    args.update(overrides)
    return validate(changes, **args)


def change(old_line, new_line, path="eks/files/x.yaml"):
    return FileChange(path, f"a: 1\n{old_line}\nb: 2\n", f"a: 1\n{new_line}\nb: 2\n")


def test_a_plain_memory_increase_is_allowed():
    assert check([change("  memory: 320Mi", "  memory: 512Mi")]) == []


@pytest.mark.parametrize(
    "old,new",
    [
        ('memory = "512Mi"', 'memory = "1Gi"'),
        ("memory: 256Mi", "memory: 384Mi"),
        ("    memory: '1024Mi'", "    memory: '2048Mi'"),
    ],
)
def test_quoting_and_units_do_not_matter(old, new):
    assert check([change(old, new)]) == []


@pytest.mark.parametrize(
    "old,new,reason",
    [
        ("  memory: 512Mi", "  memory: 256Mi", "not an increase"),
        ("  memory: 512Mi", "  memory: 512Mi ", "more than a quantity"),
        ("  memory: 512Mi 1Gi", "  memory: 600Mi 1100Mi", "exactly one quantity"),
        ("  memory: 512Mi", "  memory: 1100Mi", "exceeds 2x"),
        ("  memory: 6Gi", "  memory: 9Gi", "absolute cap"),
        ("  memory: 512Mi", "  memory: 1Gi # was 512Mi", "more than a quantity"),
        ("  cpu: 100m", "  cpu: 200m", "does not name"),
        ("  memory: 512Mi", "  memory: lots", "more than a quantity"),
        ("  replicas_memory: 3", "  replicas_memory: 4", "not a memory quantity"),
    ],
)
def test_anything_but_a_bounded_increase_is_rejected(old, new, reason):
    problems = check([change(old, new)])
    assert problems and reason in problems[0]


def test_lines_cannot_be_added_removed_or_reordered():
    added = FileChange("eks/files/x.yaml", "memory: 1Gi\n", "memory: 1Gi\nextra: true\n")
    removed = FileChange("eks/files/x.yaml", "a: 1\nmemory: 1Gi\n", "memory: 1Gi\n")
    assert "only a value may change" in check([added])[0]
    assert "only a value may change" in check([removed])[0]


def test_files_cannot_be_added_or_deleted():
    assert "not added or deleted" in check([FileChange("eks/files/new.yaml", None, "memory: 1Gi\n")])[0]
    assert "not added or deleted" in check([FileChange("eks/files/old.yaml", "memory: 1Gi\n", None)])[0]


def test_budgets_on_files_and_lines():
    many = [change("  memory: 100Mi", "  memory: 150Mi", f"eks/files/{n}.yaml") for n in "abc"]
    assert any("3 files changed" in p for p in check(many))
    wide = FileChange("eks/files/x.yaml", "\n".join(f"memory: {i}00Mi" for i in range(1, 7)) + "\n", "\n".join(f"memory: {i}50Mi" for i in range(1, 7)) + "\n")
    assert any("6 lines changed" in p for p in check([wide]))


def test_a_new_line_that_looks_like_a_credential_is_rejected():
    secret = FileChange("eks/files/x.yaml", "memory: 1Gi\n", "memory: 2Gi\n")
    assert check([secret]) == []
    leak = validate(
        [FileChange("eks/files/x.yaml", "token: 1\n", "token: abcdefghijklmnopqrstuvwxyz012345\n")],
        allow=ALLOW, deny=(), max_files=1, max_changed_lines=1, rule=QuantityRule("memory", ("token",), 2.0, 1e12),
    )
    assert any("credential" in p for p in leak)


@pytest.mark.parametrize(
    "path,allowed",
    [
        ("eks/addons.tf", True),
        ("eks/files/observability/values.yaml", True),
        ("eks/env/staging/vars.tfvars", True),
        ("eks/env/prod/vars.tfvars", False),
        ("eks/docs/README.md", False),
        (".pipeline/ci.yml", False),
        ("eks/.terraform/modules/x/main.tf", False),
        ("eks/.terraform.lock.hcl", False),
        ("eks/files/../../etc/passwd", False),
        ("/etc/passwd", False),
        ("eks/files/key.pem", False),
        ("eks/env/staging/backend_config.tfvars", False),
    ],
)
def test_path_rules(path, allowed):
    assert path_allowed(path, expand_environment(ALLOW, "staging"), ("eks/docs/**",)) is allowed


def test_environment_patterns_need_a_valid_environment_name():
    assert "eks/env/{environment}/vars.tfvars" not in expand_environment(ALLOW, "")
    assert expand_environment(ALLOW, "../prod") == ("eks/*.tf", "eks/files/**")
    assert "eks/env/test/vars.tfvars" in expand_environment(ALLOW, "test")


def test_built_in_denials_cover_state_and_pipelines():
    assert any("tfstate" in p for p in ALWAYS_DENY) and ".pipeline/**" in ALWAYS_DENY


def test_quantity_text_must_be_valid():
    assert parse_quantity_text("8Gi", "memory") == 8 * 2**30
    with pytest.raises(ValueError):
        parse_quantity_text("eight", "memory")


# ------------------------------------------------------------------ a bounded number (replicas, timeouts, retries)
NUMBER = NumberRule(("replicas", "timeout"), "increase", None, 5.0)


@pytest.mark.parametrize(
    "old,new",
    [("  replicas: 2", "  replicas: 3"), ("  replicas = 1", "  replicas = 5"), ("  timeoutSeconds: 5", "  timeoutSeconds: 10")],
)
def test_a_number_inside_its_bounds_may_change(old, new):
    assert check([change(old, new)], rule=NumberRule(("replicas", "timeout"), "increase", None, 10.0)) == []


@pytest.mark.parametrize(
    "old,new,reason",
    [
        ("  replicas: 3", "  replicas: 2", "is not an increase"),
        ("  replicas: 3", "  replicas: 6", "above the maximum of 5"),
        ("  replicas: 3", "  replicas: three", "more than a number"),
        ("  replicas: 2 max: 3", "  replicas: 3 max: 4", "exactly one number"),
        ("  retries: 2", "  retries: 3", "does not name"),
        ("  replicas: 2", "  replicas: 3 # was 2", "more than a number"),
        ("  timeout: 30s", "  timeout: 40m", "changes the unit"),
    ],
)
def test_a_number_outside_its_rule_is_rejected(old, new, reason):
    problems = check([change(old, new)], rule=NUMBER)
    assert problems and reason in problems[0]


def test_a_number_may_be_required_to_go_down_or_stay_above_a_floor():
    down = NumberRule(("batch",), "decrease", 10.0, None)
    assert check([change("  batch: 100", "  batch: 50")], rule=down) == []
    assert "is not a decrease" in check([change("  batch: 50", "  batch: 100")], rule=down)[0]
    assert "below the minimum of 10" in check([change("  batch: 50", "  batch: 5")], rule=down)[0]
    either = NumberRule(("port",), "either", 1000.0, 2000.0)
    assert check([change("  port: 1500", "  port: 1800")], rule=either) == []
    assert check([change("  port: 1500", "  port: 1200")], rule=either) == []


def test_version_like_tokens_are_not_numbers():
    problems = check([change("  image: app:1.2.3", "  image: app:1.2.4")], rule=NumberRule(("image",), "either", 0.0, 9.0))
    assert "more than a number" in problems[0]


# ------------------------------------------------------------------ an edit (any change within the allowed files)
EDIT = EditRule()
EDIT_ANY = EditRule(allow_added_removed=True)


def test_an_edit_may_replace_a_line_with_anything_but_a_credential():
    assert check([change("  image: app:1.2.3", "  image: app:1.2.4")], rule=EDIT) == []
    assert check([change("  url: http://a", "  url: http://b # moved")], rule=EDIT) == []
    leak = check([change("  token: x", "  token: abcdefghijklmnopqrstuvwxyz012345")], rule=EDIT)
    assert any("credential" in p for p in leak)


def test_an_edit_adds_or_removes_lines_only_when_the_runbook_says_so():
    added = FileChange("eks/files/x.yaml", "a: 1\nb: 2\n", "a: 1\nenv: x\nb: 2\n")
    removed = FileChange("eks/files/x.yaml", "a: 1\nenv: x\nb: 2\n", "a: 1\nb: 2\n")
    for lines in (added, removed):
        assert "only a value may change" in check([lines], rule=EDIT)[0]
        assert check([lines], rule=EDIT_ANY) == []


def test_the_budgets_and_paths_still_bound_an_edit():
    lots = FileChange("eks/files/x.yaml", "a: 1\n", "a: 1\n" + "".join(f"k{i}: v\n" for i in range(6)))
    assert any("6 lines changed" in p for p in check([lots], rule=EDIT_ANY))
    assert any("not writable" in p for p in check([change("a: 1", "a: 2", "eks/docs/README.md")], rule=EDIT))
    assert any("not writable" in p for p in check([change("a: 1", "a: 2", ".pipeline/ci.yml")], rule=EDIT_ANY))
    assert any("not added or deleted" in p for p in check([FileChange("eks/files/new.yaml", None, "a: 1\n")], rule=EDIT_ANY))


def test_a_route_confines_where_a_change_may_land():
    inside, outside = change("  memory: 320Mi", "  memory: 512Mi"), change("  memory: 320Mi", "  memory: 512Mi", "eks/addons.tf")
    assert check([inside], within=("eks/files/**",)) == []
    assert check([outside], within=("eks/files/**",)) == [
        "eks/addons.tf: outside the configuration path of the route"
    ]
    assert check([outside], within=()) == []  # a route with no configuration path adds no limit
