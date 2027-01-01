from analyser.checks import run_checks
from analyser.guard import FileChange


def test_unformatted_terraform_fails_the_format_check(tmp_path):
    (tmp_path / "a.tf").write_text("locals {\nfoo   =  1\n}\n")
    changes = [FileChange("a.tf", "locals {\n  foo = 1\n}\n", "locals {\nfoo   =  1\n}\n")]
    checks = run_checks(tmp_path, changes, terraform_bin="terraform")
    assert [(c.name, c.status) for c in checks] == [("terraform fmt", "failed")]


def test_formatted_terraform_passes(tmp_path):
    (tmp_path / "a.tf").write_text('locals {\n  foo = "2Gi"\n}\n')
    changes = [FileChange("a.tf", 'locals {\n  foo = "1Gi"\n}\n', 'locals {\n  foo = "2Gi"\n}\n')]
    assert run_checks(tmp_path, changes, terraform_bin="terraform")[0].status == "passed"


def test_a_missing_terraform_binary_is_reported_as_skipped(tmp_path):
    changes = [FileChange("a.tf", "a = 1\n", "a = 2\n")]
    check = run_checks(tmp_path, changes, terraform_bin="terraform-not-installed")[0]
    assert check.status == "skipped" and "not installed" in check.detail


def test_yaml_must_still_parse_unless_it_never_did(tmp_path):
    ok = run_checks(tmp_path, [FileChange("v.yaml", "a: 1\n", "a: 2\n")], terraform_bin="x")[0]
    broken = run_checks(tmp_path, [FileChange("v.yaml", "a: 1\n", "a: [1\n")], terraform_bin="x")[0]
    never = run_checks(tmp_path, [FileChange("v.yaml", "a: [1\n", "a: [2\n")], terraform_bin="x")[0]
    assert (ok.status, broken.status, never.status) == ("passed", "failed", "skipped")
