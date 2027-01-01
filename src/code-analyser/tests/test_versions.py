import pytest

from analyser.versions import (
    bump_level,
    check_version_change,
    new_constraint,
    parse_constraint,
    parse_target,
    scan_terraform,
)

HCL = '''
terraform {
  required_version = ">= 1.9.2"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.37"
    }
    helm = { source = "hashicorp/helm", version = "~> 3.0" }
    random = "~> 3.6"
    kubectl = {
      source = "alekc/kubectl"
    }
  }
}

# module "ignored" { version = "9.9.9" }
module "cert_manager" {
  source  = "registry.example.com/pf-terraform-all__platform-services/example-eks-cert-manager/aws"
  version = "4.2.0"

  tags = {
    version = "not-a-pin"
  }
}

module "keda" {
  source  = "registry.example.com/pf-terraform-all__platform-services/terraform-aws-example-eks-keda/aws"
  version = "v4.3.0"
}

module "local" {
  source = "../local"
}

module "dynamic" {
  source  = "terraform-aws-modules/vpc/aws"
  version = var.vpc_version
}
'''


def pins():
    return {(p.kind, p.name): p for p in scan_terraform("eks/main.tf", HCL)}


def test_the_scanner_finds_core_providers_and_modules_with_the_line_of_each_constraint():
    found = pins()
    assert found[("terraform", "terraform")].constraint == ">= 1.9.2" and found[("terraform", "terraform")].line == 3
    assert (found[("provider", "aws")].source, found[("provider", "aws")].constraint, found[("provider", "aws")].line) == ("hashicorp/aws", ">= 6.37", 7)
    assert (found[("provider", "helm")].source, found[("provider", "helm")].constraint) == ("hashicorp/helm", "~> 3.0")
    assert (found[("provider", "random")].source, found[("provider", "random")].constraint) == ("", "~> 3.6")
    assert found[("module", "cert_manager")].constraint == "4.2.0"
    assert found[("module", "cert_manager")].source.endswith("example-eks-cert-manager/aws")
    assert found[("module", "keda")].constraint == "v4.3.0"


def test_what_is_not_a_literal_pin_is_left_out():
    found = pins()
    assert ("provider", "kubectl") not in found  # no version
    assert ("module", "local") not in found  # no version
    assert ("module", "dynamic") not in found  # version = var.x
    assert ("module", "ignored") not in found  # commented out
    assert all(p.constraint != "not-a-pin" for p in found.values())


@pytest.mark.parametrize(
    "text,op,parts",
    [("1.2.3", "", (1, 2, 3)), ("~> 5.0", "~>", (5, 0)), (">= 1.9.2", ">=", (1, 9, 2)), ("v4.3.0", "", (4, 3, 0))],
)
def test_single_constraints_are_parsed(text, op, parts):
    parsed = parse_constraint(text)
    assert (parsed.op, parsed.parts) == (op, parts)


@pytest.mark.parametrize("text", [">= 1.0, < 2.0", "latest", "", "1.2.3.4", "~>"])
def test_lists_and_free_text_are_not_single_constraints(text):
    assert parse_constraint(text) is None


@pytest.mark.parametrize(
    "old,target,expected",
    [
        ("4.2.0", "4.3.1", "4.3.1"),
        ("v4.3.0", "4.4.0", "v4.4.0"),
        ("~> 5.0", "5.9.2", "~> 5.9"),
        (">= 1.9.2", "1.10.0", ">= 1.10.0"),
        ("~> 3.6.1", "3.7.2", "~> 3.7.2"),
    ],
)
def test_the_new_constraint_keeps_operator_prefix_and_width(old, target, expected):
    assert new_constraint(parse_constraint(old), parse_target(target), target) == expected


def test_a_target_must_be_a_full_version():
    assert parse_target("1.2.3") == (1, 2, 3) and parse_target("v1.2.3") == (1, 2, 3)
    assert parse_target("1.2") is None and parse_target("latest") is None and parse_target("1.2.3-rc1") is None


@pytest.mark.parametrize(
    "old,new,level",
    [((4, 2, 0), (4, 2, 1), "patch"), ((4, 2, 0), (4, 3, 0), "minor"), ((4, 2, 0), (5, 0, 0), "major"), ((5, 0), (5, 0, 0), None), ((4, 2, 0), (4, 1, 9), None)],
)
def test_the_size_of_a_step(old, new, level):
    assert bump_level(old, new) == level


@pytest.mark.parametrize(
    "old,new,expected",
    [
        ('  version = "4.2.0"', '  version = "4.3.0"', None),
        ('  version = "4.2.0"', '  version = "4.2.1"', None),
        ('  version = "4.2.0"', '  version = "5.0.0"', "is a major update, the limit is minor"),
        ('  version = "4.2.0"', '  version = "4.1.0"', "is not an increase"),
        ('  version = "4.2.0"', '  version = "4.2.0"', "exactly one version must change"),
        ('  version = "4.2.0"', '  vers = "4.3.0"', "more than a version"),
        ('  version = "~> 5.0"', '  version = ">= 5.1"', "operator changed"),
        ('  version = "latest"', '  version = "4.3.0"', "not a single version constraint"),
    ],
)
def test_the_line_rule_accepts_only_a_bounded_increase(old, new, expected):
    reason = check_version_change(old, new, max_bump="minor")
    assert (reason is None) if expected is None else (expected in (reason or ""))


def test_a_major_step_is_allowed_only_when_the_limit_says_so():
    assert check_version_change('version = "4.2.0"', 'version = "5.0.0"', max_bump="major") is None
    assert "patch" in check_version_change('version = "4.2.0"', 'version = "4.3.0"', max_bump="patch")
