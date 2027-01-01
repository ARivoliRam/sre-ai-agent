import pytest

from analyser.registry import PUBLIC_REGISTRY, Registry, RegistryError, newest_stable


class FakeWeb:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, headers, timeout):
        self.calls.append((url, dict(headers)))
        if url not in self.answers:
            raise RegistryError(f"{url} answered 404")
        return self.answers[url]


def versions(*items):
    return [{"version": v} for v in items]


def test_the_newest_stable_release_ignores_prereleases_and_orders_numerically():
    assert newest_stable(["1.9.10", "1.10.0", "1.9.9", "2.0.0-rc1", "latest"]) == "1.10.0"
    assert newest_stable(["v4.3.0", "v4.10.1"]) == "v4.10.1"
    assert newest_stable(["1.0.0-beta"]) is None and newest_stable([]) is None


def test_terraform_core_comes_from_the_checkpoint():
    web = FakeWeb({"https://checkpoint-api.hashicorp.com/v1/check/terraform": {"current_version": "1.14.2"}})
    assert Registry(fetch=web).latest("terraform").version == "1.14.2"


@pytest.mark.parametrize("given", ["hashicorp/aws", "aws", "registry.terraform.io/hashicorp/aws"])
def test_a_provider_is_read_from_the_public_registry(given):
    web = FakeWeb({f"https://{PUBLIC_REGISTRY}/v1/providers/hashicorp/aws/versions": {"versions": versions("6.50.0", "6.51.0", "7.0.0-beta1")}})
    latest = Registry(fetch=web).latest("provider", source=given)
    assert (latest.version, latest.source, latest.checked) == ("6.51.0", PUBLIC_REGISTRY, 3)


def test_a_public_module_is_read_from_the_public_registry():
    web = FakeWeb({f"https://{PUBLIC_REGISTRY}/v1/modules/terraform-aws-modules/vpc/aws/versions": {"modules": [{"versions": versions("5.0.0", "6.1.0")}]}})
    assert Registry(fetch=web).latest("module", source="terraform-aws-modules/vpc/aws").version == "6.1.0"


def test_a_private_module_uses_the_discovery_document_and_gets_the_token_only_from_its_own_host():
    web = FakeWeb(
        {
            "https://registry.example.com/.well-known/terraform.json": {"modules.v1": "/artifactory/api/terraform/modules/v1/"},
            "https://registry.example.com/artifactory/api/terraform/modules/v1/pf__platform/example-eks/aws/versions": {"modules": [{"versions": versions("6.0.0", "6.1.0")}]},
        }
    )
    latest = Registry(fetch=web, private_host="registry.example.com", private_token="secret").latest("module", source="registry.example.com/pf__platform/example-eks/aws")
    assert latest.version == "6.1.0" and latest.source == "registry.example.com"
    assert all(headers == {"Authorization": "Bearer secret"} for _, headers in web.calls)

    public = FakeWeb({f"https://{PUBLIC_REGISTRY}/v1/modules/a/b/c/versions": {"modules": [{"versions": versions("1.0.0")}]}})
    Registry(fetch=public, private_host="registry.example.com", private_token="secret").latest("module", source="a/b/c")
    assert public.calls[0][1] == {}


@pytest.mark.parametrize(
    "kind,source",
    [("module", "github.com/org/repo"), ("module", "../local"), ("module", "git::https://x/y.git"), ("provider", "a/b/c/d"), ("flux", "x")],
)
def test_sources_that_are_not_registry_addresses_are_refused(kind, source):
    with pytest.raises(RegistryError):
        Registry(fetch=FakeWeb({})).latest(kind, source=source)


def test_a_registry_without_modules_or_without_stable_releases_is_reported():
    no_modules = FakeWeb({"https://example.org/.well-known/terraform.json": {"providers.v1": "/p/"}})
    with pytest.raises(RegistryError, match="does not publish a module registry"):
        Registry(fetch=no_modules).latest("module", source="example.org/a/b/c")
    only_pre = FakeWeb({f"https://{PUBLIC_REGISTRY}/v1/providers/hashicorp/x/versions": {"versions": versions("1.0.0-rc1")}})
    with pytest.raises(RegistryError, match="no stable release"):
        Registry(fetch=only_pre).latest("provider", source="x")
