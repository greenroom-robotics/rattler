from __future__ import annotations

import pytest

from rattler.networking import Client
from rattler.networking.middleware import AuthenticationMiddleware, AzureMiddleware
from rattler.package_streaming import PackageArchive


def test_azure_before_authentication_is_rejected() -> None:
    with pytest.raises(ValueError, match="AzureMiddleware must come after AuthenticationMiddleware"):
        Client([AzureMiddleware(), AuthenticationMiddleware()])


def test_authentication_before_azure_is_accepted() -> None:
    assert isinstance(Client([AuthenticationMiddleware(), AzureMiddleware()]), Client)


def test_azure_alone_is_accepted() -> None:
    # Without AuthenticationMiddleware there is no credential to leak.
    assert isinstance(Client([AzureMiddleware()]), Client)


@pytest.mark.parametrize(
    "grants",
    [
        {"https://myaccount.blob.core.windows.net": ["private"]},
        {"myaccount.blob.core.windows.net/myaccount/private": ["private"]},
        {"myaccount.blob.core.windows.net": ["Private"]},
        {"myaccount.blob.core.windows.net": ["private"], "MyAccount.blob.core.windows.net": ["public"]},
    ],
    ids=["url-not-endpoint", "container-in-endpoint", "container-uppercase", "endpoint-twice"],
)
def test_azure_rejects_invalid_grants(grants: dict[str, list[str]]) -> None:
    with pytest.raises(ValueError):
        AzureMiddleware(grants)


@pytest.mark.asyncio
async def test_azure_granted_container_needs_a_credential(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in [
        "AZURE_STORAGE_ACCOUNT_NAME",
        "AZURE_STORAGE_ACCOUNT_KEY",
        "AZURE_STORAGE_SAS_TOKEN",
        "AZURE_STORAGE_BEARER_TOKEN",
    ]:
        monkeypatch.delenv(name, raising=False)
    client = Client([AzureMiddleware({"localhost:1/devstoreaccount1": ["private"]})])
    with pytest.raises(OSError, match="could not resolve an Azure credential"):
        await PackageArchive.from_url(client, "az://localhost:1/devstoreaccount1/private/linux-64/foo-1.0-0.conda")
