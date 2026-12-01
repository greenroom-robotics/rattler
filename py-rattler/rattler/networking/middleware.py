from __future__ import annotations

from collections.abc import Callable
from typing import Literal

from rattler.rattler import (
    PyAddHeadersMiddleware,
    PyAuthenticationMiddleware,
    PyAzureMiddleware,
    PyGCSMiddleware,
    PyMirrorMiddleware,
    PyOciMiddleware,
    PyRetryMiddleware,
    PyS3Config,
    PyS3Middleware,
)


class MirrorMiddleware:
    def __init__(self, mirrors: dict[str, list[str]]) -> None:
        """
        Create a new MirrorMiddleware instance.
        The mirrors argument should be a dictionary where the keys are the
        original mirror URLs and the values are lists of mirror URLs to
        replace the original mirror with.

        Examples
        --------
        ```python
        >>> from rattler.networking import Client
        >>> middleware = MirrorMiddleware({"https://conda.anaconda.org/conda-forge": ["https://repo.prefix.dev/conda-forge"]})
        >>> middleware
        MirrorMiddleware()
        >>> Client([middleware])
        Client()
        >>>
        ```
        """
        self._middleware = PyMirrorMiddleware(mirrors)

    def __repr__(self) -> str:
        """
        Returns a representation of the Middleware

        Examples
        --------
        ```python
        >>> middleware = MirrorMiddleware({"https://conda.anaconda.org/conda-forge": ["https://repo.prefix.dev/conda-forge"]})
        >>> middleware
        MirrorMiddleware()
        >>>
        ```
        """
        return f"{type(self).__name__}()"


class AuthenticationMiddleware:
    """
    Middleware to handle authentication from keychain
    """

    def __init__(self) -> None:
        self._middleware = PyAuthenticationMiddleware()

    def __repr__(self) -> str:
        """
        Returns a representation of the Middleware

        Examples
        --------
        ```python
        >>> from rattler.networking import Client
        >>> middleware = AuthenticationMiddleware()
        >>> middleware
        AuthenticationMiddleware()
        >>> Client([middleware])
        Client()
        >>>
        ```
        """
        return f"{type(self).__name__}()"


class RetryMiddleware:
    """
    Middleware that retries transient HTTP errors with exponential back-off.

    Examples
    --------
    ```python
    >>> from rattler.networking import Client, RetryMiddleware
    >>> RetryMiddleware()
    RetryMiddleware(max_retries=3)
    >>> RetryMiddleware(5)
    RetryMiddleware(max_retries=5)
    >>> Client([RetryMiddleware()])
    Client()
    >>>
    ```
    """

    def __init__(self, max_retries: int = 3) -> None:
        self._max_retries = max_retries
        self._middleware = PyRetryMiddleware(max_retries)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(max_retries={self._max_retries})"


class OciMiddleware:
    """
    Middleware to handle `oci://` URLs

    Authenticates by following the registry's `WWW-Authenticate` challenge, using any
    credentials stored for the registry's host in the authentication storage.
    """

    def __init__(self) -> None:
        self._middleware = PyOciMiddleware()

    def __repr__(self) -> str:
        """
        Returns a representation of the Middleware

        Examples
        --------
        ```python
        >>> from rattler.networking import Client
        >>> middleware = OciMiddleware()
        >>> middleware
        OciMiddleware()
        >>> Client([middleware])
        Client()
        >>>
        ```
        """
        return f"{type(self).__name__}()"


class GCSMiddleware:
    """
    Middleware to work with gcs:// URLs

    Examples
    --------
    ```python
    >>> from rattler.networking import Client
    >>> middleware = GCSMiddleware()
    >>> middleware
    GCSMiddleware()
    >>> Client([middleware])
    Client()
    >>>
    ```
    """

    def __init__(self) -> None:
        self._middleware = PyGCSMiddleware()

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"


class AzureMiddleware:
    """
    Middleware to work with az:// URLs.

    It rewrites `az://<host>/...` to `https://<host>/...` and adds an
    `x-ms-version` header. A request for a container in `grants` is signed
    with an Azure credential from the environment, such as an `az login`
    session. On a host that is not an Azure blob endpoint, only a credential
    in environment variables is used. Every other request is sent anonymously.
    A URL that already carries a `sig` query parameter only has its scheme
    rewritten.

    `grants` maps an endpoint, written `<host>` or `<host>/<account>`, to the
    containers on it that get the credential.

    Every request goes over `https`. A plain `http` endpoint, such as the
    Azurite emulator, is not supported.

    This middleware must be placed *after* `AuthenticationMiddleware`; `Client`
    raises `ValueError` otherwise.

    Raises:
        ValueError: if an endpoint or a container name is not valid, or if two
            keys name the same endpoint.

    Examples
    --------
    ```python
    >>> from rattler.networking import AuthenticationMiddleware, Client
    >>> middleware = AzureMiddleware({"myaccount.blob.core.windows.net": ["private"]})
    >>> middleware
    AzureMiddleware()
    >>> Client([AuthenticationMiddleware(), middleware])
    Client()
    >>> AzureMiddleware({"myaccount.blob.core.windows.net": ["Private"]}) # doctest: +IGNORE_EXCEPTION_DETAIL
    Traceback (most recent call last):
    ValueError: `Private` is not a valid Azure blob container name
    >>>
    ```
    """

    def __init__(self, grants: dict[str, list[str]] | None = None) -> None:
        self._middleware = PyAzureMiddleware(grants)

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"


class S3Config:
    """
    Middleware to work with s3:// URLs

    Examples
    --------
    ```python
    >>> from rattler.networking import S3Middleware
    >>> config = S3Config("http://localhost:9000", "eu-central-1", "path")
    >>> config
    S3Config(http://localhost:9000, eu-central-1, path)
    >>> middleware = S3Middleware({"my-bucket": config})
    >>> middleware
    S3Middleware()
    >>> S3Config()
    S3Config(aws sdk)
    >>>
    ```
    """

    def __init__(
        self,
        endpoint_url: str | None = None,
        region: str | None = None,
        addressing_style: Literal["path", "virtual-host"] = "virtual-host",
    ) -> None:
        if (endpoint_url is None) != (region is None):
            raise ValueError("Invalid arguments for S3Config")
        self._config = PyS3Config(endpoint_url, region, addressing_style)
        self._endpoint_url = endpoint_url
        self._region = region
        self._addressing_style = addressing_style

    def __repr__(self) -> str:
        inner = (
            f"{self._endpoint_url}, {self._region}, {self._addressing_style}"
            if self._endpoint_url is not None
            else "aws sdk"
        )
        return f"{type(self).__name__}({inner})"


class S3Middleware:
    """
    Middleware to work with s3:// URLs

    Examples
    --------
    ```python
    >>> from rattler.networking import Client
    >>> middleware = S3Middleware()
    >>> middleware
    S3Middleware()
    >>> Client([middleware])
    Client()
    >>>
    ```
    """

    def __init__(self, config: dict[str, S3Config] | None = None) -> None:
        if config is None:
            config = {}
        self._middleware = PyS3Middleware({k: v._config for k, v in config.items()})

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"


class AddHeadersMiddleware:
    """
    Middleware that adds headers to requests based on a callback function.

    The callback receives the host and path of the request URL and should return
    a dictionary of headers to add, or None to add no headers.

    Examples
    --------
    ```python
    >>> from rattler.networking import Client, AddHeadersMiddleware
    >>> def my_callback(host: str, path: str) -> dict[str, str] | None:
    ...     if host == "private.example.com":
    ...         return {"Authorization": "Bearer my-token"}
    ...     return None
    >>> middleware = AddHeadersMiddleware(my_callback)
    >>> middleware
    AddHeadersMiddleware()
    >>> Client([middleware])
    Client()
    >>>
    ```
    """

    def __init__(self, callback: Callable[[str, str], dict[str, str] | None]) -> None:
        """
        Create a new AddHeadersMiddleware instance.

        Args:
            callback: A callable that takes (host, path) and returns a dictionary
                of headers to add to the request, or None to add no headers.
                The host is the hostname of the request URL (e.g., "conda.anaconda.org").
                The path is the path component of the URL (e.g., "/conda-forge/linux-64/repodata.json").
        """
        self._middleware = PyAddHeadersMiddleware(callback)

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"
