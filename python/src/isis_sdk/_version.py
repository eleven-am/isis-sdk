"""The installed version of isis-sdk, as ``pyproject.toml`` declares it."""

from importlib.metadata import version

__version__ = version("isis-sdk")
