"""Adapter registry: built-in adapters plus explicitly enabled plugins."""

from __future__ import annotations

from importlib import metadata
from pathlib import PurePath

from abyssinject.contracts.source import ADAPTER_API_VERSION, Language
from abyssinject.core.errors import ConfigError
from abyssinject.whitebox.adapters.base import LanguageAdapter
from abyssinject.whitebox.adapters.builtin import BUILTIN_ADAPTERS

ENTRY_POINT_GROUP = "abyssinject.language_adapters"


class AdapterRegistry:
    def __init__(self, adapters: list[LanguageAdapter]) -> None:
        self.adapters: dict[str, LanguageAdapter] = {}
        self.origins: dict[str, str] = {}
        self.by_extension: dict[str, LanguageAdapter] = {}
        for adapter in adapters:
            self.add(adapter, "builtin")

    def add(self, adapter: LanguageAdapter, origin: str) -> None:
        if adapter.name in self.adapters:
            raise ConfigError(f"language adapter {adapter.name!r} is registered twice")
        self.adapters[adapter.name] = adapter
        self.origins[adapter.name] = origin
        for ext in adapter.extensions:
            self.by_extension[ext.lower()] = adapter  # later registrations win

    @classmethod
    def load(cls, enabled_plugins: tuple[str, ...] = ()) -> AdapterRegistry:
        registry = cls([adapter() for adapter in BUILTIN_ADAPTERS])
        if not enabled_plugins:
            return registry
        available = {ep.name: ep for ep in metadata.entry_points(group=ENTRY_POINT_GROUP)}
        for name in enabled_plugins:
            entry = available.get(name)
            if entry is None:
                raise ConfigError(
                    f"enabled language adapter plugin {name!r} is not installed",
                    details={"available": sorted(available)},
                )
            adapter_cls = entry.load()
            if not (isinstance(adapter_cls, type) and issubclass(adapter_cls, LanguageAdapter)):
                raise ConfigError(f"plugin {name!r} does not provide a LanguageAdapter subclass")
            if adapter_cls.api_version != ADAPTER_API_VERSION:
                raise ConfigError(
                    f"plugin {name!r} targets adapter API {adapter_cls.api_version}, "
                    f"this build supports {ADAPTER_API_VERSION}"
                )
            if not isinstance(getattr(adapter_cls, "language", None), Language):
                raise ConfigError(f"plugin {name!r} must declare a supported Language")
            registry.add(adapter_cls(), f"plugin:{entry.value}")
        return registry

    def for_path(self, path: str) -> LanguageAdapter | None:
        return self.by_extension.get(PurePath(path).suffix.lower())

    def describe(self) -> list[dict[str, object]]:
        return [{**a.describe(), "origin": self.origins[a.name]} for a in self.adapters.values()]
