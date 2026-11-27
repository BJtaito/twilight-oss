from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from twilight.plugin_paths import default_plugin_roots
from twilight.plugins.manifest import PluginManifest, PluginManifestError


class PluginRegistry:
    def __init__(self, plugins: Iterable[PluginManifest] = ()) -> None:
        self._plugins: dict[str, PluginManifest] = {}
        for plugin in plugins:
            self.add(plugin)

    @classmethod
    def discover(cls, roots: Iterable[str | Path] | None = None) -> "PluginRegistry":
        registry = cls()
        for root_value in roots if roots is not None else default_plugin_roots():
            root = Path(root_value).expanduser().resolve()
            if not root.exists():
                continue
            if not root.is_dir():
                raise PluginManifestError(f"plugin root is not a directory: {root}")
            for manifest_path in sorted(root.rglob("plugin.json")):
                registry.add(PluginManifest.load(manifest_path))
        return registry

    def add(self, plugin: PluginManifest) -> None:
        existing = self._plugins.get(plugin.id)
        if existing is not None:
            existing_source = existing.source_path or "memory"
            new_source = plugin.source_path or "memory"
            raise PluginManifestError(
                f"duplicate plugin id {plugin.id!r}: {existing_source} and {new_source}"
            )
        self._plugins[plugin.id] = plugin

    def get(self, plugin_id: str) -> PluginManifest:
        try:
            return self._plugins[plugin_id]
        except KeyError as exc:
            raise KeyError(f"plugin not found: {plugin_id}") from exc

    def list(self) -> list[PluginManifest]:
        return [self._plugins[key] for key in sorted(self._plugins)]

    def __len__(self) -> int:
        return len(self._plugins)
