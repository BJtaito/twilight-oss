"""Plugin discovery and safe external-tool execution for TWILIGHT."""

from twilight.plugins.manifest import (
    ExecutorConfiguration,
    OutputFormat,
    PluginCategory,
    PluginManifest,
    PluginManifestError,
    PluginPermissions,
    PluginRisk,
    PluginRuntime,
)
from twilight.plugins.executors import (
    ExecutionPlan,
    ExecutorError,
    RuntimeAvailability,
    RuntimeExecutorManager,
)
from twilight.plugins.registry import PluginRegistry, default_plugin_roots
from twilight.plugins.runner import PluginRunResult, PluginRunner, RunStatus

__all__ = [
    "ExecutionPlan",
    "ExecutorConfiguration",
    "ExecutorError",
    "OutputFormat",
    "PluginCategory",
    "PluginManifest",
    "PluginManifestError",
    "PluginPermissions",
    "PluginRegistry",
    "PluginRisk",
    "PluginRunResult",
    "PluginRunner",
    "PluginRuntime",
    "RuntimeAvailability",
    "RuntimeExecutorManager",
    "RunStatus",
    "default_plugin_roots",
]
