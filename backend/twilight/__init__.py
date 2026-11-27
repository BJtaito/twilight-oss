"""TWILIGHT security analysis workbench."""

__all__ = ["analyze_file"]
__version__ = "0.2.0b55"


def __getattr__(name: str):
    if name == "analyze_file":
        from twilight.triage import analyze_file

        return analyze_file
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
