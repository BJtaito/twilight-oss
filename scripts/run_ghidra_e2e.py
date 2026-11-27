from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from twilight.decompilation import run_ghidra_decompilation
from twilight.ghidra_e2e import (
    build_ghidra_e2e_suite_record,
    built_in_ghidra_e2e_cases,
    load_ghidra_e2e_record,
    sha256_regular_file,
    sha256_utf8_source_file,
    validate_ghidra_e2e_result,
    verify_ghidra_e2e_suite_record,
    write_ghidra_e2e_record,
)
from twilight.reverse_workspace import build_reverse_workspace
from twilight.runtime_overlay import build_runtime_overlay_replay_record


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run or verify TWILIGHT's bounded Ghidra Headless compatibility gate. "
            "The compiled safe fixtures are imported statically and never executed."
        )
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="analyze all built-in safe crackme fixtures")
    run.add_argument("--ghidra", type=Path, required=True)
    run.add_argument("--fixture-dir", type=Path, required=True)
    run.add_argument("--workspace", type=Path, required=True)
    run.add_argument("--report", type=Path, required=True)
    run.add_argument("--elf-compiler", required=True)
    run.add_argument("--pe-compiler", required=True)
    run.add_argument("--ghidra-release", required=True)
    run.add_argument("--ghidra-archive-sha256", required=True)
    run.add_argument("--expected-version-prefix", required=True)
    run.add_argument("--overwrite", action="store_true")
    run.add_argument("--json", action="store_true", dest="as_json")

    verify = commands.add_parser(
        "verify",
        help="verify a saved E2E record without launching Ghidra or a target",
    )
    verify.add_argument("report", type=Path)
    verify.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify":
        return _verify(args)
    return _run(args)


def _run(args: argparse.Namespace) -> int:
    fixture_root = args.fixture_dir.resolve()
    executable = args.ghidra.resolve()
    case_records: list[dict[str, object]] = []
    for case in built_in_ghidra_e2e_cases():
        source = fixture_root / case.source_name
        target = fixture_root / case.binary_name
        if sha256_utf8_source_file(source) != case.source_sha256:
            raise ValueError(f"fixture source digest mismatch: {case.source_name}")
        target_sha256 = sha256_regular_file(target)
        result = run_ghidra_decompilation(
            target,
            args.workspace,
            max_functions=512,
            function_timeout_seconds=30,
            analysis_timeout_seconds=900,
            executable=str(executable),
        )
        result_document = result.to_dict()
        runtime_overlay_replay = (
            _build_pe_runtime_overlay_replay(result_document, target_sha256)
            if case.platform == "windows-pe-x86-64"
            else None
        )
        case_records.append(
            validate_ghidra_e2e_result(
                case.case_id,
                result_document,
                target_sha256=target_sha256,
                compiler=(
                    args.elf_compiler
                    if case.compiler_key == "elf"
                    else args.pe_compiler
                ),
                ghidra_release=args.ghidra_release,
                ghidra_archive_sha256=args.ghidra_archive_sha256,
                expected_version_prefix=args.expected_version_prefix,
                runtime_overlay_replay=runtime_overlay_replay,
            )
        )

    suite = build_ghidra_e2e_suite_record(
        case_records,
        ghidra_release=args.ghidra_release,
        ghidra_archive_sha256=args.ghidra_archive_sha256,
    )
    write_ghidra_e2e_record(args.report, suite, overwrite=args.overwrite)
    _print_document(suite, as_json=args.as_json)
    return 0 if suite.get("status") == "passed" else 2


def _verify(args: argparse.Namespace) -> int:
    document = load_ghidra_e2e_record(args.report)
    verification = verify_ghidra_e2e_suite_record(document)
    _print_document(verification, as_json=args.as_json)
    return 0 if verification.get("healthy") else 2


def _print_document(document: dict[str, object], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
        return
    print("TWILIGHT Ghidra E2E")
    print(f"Status: {document.get('status', 'unknown')}")
    if "ghidra_release" in document:
        print(f"Ghidra: {document.get('ghidra_release')}")
    if "passed_case_count" in document:
        print(
            f"Cases: {document.get('passed_case_count', 0)}/"
            f"{document.get('case_count', 0)}"
        )
    print(f"Digest: {document.get('record_digest', '-')}")
    for issue in document.get("issues", []):
        print(f"Issue: {issue}", file=sys.stderr)


def _build_pe_runtime_overlay_replay(
    result: dict[str, object],
    target_sha256: str,
) -> dict[str, object]:
    """Replay deterministic VM Agent addresses against a real static PE export."""

    image_base = int(result.get("image_base") or 0)
    functions = [
        item
        for item in result.get("functions", [])
        if isinstance(item, dict) and item.get("name") in {"main", "check"}
    ]
    if image_base <= 0 or len(functions) != 2:
        raise ValueError("PE Runtime Overlay replay requires main/check and image base")
    runtime_base = 0x00007FF600000000
    maximum_rva = max(int(item.get("end") or 0) - image_base for item in functions)
    module_size = max(0x10000, maximum_rva + 0x1000)
    events: list[dict[str, object]] = [
        {
            "timestamp": "replay-0000",
            "sequence": 0,
            "category": "module",
            "action": "module_loaded",
            "source": "vm-agent-etw",
            "module_base": runtime_base,
            "module_size": module_size,
            "module_sha256": target_sha256,
            "fields": {},
        }
    ]
    for sequence, function in enumerate(
        sorted(functions, key=lambda item: int(item.get("address") or 0)),
        start=1,
    ):
        static_address = int(function.get("address") or 0)
        events.append(
            {
                "timestamp": f"replay-{sequence:04d}",
                "sequence": sequence,
                "category": "trace",
                "action": "function_entered",
                "source": "vm-agent-etw",
                "instruction_pointer": runtime_base + (static_address - image_base),
                "module_base": runtime_base,
                "module_size": module_size,
                "module_sha256": target_sha256,
                "fields": {},
            }
        )
    primary: dict[str, object] = {
        "target_sha256": target_sha256,
        "disassembly": {"image_base": image_base, "instructions": []},
        "decompilation": result,
        "dynamic_analysis": {
            "backend": "vm-agent-etw",
            "capture_mode": "replay",
            "status": "completed",
            "target_sha256": target_sha256,
            "events": events,
        },
    }
    workspace = build_reverse_workspace(primary)
    return build_runtime_overlay_replay_record(primary, workspace)


if __name__ == "__main__":
    raise SystemExit(main())
