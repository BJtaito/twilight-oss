from __future__ import annotations

import argparse
import json
import os
import sys
import zipfile
from dataclasses import replace
from pathlib import Path

from twilight import __version__
from twilight.analysis_policy import (
    AnalysisPolicy,
    AnalysisPolicyError,
    builtin_policies,
    load_policy,
    policy_from_options,
    request_options,
    snapshot_for_request,
    write_policy,
)
from twilight.application import AnalysisRequest, execute_analysis
from twilight.authenticode import (
    AuthenticodeVerificationError,
    online_authenticode_policy,
    verify_authenticode,
    write_authenticode_verification_json,
)
from twilight.plugins import (
    PluginManifestError,
    PluginRegistry,
    PluginRunner,
    RunStatus,
    default_plugin_roots,
)
from twilight.pipeline import IntegratedAnalysisResult
from twilight.network_report import write_investigation_json, write_investigation_report
from twilight.investigation_case import add_analysis_to_case, case_summary
from twilight.investigation_case import load_case
from twilight.case_report import (
    build_case_handoff_document,
    write_case_handoff_json,
    write_case_handoff_report,
)
from twilight.case_integrity import (
    build_case_integrity,
    write_case_integrity_json,
)
from twilight.diagnostics import diagnostic_report
from twilight.history import HistoryStore
from twilight.recovery import (
    build_failure_record,
    build_recovery_report,
    write_recovery_json,
)
from twilight.workspace_retention import (
    RetentionPolicy,
    WorkspaceRetentionError,
    apply_retention_plan,
    build_retention_plan,
    load_retention_plan,
    write_retention_json,
)
from twilight.workspace import WorkspaceLayout
from twilight.workspace_database import (
    DEFAULT_MAX_RECORDS,
    WorkspaceDatabase,
    WorkspaceDatabaseError,
)
from twilight.fuzzing import (
    DEFAULT_MAX_CORPUS_ENTRIES,
    DEFAULT_MAX_CRASH_RECORDS,
    DEFAULT_MAX_INPUT_BYTES,
    MAX_REPORT_BYTES,
    FuzzingError,
    FuzzingWorkspace,
    write_fuzz_verification_json,
)
from twilight.crash_triage import (
    MAX_TRIAGE_REPORT_BYTES,
    CrashTriageError,
    crash_record_fields,
    read_report_snapshot,
    triage_report_files,
)
from twilight.policy_input_tests import run_policy_input_tests
from twilight.document_input_tests import (
    DOCUMENT_INPUT_EXAMPLES,
    DOCUMENT_INPUT_FORMATS,
    DocumentInputError,
    run_document_input_tests,
)
from twilight.input_test_result import InputTestResult
from twilight.casr_report import CasrReportError, load_casr_report
from twilight.binary_fuzz import (
    ARCHITECTURES as EXE_FUZZ_ARCHITECTURES,
    CALL_CONVENTIONS as EXE_FUZZ_CALL_CONVENTIONS,
    ENGINES as EXE_FUZZ_ENGINES,
    EXPORT_INPUTS as EXE_FUZZ_EXPORT_INPUTS,
    ExeFuzzError,
    ExeFuzzSpec,
    find_input_candidates,
    generate_exe_fuzz_plan,
    parse_rva,
    write_exe_fuzz_plan,
)
from twilight.fuzz_dictionary import FuzzDictionaryError, compose_dictionary, preset_names
from twilight.web.access_compare import AccessCompareError, compare_har_accounts, compare_json_shapes
from twilight.web.leak_report import LeakReportError, load_leak_report
from twilight.web.api_changes import ApiChangeError, load_api_changes
from twilight.web.asset_inventory import AssetInventoryError, load_asset_inventory
from twilight.web.recon_import import ReconImportError, convert_recon_files, write_recon_inventory
from twilight.web.js_analysis import JsAnalysisError, analyze_js_sources, har_scope_report, load_js_sources
from twilight.web.scope import BountyScope, ScopeError
from twilight.harness_gen import (
    ENGINES as HARNESS_ENGINES,
    INPUT_ADAPTERS as HARNESS_INPUT_ADAPTERS,
    HarnessError,
    HarnessSpec,
    build_instructions,
    generate_harness,
    parse_fdp_fields,
    write_harness_files,
)
from twilight.binary_layout import BinaryLayoutError, inspect_binary_layout
from twilight.local_file import LocalFileError
from twilight.pe_check import check_pe_file, format_pe_value
from twilight.pe_input_tests import run_pe_input_tests
from twilight.yara_scan import (
    YaraFolderResult, YaraScanError, scan_yara_file, scan_yara_folder, yara_result_document,
)
from twilight.evidence_schema import (
    inspect_evidence_file,
    write_compatibility_json,
)
from twilight.package_lifecycle import (
    PackageLifecycleError,
    discover_package_root,
    inspect_package,
    install_verified_package,
    stage_package_archive,
    write_package_health_json,
)
from twilight.source_build import (
    SourceBuildError,
    build_source_archive,
    inspect_source_build_lock,
    verify_source_archive,
    write_source_build_json,
)
from twilight.updates import (
    UpdateError,
    check_for_updates,
    stage_latest_update,
    write_update_json,
)
from twilight.tooling import InstallStatus, ToolInstaller, ToolManagerError, ToolStore
from twilight.ctf_model import LocalCtfModelClient, LocalModelError, LocalModelProfile
from twilight.ctf_solver import (
    MAX_SOLVER_TIMEOUT_SECONDS,
    execute_solver_draft,
    load_solver_draft,
    run_solver_subprocess,
)
from twilight.ctf_regression import (
    load_regression_record,
    regression_suite_document,
    run_regression_suite,
    verify_regression_record,
    write_regression_record,
)
from twilight.ctf_attempt import load_agent_attempt, verify_agent_attempt


def _add_package_trust_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--verify-package-signatures",
        action="store_true",
        help=(
            "verify release-policy files with Authenticode and current revocation; "
            "requires separate fresh trust and network approvals"
        ),
    )
    parser.add_argument(
        "--approve-package-trust",
        action="store_true",
        help=(
            "approve this command's package signature trust checks; "
            "the approval is never stored"
        ),
    )
    parser.add_argument(
        "--approve-package-revocation-network",
        action="store_true",
        help=(
            "approve this command's current-revocation network request; "
            "the approval is separate and never stored"
        ),
    )
    parser.add_argument(
        "--expected-trust-policy-sha256",
        help=(
            "independently obtained canonical package trust-policy SHA-256 "
            "required by release policy"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="twilight", description="TWILIGHT security workbench")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    doctor = subparsers.add_parser(
        "doctor", help="check optional analysis tools including Ghidra Headless"
    )
    doctor.add_argument("--json", action="store_true", dest="as_json")

    analyze = subparsers.add_parser("analyze", help="run file or URL Quick Triage")
    analyze.add_argument("target", help="existing file path or HTTP(S) URL")
    analyze.add_argument(
        "--policy",
        help="built-in policy name or local Analysis Policy JSON; approvals are never restored",
    )
    analyze.add_argument("--json", action="store_true", dest="as_json")
    analyze.add_argument(
        "--html-report", type=Path,
        help="write a self-contained HTML investigation report",
    )
    analyze.add_argument(
        "--json-report", type=Path,
        help="write a portable JSON investigation evidence document",
    )
    analyze.add_argument("--case", type=Path, help="add integrated evidence to a case JSON file")
    analyze.add_argument("--case-name", help="name used when creating a new case")
    analyze.add_argument("--require-native", action="store_true")
    analyze.add_argument(
        "--verify-authenticode-offline",
        action="store_true",
        help="verify an embedded PE Authenticode signature with cache-only Windows trust",
    )
    analyze.add_argument(
        "--approve-authenticode-trust",
        action="store_true",
        help="fresh approval to consult local Windows trust stores for this file",
    )
    analyze.add_argument(
        "--check-authenticode-revocation-online",
        action="store_true",
        help="allow current Windows signer-chain revocation checking for this PE",
    )
    analyze.add_argument(
        "--approve-authenticode-network",
        action="store_true",
        help="fresh approval for Windows-selected OCSP/CRL network retrieval",
    )
    analyze.add_argument(
        "--decompile",
        action="store_true",
        help="run installed Ghidra Headless and attach real function pseudocode",
    )
    analyze.add_argument(
        "--ghidra-max-functions",
        type=int,
        default=2500,
        help="maximum functions exported by Ghidra (default: 2500)",
    )
    analyze.add_argument(
        "--dynamic-sandbox",
        action="store_true",
        help="observe a PE EXE or DLL in a disposable Windows Sandbox session",
    )
    analyze.add_argument(
        "--dynamic-vm-agent",
        action="store_true",
        help="collect bounded ETW File/Thread/Handle events through an isolated VM Agent",
    )
    analyze.add_argument(
        "--vm-agent-profile",
        type=Path,
        help="strict VM Agent profile JSON with measured adapter, snapshot, and Agent hashes",
    )
    analyze.add_argument(
        "--approve-dynamic-execution",
        action="store_true",
        help="explicitly approve executing the selected file in the chosen isolated backend",
    )
    analyze.add_argument(
        "--dynamic-anti-debug",
        action="store_true",
        help="request bounded guest Anti-Debug observations through the VM Agent",
    )
    analyze.add_argument(
        "--approve-dynamic-anti-debug",
        action="store_true",
        help="fresh approval for the guest Anti-Debug observer, which can perturb target behavior",
    )
    analyze.add_argument(
        "--dynamic-network",
        action="store_true",
        help="allow networking inside the dynamic Sandbox session (disabled by default)",
    )
    analyze.add_argument(
        "--dynamic-duration",
        type=int,
        default=30,
        help="dynamic observation duration in seconds, 5-300 (default: 30)",
    )
    analyze.add_argument(
        "--dynamic-sysmon",
        action="store_true",
        help="collect fine-grained Sysmon events inside the disposable Sandbox",
    )
    analyze.add_argument(
        "--accept-sysmon-eula",
        action="store_true",
        help="confirm the Microsoft Sysinternals Sysmon EULA for this collector run",
    )
    analyze.add_argument(
        "--sysmon-executable",
        type=Path,
        help="standalone Sysmon executable; otherwise PATH and known locations are searched",
    )
    analyze.add_argument(
        "--approve-network",
        action="store_true",
        help="approve the bounded HTTP request used for URL Quick Triage",
    )
    analyze.add_argument(
        "--allow-private-target",
        action="store_true",
        help="allow a private/local web target that you own or are authorized to test",
    )
    analyze.add_argument("--max-redirects", type=int, default=3)
    analyze.add_argument("--scope", type=Path, dest="scope_file", help="bug bounty scope file; requests outside it are refused")
    analyze.add_argument(
        "--map-site",
        action="store_true",
        help="crawl same-origin GET links into the Web Surface Map",
    )
    analyze.add_argument("--crawl-max-pages", type=int, default=25)
    analyze.add_argument("--crawl-max-depth", type=int, default=2)
    analyze.add_argument(
        "--with-recommended",
        action="store_true",
        help="run registered plugins recommended by Quick Triage",
    )
    analyze.add_argument(
        "--with-plugin",
        action="append",
        default=[],
        metavar="PLUGIN_ID",
        help="run one selected plugin; may be specified more than once",
    )
    analyze.add_argument("--workspace", type=Path, default=Path("workspaces"))
    analyze.add_argument(
        "--plugin-root",
        action="append",
        type=Path,
        help="plugin directory to scan; may be specified more than once",
    )
    analyze.add_argument(
        "--tool-root",
        type=Path,
        help="versioned tool installation root",
    )
    analyze.add_argument(
        "--approve-risk",
        action="store_true",
        help="approve active or otherwise risky selected plugins",
    )
    analyze.add_argument(
        "--approve-isolated-execution",
        action="store_true",
        help="fresh approval to run selected WSL2, Docker, or VM plugins",
    )

    authenticode = subparsers.add_parser(
        "authenticode",
        help="perform approved offline Windows Authenticode trust verification",
    )
    authenticode_commands = authenticode.add_subparsers(
        dest="authenticode_command",
        required=True,
    )
    authenticode_verify = authenticode_commands.add_parser(
        "verify",
        help="verify an embedded signature without executing the target or using the network",
    )
    authenticode_verify.add_argument("target", type=Path)
    authenticode_verify.add_argument(
        "--approve-offline-trust",
        action="store_true",
        help="approve this one point-in-time query of local Windows trust stores",
    )
    authenticode_verify.add_argument(
        "--check-revocation-online",
        action="store_true",
        help=(
            "allow Windows to retrieve current signer-chain revocation state; "
            "requires separate network approval"
        ),
    )
    authenticode_verify.add_argument(
        "--approve-revocation-network",
        action="store_true",
        help=(
            "approve this command's Windows-selected OCSP/CRL network retrieval; "
            "the approval is never stored"
        ),
    )
    authenticode_verify.add_argument(
        "--json-report",
        type=Path,
        help="write a bounded Authenticode verification Evidence JSON",
    )
    authenticode_verify.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
    )

    case_report = subparsers.add_parser(
        "case-report",
        help="export a multi-analysis case handoff as standalone HTML or portable JSON",
    )
    case_report.add_argument("case_file", type=Path, help="existing TWILIGHT case JSON")
    case_report.add_argument(
        "--html-report",
        type=Path,
        help="write a self-contained HTML case handoff",
    )
    case_report.add_argument(
        "--json-report",
        type=Path,
        help="write a portable JSON case handoff with stored evidence and computed views",
    )
    case_report.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the portable case handoff document",
    )

    case_verify = subparsers.add_parser(
        "case-verify",
        help="recheck case target and plugin artifact hashes without executing files",
    )
    case_verify.add_argument("case_file", type=Path, help="existing TWILIGHT case JSON")
    case_verify.add_argument(
        "--json-report",
        type=Path,
        help="write a portable Case Integrity JSON report",
    )
    case_verify.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the Case Integrity document",
    )

    recovery_report = subparsers.add_parser(
        "recovery-report",
        help="summarize failed and cancelled runs without retrying or changing approvals",
    )
    recovery_report.add_argument(
        "workspace",
        type=Path,
        help="existing or expected TWILIGHT workspace root",
    )
    recovery_report.add_argument(
        "--json-report",
        type=Path,
        help="write a redacted portable Recovery JSON report",
    )
    recovery_report.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the redacted Recovery document",
    )
    recovery_report.add_argument(
        "--limit",
        type=int,
        default=100,
        help="maximum failed or cancelled entries to include (default: 100)",
    )

    workspace_index = subparsers.add_parser(
        "workspace-index",
        help="inspect or rebuild the derived SQLite workspace catalog",
    )
    workspace_index_commands = workspace_index.add_subparsers(
        dest="workspace_index_command",
        required=True,
    )
    workspace_index_status = workspace_index_commands.add_parser(
        "status",
        help="check the SQLite catalog without changing workspace evidence",
    )
    workspace_index_status.add_argument("workspace", type=Path)
    workspace_index_status.add_argument(
        "--verify-sources",
        action="store_true",
        help="rehash every indexed source and report changed or missing records",
    )
    workspace_index_status.add_argument("--json", action="store_true", dest="as_json")
    workspace_index_rebuild = workspace_index_commands.add_parser(
        "rebuild",
        help="atomically rebuild the derived catalog from authoritative artifacts",
    )
    workspace_index_rebuild.add_argument("workspace", type=Path)
    workspace_index_rebuild.add_argument(
        "--max-records",
        type=int,
        default=DEFAULT_MAX_RECORDS,
        help=f"bounded record limit (default: {DEFAULT_MAX_RECORDS})",
    )
    workspace_index_rebuild.add_argument(
        "--replace-invalid-index",
        action="store_true",
        help="replace an invalid reserved workspace.sqlite3 after explicit review",
    )
    workspace_index_rebuild.add_argument("--json", action="store_true", dest="as_json")
    workspace_index_list = workspace_index_commands.add_parser(
        "list",
        help="query catalog metadata without reading full Evidence JSON files",
    )
    workspace_index_list.add_argument("workspace", type=Path)
    workspace_index_list.add_argument(
        "--kind",
        action="append",
        choices=(
            "history",
            "run",
            "dynamic",
            "fuzz-job",
            "fuzz-corpus",
            "fuzz-crash",
            "case",
            "report",
            "export",
        ),
        help="include one record kind; may be specified more than once",
    )
    workspace_index_list.add_argument("--limit", type=int, default=100)
    workspace_index_list.add_argument("--json", action="store_true", dest="as_json")

    yara = subparsers.add_parser("yara", help="check a local file or folder against YARA rules")
    yara.add_argument("target", type=Path)
    yara.add_argument("--rules", type=Path, required=True)
    yara.add_argument("--folder", action="store_true", help="check the selected folder's files")
    yara.add_argument("--recursive", action="store_true", help="include subfolders (requires --folder)")
    yara.add_argument("--json", action="store_true", dest="as_json")

    pe_check = subparsers.add_parser("pe-check", help="compare two readers' interpretations of a local PE file")
    layout = subparsers.add_parser("binary-layout", help="read the structure of a local ELF or Mach-O file")
    layout.add_argument("target", type=Path)
    layout.add_argument("--json", action="store_true", dest="as_json")
    pe_check.add_argument("target", type=Path)
    pe_check.add_argument("--json", action="store_true", dest="as_json")

    web = subparsers.add_parser("web", help="offline web review helpers for bug bounty work (no requests)")
    web_commands = web.add_subparsers(dest="web_command", required=True)
    js_scan = web_commands.add_parser(
        "js-scan", help="list API paths, credential-like strings and source maps in .js or .har files",
    )
    js_scan.add_argument("inputs", metavar="FILE", nargs="+", type=Path)
    js_scan.add_argument("--scope", type=Path, dest="scope_file", help="mark endpoints inside or outside this scope")
    js_scan.add_argument("--json", action="store_true", dest="as_json")
    access = web_commands.add_parser(
        "access-compare",
        help="compare two accounts' HAR files for IDOR / access-control test candidates (no requests)",
    )
    access.add_argument("account_a", type=Path, help="HAR recorded as account A")
    access.add_argument("account_b", type=Path, help="HAR recorded as account B")
    access.add_argument("--scope", type=Path, dest="scope_file", help="compare only in-scope requests")
    access.add_argument("--json", action="store_true", dest="as_json")
    json_diff = web_commands.add_parser(
        "json-diff",
        help="compare the JSON structure (paths and types, no values) of one A and one B response",
    )
    json_diff.add_argument("account_a", type=Path)
    json_diff.add_argument("account_b", type=Path)
    json_diff.add_argument("--origin", required=True, help="as shown by access-compare, e.g. https://app.example.com")
    json_diff.add_argument("--method", default="GET")
    json_diff.add_argument("--path", required=True, help="masked path as shown by access-compare")
    json_diff.add_argument("--a-entry", type=int, help="HAR entry number in A (default: first 2xx)")
    json_diff.add_argument("--b-entry", type=int, help="HAR entry number in B (default: first 2xx)")
    json_diff.add_argument("--all", action="store_true", dest="include_same", help="also list unchanged paths")
    json_diff.add_argument("--scope", type=Path, dest="scope_file")
    json_diff.add_argument("--json", action="store_true", dest="as_json")
    api_changes = web_commands.add_parser(
        "api-changes",
        help="read an oasdiff JSON changelog of two local spec versions (security changes first)",
    )
    api_changes.add_argument("changelog", type=Path)
    api_changes.add_argument("--json", action="store_true", dest="as_json")
    inventory = web_commands.add_parser(
        "asset-inventory", help="summarize an already de-identified local asset inventory",
    )
    inventory.add_argument("inventory", metavar="FILE", type=Path)
    inventory.add_argument("--json", action="store_true", dest="as_json")
    recon = web_commands.add_parser(
        "recon-import",
        help="convert saved subfinder/httpx/naabu or text output into a de-identified asset inventory",
    )
    recon.add_argument("recon_files", metavar="FILE", type=Path, nargs="+")
    recon.add_argument("--scope", type=Path, dest="scope_file", help="drop rows outside this scope")
    recon.add_argument("--output", type=Path, help="write the de-identified inventory here (never overwritten)")
    recon.add_argument("--json", action="store_true", dest="as_json")
    leak = web_commands.add_parser(
        "leak-report",
        help="read a gitleaks JSON report made on your submission copy (rule, file and line only)",
    )
    leak.add_argument("report", type=Path)
    leak.add_argument("--json", action="store_true", dest="as_json")
    scope_check = web_commands.add_parser(
        "scope-check", help="check URLs, or every request in a .har file, against a scope file",
    )
    scope_check.add_argument("--scope", type=Path, dest="scope_file", required=True)
    scope_check.add_argument("targets", metavar="URL_OR_HAR", nargs="+")
    scope_check.add_argument("--json", action="store_true", dest="as_json")

    fuzz = subparsers.add_parser(
        "fuzz",
        help="test Twilight's inputs or manage external fuzzing records",
    )
    fuzz_commands = fuzz.add_subparsers(dest="fuzz_command", required=True)
    casr = fuzz_commands.add_parser("casr-import", help="read an existing CASR JSON report")
    casr.add_argument("report", type=Path)
    casr.add_argument("--json", action="store_true", dest="as_json")
    harness = fuzz_commands.add_parser(
        "harness",
        help="write a libFuzzer/AFL++ harness and build commands as text (nothing is compiled or run)",
    )
    harness.add_argument("target_function", help="C function the harness calls with the fuzz input")
    harness.add_argument("--header", action="append", default=[], help="header declaring the target (repeatable)")
    harness.add_argument("--input-adapter", choices=HARNESS_INPUT_ADAPTERS, default="bytes")
    harness.add_argument("--language", choices=("c", "cpp"), default="c")
    harness.add_argument("--engine", choices=HARNESS_ENGINES, default="libfuzzer")
    harness.add_argument(
        "--sanitizer", action="append", dest="sanitizers",
        help="address, undefined, memory, thread or leak (repeatable; default: address and undefined)",
    )
    harness.add_argument("--fdp-field", action="append", default=[], help="kind:name for --input-adapter fdp")
    harness.add_argument("--output-dir", type=Path, help="write the harness and BUILD.txt here (never overwrites)")
    harness.add_argument("--json", action="store_true", dest="as_json")
    dictionary = fuzz_commands.add_parser(
        "dictionary",
        help="compose an AFL++/libFuzzer dictionary from bundled presets, local files and tokens",
    )
    dictionary.add_argument("--preset", action="append", default=[], help="bundled AFL++ format dictionary (repeatable)")
    dictionary.add_argument("--from-file", action="append", default=[], type=Path, help="extract printable strings")
    dictionary.add_argument("--token", action="append", default=[], help="literal token (repeatable)")
    dictionary.add_argument("--output", type=Path, help="write the dictionary here (never overwrites)")
    dictionary.add_argument("--list-presets", action="store_true")
    exe_candidates = fuzz_commands.add_parser(
        "exe-candidates",
        help="list functions in a Windows EXE/DLL that open or read files (static, nothing is run)",
    )
    exe_candidates.add_argument("target", type=Path)
    exe_candidates.add_argument("--limit", type=int, default=20)
    exe_candidates.add_argument("--json", action="store_true", dest="as_json")
    exe_plan = fuzz_commands.add_parser(
        "exe-plan",
        help="write WinAFL/Jackalope commands (and a DLL loader harness) as text; nothing is run",
    )
    exe_plan.add_argument("target_module", help="EXE or DLL file name, e.g. viewer.exe")
    exe_target = exe_plan.add_mutually_exclusive_group()
    exe_target.add_argument("--target-offset", help="RVA of the function to fuzz, e.g. 0x1270")
    exe_target.add_argument("--target-method", help="exported or symbol name of the function to fuzz")
    exe_plan.add_argument("--engine", choices=EXE_FUZZ_ENGINES, default="winafl")
    exe_plan.add_argument("--arch", choices=EXE_FUZZ_ARCHITECTURES, default="x64")
    exe_plan.add_argument("--nargs", type=int, default=1)
    exe_plan.add_argument("--call-convention", choices=EXE_FUZZ_CALL_CONVENTIONS)
    exe_plan.add_argument("--coverage-module", action="append", default=[], help="module to instrument (repeatable)")
    exe_plan.add_argument("--arg", action="append", dest="target_arguments", help="target argument; @@ is the input file (repeatable)")
    exe_plan.add_argument("--timeout-ms", type=int, default=10_000)
    exe_plan.add_argument("--iterations", type=int, default=5_000)
    exe_plan.add_argument("--dll", help="harness mode: DLL whose export parses the input")
    exe_plan.add_argument("--dll-export", help="harness mode: export to call")
    exe_plan.add_argument("--export-input", choices=EXE_FUZZ_EXPORT_INPUTS, default="path")
    exe_plan.add_argument("--output-dir", type=Path, help="write FUZZ_PLAN.txt (and harness.c) here; never overwrites")
    exe_plan.add_argument("--json", action="store_true", dest="as_json")
    fuzz_commands.add_parser(
        "self-test",
        help="run generated input checks on Twilight's own Analysis Policy parser",
    )
    fuzz_commands.add_parser(
        "pe-self-test",
        help="check Twilight's PE reader with built-in data-only header samples",
    )
    fuzz_sample_test = fuzz_commands.add_parser(
        "sample-test",
        help="check generated variants of a JSON, JSONL, CSV, or TSV sample",
    )
    fuzz_sample_test.add_argument("format", choices=DOCUMENT_INPUT_FORMATS)
    fuzz_sample_test.add_argument("sample", nargs="?", type=Path, help="local sample (default: built-in example)")
    fuzz_sample_test.add_argument("--example", choices=DOCUMENT_INPUT_EXAMPLES, default="default")
    fuzz_job_create = fuzz_commands.add_parser(
        "job-create",
        help="create a fuzzing job and snapshot its target without execution",
    )
    fuzz_job_create.add_argument("workspace", type=Path)
    fuzz_job_create.add_argument("target", type=Path)
    fuzz_job_create.add_argument("--engine", required=True)
    fuzz_job_create.add_argument("--harness-profile", required=True)
    fuzz_job_create.add_argument("--name")
    fuzz_job_create.add_argument(
        "--max-input-bytes",
        type=int,
        default=DEFAULT_MAX_INPUT_BYTES,
    )
    fuzz_job_create.add_argument(
        "--max-corpus-entries",
        type=int,
        default=DEFAULT_MAX_CORPUS_ENTRIES,
    )
    fuzz_job_create.add_argument(
        "--max-crash-records",
        type=int,
        default=DEFAULT_MAX_CRASH_RECORDS,
    )
    fuzz_job_create.add_argument("--timeout-ms", type=int, default=1_000)
    fuzz_job_create.add_argument("--json", action="store_true", dest="as_json")

    fuzz_job_list = fuzz_commands.add_parser(
        "job-list",
        help="list configured fuzzing jobs without running them",
    )
    fuzz_job_list.add_argument("workspace", type=Path)
    fuzz_job_list.add_argument("--limit", type=int, default=100)
    fuzz_job_list.add_argument("--json", action="store_true", dest="as_json")

    fuzz_job_transition = fuzz_commands.add_parser(
        "job-transition",
        help="record an external fuzzing lifecycle transition without starting a process",
    )
    fuzz_job_transition.add_argument("workspace", type=Path)
    fuzz_job_transition.add_argument("job_id")
    fuzz_job_transition.add_argument(
        "status",
        choices=("running", "paused", "completed", "failed", "cancelled"),
    )
    fuzz_job_transition.add_argument("--reason", required=True)
    fuzz_job_transition.add_argument("--json", action="store_true", dest="as_json")

    fuzz_corpus_add = fuzz_commands.add_parser(
        "corpus-add",
        help="copy and deduplicate one untrusted corpus input without execution",
    )
    fuzz_corpus_add.add_argument("workspace", type=Path)
    fuzz_corpus_add.add_argument("job_id")
    fuzz_corpus_add.add_argument("input", type=Path)
    fuzz_corpus_add.add_argument("--origin", default="seed")
    fuzz_corpus_add.add_argument("--json", action="store_true", dest="as_json")

    fuzz_corpus_list = fuzz_commands.add_parser(
        "corpus-list",
        help="list corpus metadata for one fuzzing job",
    )
    fuzz_corpus_list.add_argument("workspace", type=Path)
    fuzz_corpus_list.add_argument("job_id")
    fuzz_corpus_list.add_argument("--limit", type=int, default=500)
    fuzz_corpus_list.add_argument("--json", action="store_true", dest="as_json")

    fuzz_crash_record = fuzz_commands.add_parser(
        "crash-record",
        help="record externally reported crash input and facts without reproduction",
    )
    fuzz_crash_record.add_argument("workspace", type=Path)
    fuzz_crash_record.add_argument("job_id")
    fuzz_crash_record.add_argument("input", type=Path)
    fuzz_crash_record.add_argument("--crash-type", help="reported type; inferred from --report if omitted")
    fuzz_crash_record.add_argument("--signature", help="reported signature; inferred from --report if omitted")
    fuzz_crash_record.add_argument("--exit-code", type=int)
    fuzz_crash_record.add_argument("--fault-address", default="")
    fuzz_crash_record.add_argument("--stack-hash", default="")
    fuzz_crash_record.add_argument("--report", type=Path)
    fuzz_crash_record.add_argument("--json", action="store_true", dest="as_json")

    fuzz_report_triage = fuzz_commands.add_parser(
        "report-triage",
        help="classify and group existing local sanitizer or libFuzzer reports",
    )
    fuzz_report_triage.add_argument("reports", metavar="REPORT", nargs="+", type=Path)
    fuzz_report_triage.add_argument("--json", action="store_true", dest="as_json")

    fuzz_crash_list = fuzz_commands.add_parser(
        "crash-list",
        help="list externally reported Crash records for one fuzzing job",
    )
    fuzz_crash_list.add_argument("workspace", type=Path)
    fuzz_crash_list.add_argument("job_id")
    fuzz_crash_list.add_argument("--limit", type=int, default=500)
    fuzz_crash_list.add_argument("--json", action="store_true", dest="as_json")

    fuzz_verify = fuzz_commands.add_parser(
        "verify",
        help="rehash stored Job, Corpus, Crash, and engine-report files",
    )
    fuzz_verify.add_argument("workspace", type=Path)
    fuzz_verify.add_argument("job_id")
    fuzz_verify.add_argument("--json-report", type=Path)
    fuzz_verify.add_argument("--json", action="store_true", dest="as_json")

    retention = subparsers.add_parser(
        "workspace-retention",
        help="preview or explicitly apply bounded cleanup to one TWILIGHT workspace",
    )
    retention_commands = retention.add_subparsers(
        dest="retention_command", required=True
    )
    retention_plan = retention_commands.add_parser(
        "plan",
        help="build a read-only cleanup preview without deleting workspace data",
    )
    retention_plan.add_argument("workspace", type=Path)
    retention_plan.add_argument(
        "--temporary-hours",
        type=int,
        default=24,
        help="minimum age for incomplete temporary files (default: 24)",
    )
    retention_plan.add_argument(
        "--terminal-days",
        type=int,
        default=30,
        help="minimum age for failed/cancelled history (default: 30)",
    )
    retention_plan.add_argument(
        "--run-days",
        type=int,
        default=30,
        help="minimum age for plugin run directories (default: 30)",
    )
    retention_plan.add_argument(
        "--dynamic-days",
        type=int,
        default=30,
        help="minimum age for dynamic session directories (default: 30)",
    )
    retention_plan.add_argument(
        "--max-candidates",
        type=int,
        default=1000,
        help="bounded cleanup candidate limit (default: 1000)",
    )
    retention_plan.add_argument(
        "--json-report",
        type=Path,
        help="write the immutable cleanup preview as JSON",
    )
    retention_plan.add_argument("--json", action="store_true", dest="as_json")

    retention_apply = retention_commands.add_parser(
        "apply",
        help="remove unchanged candidates from a saved plan after fresh approval",
    )
    retention_apply.add_argument("workspace", type=Path)
    retention_apply.add_argument("plan_file", type=Path)
    retention_apply.add_argument(
        "--approve-cleanup",
        action="store_true",
        help="explicitly approve deletion of unchanged candidates in this plan",
    )
    retention_apply.add_argument(
        "--json-report",
        type=Path,
        help="write the cleanup result audit document as JSON",
    )
    retention_apply.add_argument("--json", action="store_true", dest="as_json")

    schema_check = subparsers.add_parser(
        "schema-check",
        help="check a TWILIGHT Evidence JSON contract without migrating or rewriting it",
    )
    schema_check.add_argument(
        "evidence_file",
        type=Path,
        help="existing TWILIGHT Evidence, history, case, or report JSON",
    )
    schema_check.add_argument(
        "--json-report",
        type=Path,
        help="write a portable Evidence Compatibility JSON report",
    )
    schema_check.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the Evidence Compatibility document",
    )

    package_verify = subparsers.add_parser(
        "package-verify",
        help="verify a Windows package inventory without executing or changing it",
    )
    package_verify.add_argument(
        "package_root",
        type=Path,
        nargs="?",
        help="package directory; defaults to the detected running package",
    )
    package_verify.add_argument(
        "--json-report",
        type=Path,
        help="write a portable Package Health JSON report",
    )
    package_verify.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the Package Health document",
    )
    _add_package_trust_arguments(package_verify)

    package_stage = subparsers.add_parser(
        "package-stage",
        help="safely extract and verify a local Windows package ZIP without executing it",
    )
    package_stage.add_argument("archive", type=Path, help="local package ZIP")
    package_stage.add_argument(
        "destination",
        type=Path,
        help="new empty destination path for the verified stage",
    )
    package_stage.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the staged Package Health document",
    )
    _add_package_trust_arguments(package_stage)

    package_install = subparsers.add_parser(
        "package-install",
        help="install or update from an already extracted and verified package",
    )
    package_install.add_argument("source_root", type=Path, help="extracted package root")
    package_install.add_argument("install_root", type=Path, help="per-user installation path")
    package_install.add_argument(
        "--allow-same-version",
        action="store_true",
        help="allow an intentional same-version replacement",
    )
    package_install.add_argument(
        "--allow-downgrade",
        action="store_true",
        help="allow an intentional version downgrade",
    )
    package_install.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="print the installation result document",
    )
    _add_package_trust_arguments(package_install)

    update = subparsers.add_parser(
        "update",
        help="explicitly check or verified-stage a newer fixed-repository release",
    )
    update_commands = update.add_subparsers(
        dest="update_command",
        required=True,
    )
    update_check = update_commands.add_parser(
        "check",
        help="check the fixed TWILIGHT GitHub release feed with fresh approval",
    )
    update_check.add_argument(
        "--approve-network",
        action="store_true",
        help="approve this command's bounded GitHub metadata request",
    )
    update_check.add_argument(
        "--stable-only",
        action="store_true",
        help="ignore prerelease versions even when the current version is a prerelease",
    )
    update_check.add_argument("--json", action="store_true", dest="as_json")
    update_check.add_argument("--json-report", type=Path)

    update_stage = update_commands.add_parser(
        "stage",
        help="download and release-verify the latest update into a new directory",
    )
    update_stage.add_argument(
        "destination",
        type=Path,
        help="new destination directory for verified staging; never installed or launched",
    )
    update_stage.add_argument(
        "--approve-network",
        action="store_true",
        help="approve this command's bounded GitHub metadata requests",
    )
    update_stage.add_argument(
        "--approve-download",
        action="store_true",
        help="approve this command's bounded release asset downloads",
    )
    update_stage.add_argument(
        "--approve-package-trust",
        action="store_true",
        help="approve this command's Authenticode Package Trust verification",
    )
    update_stage.add_argument(
        "--approve-package-revocation-network",
        action="store_true",
        help="separately approve current-revocation network requests for Package Trust",
    )
    update_stage.add_argument(
        "--expected-trust-policy-sha256",
        help=(
            "lowercase SHA-256 of PACKAGE_TRUST_POLICY.json obtained "
            "independently from this GitHub Release channel"
        ),
    )
    update_stage.add_argument(
        "--expected-release-metadata-sha256",
        help=(
            "canonical Release Metadata SHA-256 copied from a separately "
            "reviewed update check; detects same-version metadata mutation"
        ),
    )
    update_stage.add_argument(
        "--stable-only",
        action="store_true",
        help="ignore prerelease versions even when the current version is a prerelease",
    )
    update_stage.add_argument("--json", action="store_true", dest="as_json")
    update_stage.add_argument("--json-report", type=Path)

    source_build = subparsers.add_parser(
        "source-build",
        help="check exact dependency locks or create and verify deterministic source ZIPs",
    )
    source_build_commands = source_build.add_subparsers(
        dest="source_build_command",
        required=True,
    )
    source_lock_check = source_build_commands.add_parser(
        "lock-check",
        help="compare a source tree, dependency profile, and optional installed packages",
    )
    source_lock_check.add_argument(
        "source_root",
        type=Path,
        nargs="?",
        default=Path("."),
    )
    source_lock_check.add_argument(
        "--profile",
        choices=("runtime", "gui", "windows-build", "input-tests"),
        default="runtime",
    )
    source_lock_check.add_argument(
        "--installed",
        action="store_true",
        help="also require each installed distribution to match the exact profile",
    )
    source_lock_check.add_argument("--json", action="store_true", dest="as_json")
    source_lock_check.add_argument("--json-report", type=Path)

    source_archive = source_build_commands.add_parser(
        "archive",
        help="create a byte-deterministic source ZIP without executing source files",
    )
    source_archive.add_argument("source_root", type=Path)
    source_archive.add_argument("destination", type=Path)
    source_archive.add_argument("--json", action="store_true", dest="as_json")
    source_archive.add_argument("--json-report", type=Path)

    source_verify = source_build_commands.add_parser(
        "verify",
        help="verify a deterministic source ZIP without extracting or executing it",
    )
    source_verify.add_argument("archive", type=Path)
    source_verify.add_argument(
        "--source-root",
        type=Path,
        help="also compare the ZIP with a current source tree",
    )
    source_verify.add_argument("--json", action="store_true", dest="as_json")
    source_verify.add_argument("--json-report", type=Path)

    policy = subparsers.add_parser(
        "policy",
        help="list, inspect, validate, or export non-authorizing analysis policies",
    )
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    policy_list = policy_commands.add_parser(
        "list", help="list built-in analysis policy profiles"
    )
    policy_list.add_argument("--json", action="store_true", dest="as_json")
    policy_show = policy_commands.add_parser(
        "show", help="show a built-in or local analysis policy"
    )
    policy_show.add_argument("selector")
    policy_show.add_argument("--json", action="store_true", dest="as_json")
    policy_validate = policy_commands.add_parser(
        "validate", help="validate one local policy without applying or executing it"
    )
    policy_validate.add_argument("policy_file", type=Path)
    policy_validate.add_argument("--json", action="store_true", dest="as_json")
    policy_export = policy_commands.add_parser(
        "export", help="export a built-in or local policy as canonical JSON"
    )
    policy_export.add_argument("selector")
    policy_export.add_argument("destination", type=Path)

    plugins = subparsers.add_parser("plugins", help="discover and run external analysis tools")
    plugin_commands = plugins.add_subparsers(dest="plugin_command", required=True)
    plugin_roots = argparse.ArgumentParser(add_help=False)
    plugin_roots.add_argument(
        "--plugin-root",
        action="append",
        type=Path,
        help="plugin directory to scan; may be specified more than once",
    )
    plugin_roots.add_argument(
        "--tool-root",
        type=Path,
        help="versioned tool installation root; defaults to the TWILIGHT user tool directory",
    )

    plugin_list = plugin_commands.add_parser(
        "list", parents=[plugin_roots], help="list discovered plugins"
    )
    plugin_list.add_argument("--json", action="store_true", dest="as_json")

    plugin_inspect = plugin_commands.add_parser(
        "inspect", parents=[plugin_roots], help="show one plugin manifest"
    )
    plugin_inspect.add_argument("plugin_id")
    plugin_inspect.add_argument("--json", action="store_true", dest="as_json")

    plugin_run = plugin_commands.add_parser(
        "run", parents=[plugin_roots], help="run a plugin through the safe host runner"
    )
    plugin_run.add_argument("plugin_id")
    plugin_run.add_argument("target", help="existing file/directory path or HTTP(S) URL")
    plugin_run.add_argument("--workspace", type=Path, default=Path("workspaces"))
    plugin_run.add_argument(
        "--approve-risk",
        action="store_true",
        help="approve the manifest risk and requested permissions for this run",
    )
    plugin_run.add_argument(
        "--approve-isolated-execution",
        action="store_true",
        help="approve this WSL2, Docker, or VM execution for this run only",
    )
    plugin_run.add_argument(
        "--allow-private-target",
        action="store_true",
        help="allow a private/local URL that you own or are authorized to test",
    )
    plugin_run.add_argument("--json", action="store_true", dest="as_json")

    tools = subparsers.add_parser("tools", help="install and verify pinned external tools")
    tool_commands = tools.add_subparsers(dest="tool_command", required=True)
    tool_common = argparse.ArgumentParser(add_help=False)
    tool_common.add_argument(
        "--plugin-root",
        action="append",
        type=Path,
        help="plugin directory to scan; may be specified more than once",
    )
    tool_common.add_argument(
        "--tool-root",
        type=Path,
        help="versioned tool installation root; defaults to the TWILIGHT user tool directory",
    )
    tool_list = tool_commands.add_parser(
        "list", parents=[tool_common], help="show managed installation state"
    )
    tool_list.add_argument("--json", action="store_true", dest="as_json")
    tool_install = tool_commands.add_parser(
        "install", parents=[tool_common], help="install one pinned GitHub release asset"
    )
    tool_install.add_argument("plugin_id")
    tool_install.add_argument(
        "--approve-download",
        action="store_true",
        help="approve network access and installation of the pinned release asset",
    )
    tool_install.add_argument(
        "--allow-unverified",
        action="store_true",
        help="allow an asset without an upstream SHA-256 digest; recorded but not trusted",
    )
    tool_install.add_argument("--json", action="store_true", dest="as_json")
    tool_verify = tool_commands.add_parser(
        "verify", parents=[tool_common], help="verify every recorded installed-file hash"
    )
    tool_verify.add_argument("plugin_id")
    tool_verify.add_argument("--json", action="store_true", dest="as_json")

    ctf_model = subparsers.add_parser(
        "ctf-model",
        help="validate or probe a loopback-only Ollama or llama.cpp endpoint",
    )
    ctf_model_commands = ctf_model.add_subparsers(
        dest="ctf_model_command",
        required=True,
    )
    for command, help_text in (
        ("validate", "validate a local model profile without contacting the server"),
        ("probe", "list models exposed by the approved loopback endpoint"),
    ):
        command_parser = ctf_model_commands.add_parser(command, help=help_text)
        command_parser.add_argument(
            "--provider",
            choices=("ollama", "llama-cpp"),
            default="ollama",
        )
        command_parser.add_argument("--model", required=True)
        command_parser.add_argument(
            "--base-url",
            help="loopback HTTP server root; provider default is used when omitted",
        )
        command_parser.add_argument("--timeout", type=int, default=180)
        command_parser.add_argument("--context-tokens", type=int, default=16_384)
        command_parser.add_argument("--json", action="store_true", dest="as_json")

    ctf_solver = subparsers.add_parser(
        "ctf-solver",
        help="inspect or explicitly approve a bounded local Solver Draft",
    )
    ctf_solver_commands = ctf_solver.add_subparsers(
        dest="ctf_solver_command",
        required=True,
    )
    solver_inspect = ctf_solver_commands.add_parser(
        "inspect",
        help="validate a Solver Draft without executing it",
    )
    solver_inspect.add_argument("draft", type=Path)
    solver_inspect.add_argument("--json", action="store_true", dest="as_json")
    solver_execute = ctf_solver_commands.add_parser(
        "execute",
        help="run an unchanged draft once after approving its exact digest",
    )
    solver_execute.add_argument("draft", type=Path)
    solver_execute.add_argument("--approve-digest", required=True)
    solver_execute.add_argument(
        "--timeout",
        type=int,
        default=10,
        choices=range(1, MAX_SOLVER_TIMEOUT_SECONDS + 1),
        metavar="SECONDS",
    )
    solver_execute.add_argument("--json", action="store_true", dest="as_json")
    solver_internal = ctf_solver_commands.add_parser(
        "_run",
        help=argparse.SUPPRESS,
    )
    solver_internal.add_argument("draft", type=Path)
    solver_internal.add_argument("--approve-digest", required=True)
    solver_internal.add_argument("--json", action="store_true", dest="as_json")

    ctf_regression = subparsers.add_parser(
        "ctf-regression",
        help="describe, run, or verify the safe built-in crackme baseline",
    )
    regression_commands = ctf_regression.add_subparsers(
        dest="ctf_regression_command",
        required=True,
    )
    regression_describe = regression_commands.add_parser(
        "describe",
        help="show transparent sources, evidence, Solver Drafts, and suite digest",
    )
    regression_describe.add_argument("--json", action="store_true", dest="as_json")
    regression_run = regression_commands.add_parser(
        "run",
        help="run built-in Solver Drafts after approving the exact suite digest",
    )
    regression_run.add_argument("--approve-suite-digest", required=True)
    regression_run.add_argument("--record", type=Path, required=True)
    regression_run.add_argument(
        "--timeout",
        type=int,
        default=10,
        choices=range(1, MAX_SOLVER_TIMEOUT_SECONDS + 1),
        metavar="SECONDS",
    )
    regression_run.add_argument("--overwrite", action="store_true")
    regression_run.add_argument("--json", action="store_true", dest="as_json")
    regression_verify = regression_commands.add_parser(
        "verify",
        help="verify a saved record without rerunning a Solver or target",
    )
    regression_verify.add_argument("record", type=Path)
    regression_verify.add_argument("--json", action="store_true", dest="as_json")

    ctf_attempt = subparsers.add_parser(
        "ctf-attempt",
        help="verify an explicitly exported local CTF Copilot attempt",
    )
    attempt_commands = ctf_attempt.add_subparsers(
        dest="ctf_attempt_command",
        required=True,
    )
    attempt_verify = attempt_commands.add_parser(
        "verify",
        help="verify an Agent Attempt without contacting a model or rerunning code",
    )
    attempt_verify.add_argument("attempt", type=Path)
    attempt_verify.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_text_streams()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    args = build_parser().parse_args(raw_argv)
    if args.command == "doctor":
        return _handle_doctor(args)
    if args.command == "plugins":
        return _handle_plugins(args)
    if args.command == "tools":
        return _handle_tools(args)
    if args.command == "ctf-model":
        return _handle_ctf_model(args)
    if args.command == "ctf-solver":
        return _handle_ctf_solver(args)
    if args.command == "ctf-regression":
        return _handle_ctf_regression(args)
    if args.command == "ctf-attempt":
        return _handle_ctf_attempt(args)
    if args.command == "case-report":
        return _handle_case_report(args)
    if args.command == "case-verify":
        return _handle_case_verify(args)
    if args.command == "recovery-report":
        return _handle_recovery_report(args)
    if args.command == "workspace-index":
        return _handle_workspace_index(args)
    if args.command == "web":
        return _handle_web(args)
    if args.command == "fuzz":
        return _handle_fuzz(args)
    if args.command == "yara":
        return _handle_yara(args)
    if args.command == "binary-layout":
        try:
            layout = inspect_binary_layout(args.target)
        except (BinaryLayoutError, LocalFileError) as exc:
            print(f"TWILIGHT error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(layout.to_dict(), ensure_ascii=True, indent=2) if args.as_json else layout.display_text())
        return 0
    if args.command == "pe-check":
        return _handle_pe_check(args)
    if args.command == "authenticode":
        return _handle_authenticode(args)
    if args.command == "workspace-retention":
        return _handle_workspace_retention(args)
    if args.command == "schema-check":
        return _handle_schema_check(args)
    if args.command == "package-verify":
        return _handle_package_verify(args)
    if args.command == "package-stage":
        return _handle_package_stage(args)
    if args.command == "package-install":
        return _handle_package_install(args)
    if args.command == "update":
        return _handle_update(args)
    if args.command == "source-build":
        return _handle_source_build(args)
    if args.command == "policy":
        return _handle_policy(args)

    try:
        selected_policy = _apply_cli_policy(args, raw_argv)
    except AnalysisPolicyError as exc:
        print(f"TWILIGHT error: analysis policy failed: {exc}", file=sys.stderr)
        return 2

    request = AnalysisRequest(
        target=args.target,
        require_native=args.require_native,
        approve_network=args.approve_network,
        allow_private_target=args.allow_private_target,
        max_redirects=args.max_redirects,
        scope_file=args.scope_file,
        map_site=args.map_site,
        crawl_max_pages=args.crawl_max_pages,
        crawl_max_depth=args.crawl_max_depth,
        with_recommended=args.with_recommended,
        plugin_ids=tuple(args.with_plugin),
        workspace=args.workspace,
        plugin_roots=tuple(args.plugin_root or ()),
        tool_root=args.tool_root,
        approve_risk=args.approve_risk,
        approve_isolated_execution=args.approve_isolated_execution,
        verify_authenticode_offline=args.verify_authenticode_offline,
        approve_authenticode_trust=args.approve_authenticode_trust,
        check_authenticode_revocation_online=(
            args.check_authenticode_revocation_online
        ),
        approve_authenticode_network=args.approve_authenticode_network,
        decompile_with_ghidra=args.decompile,
        ghidra_max_functions=args.ghidra_max_functions,
        dynamic_sandbox=args.dynamic_sandbox,
        dynamic_vm_agent=args.dynamic_vm_agent,
        vm_agent_profile=args.vm_agent_profile,
        approve_dynamic_execution=args.approve_dynamic_execution,
        dynamic_anti_debug_observation=args.dynamic_anti_debug,
        approve_dynamic_anti_debug_observation=(
            args.approve_dynamic_anti_debug
        ),
        dynamic_allow_network=args.dynamic_network,
        dynamic_duration_seconds=args.dynamic_duration,
        dynamic_use_sysmon=args.dynamic_sysmon,
        accept_sysmon_eula=args.accept_sysmon_eula,
        sysmon_executable=args.sysmon_executable,
    )
    effective_policy = selected_policy or policy_from_options(
        "CLI Ad-hoc",
        "Options captured directly from this CLI run.",
        request_options(request),
        source="cli-ad-hoc",
    )
    request = replace(
        request,
        policy_snapshot=snapshot_for_request(request, effective_policy),
    )
    try:
        WorkspaceLayout(request.workspace).initialize()
    except OSError as exc:
        print(f"TWILIGHT error: workspace could not be initialized: {exc}", file=sys.stderr)
        return 2
    progress_state: dict[str, object] = {
        "percent": 0,
        "stage": "분석 준비",
    }

    def capture_progress(percent: int, stage: str) -> None:
        progress_state["percent"] = max(0, min(100, int(percent)))
        progress_state["stage"] = str(stage)

    try:
        result = execute_analysis(
            request,
            progress=capture_progress,
        )
    except Exception as exc:  # CLI boundary: persist a bounded recovery record
        failure = build_failure_record(
            status="failed",
            summary=str(exc),
            error_type=type(exc).__name__,
            stage=str(progress_state["stage"]),
            progress_percent=int(progress_state["percent"]),
        )
        history_note = ""
        try:
            entry = HistoryStore(request.workspace).record_terminal(
                request,
                status="failed",
                summary=str(exc),
                failure=failure,
            )
            history_note = f" · recovery history: {entry.path}"
        except OSError:
            history_note = " · recovery history could not be written"
        try:
            WorkspaceDatabase(request.workspace).rebuild()
        except (OSError, WorkspaceDatabaseError):
            pass
        print(
            f"TWILIGHT error: {exc} "
            f"[{failure['category']} / {failure['fingerprint']}]{history_note}",
            file=sys.stderr,
        )
        return 2

    if args.html_report:
        try:
            report_path = write_investigation_report(result, args.html_report)
        except OSError as exc:
            print(f"TWILIGHT error: report could not be written: {exc}", file=sys.stderr)
            return 2
        print(f"HTML investigation report: {report_path}", file=sys.stderr)

    if args.json_report:
        try:
            json_report_path = write_investigation_json(result, args.json_report)
        except OSError as exc:
            print(f"TWILIGHT error: JSON report could not be written: {exc}", file=sys.stderr)
            return 2
        print(f"JSON investigation report: {json_report_path}", file=sys.stderr)

    if args.case:
        if not isinstance(result, IntegratedAnalysisResult):
            print("TWILIGHT error: case workspace requires integrated analysis", file=sys.stderr)
            return 2
        try:
            document = add_analysis_to_case(args.case, result, case_name=args.case_name)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"TWILIGHT error: case could not be updated: {exc}", file=sys.stderr)
            return 2
        summary = case_summary(document)
        print(f"Case updated: {args.case} ({summary['analysis_count']} analyses)", file=sys.stderr)

    try:
        WorkspaceDatabase(request.workspace).rebuild()
    except (OSError, WorkspaceDatabaseError) as exc:
        print(
            f"TWILIGHT warning: workspace SQLite index was not updated: {exc}",
            file=sys.stderr,
        )

    if args.as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        if isinstance(result, IntegratedAnalysisResult):
            _print_integrated(result)
        else:
            _print_human(result)
    return 0


def _handle_case_report(args: argparse.Namespace) -> int:
    try:
        document = load_case(args.case_file)
        if args.html_report:
            report_path = write_case_handoff_report(
                document, args.html_report, source_path=args.case_file
            )
            print(f"HTML case handoff report: {report_path}", file=sys.stderr)
        if args.json_report:
            json_path = write_case_handoff_json(
                document, args.json_report, source_path=args.case_file
            )
            print(f"JSON case handoff report: {json_path}", file=sys.stderr)
        handoff = build_case_handoff_document(
            document, source_path=args.case_file
        )
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TWILIGHT error: case handoff could not be generated: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(handoff, ensure_ascii=False, indent=2))
    else:
        scope = handoff["scope"]
        print(
            f"TWILIGHT Case Handoff: {document.get('name') or 'Unnamed case'} "
            f"({scope['analysis_count']} analyses, "
            f"{scope['evidence_link_count']} evidence links, "
            f"{scope['pivot_count']} pivots)"
        )
        if not args.html_report and not args.json_report:
            print(
                "Use --html-report or --json-report to save a portable handoff.",
                file=sys.stderr,
            )
    return 0


def _handle_case_verify(args: argparse.Namespace) -> int:
    try:
        document = load_case(args.case_file)
        report = build_case_integrity(
            document,
            source_path=args.case_file,
        )
        if args.json_report:
            report_path = write_case_integrity_json(report, args.json_report)
            print(f"JSON case integrity report: {report_path}", file=sys.stderr)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TWILIGHT error: case integrity could not be verified: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["counts"]
        print(
            f"TWILIGHT Case Integrity: {document.get('name') or 'Unnamed case'} "
            f"({counts['total']} references, {counts['verified']} verified, "
            f"{counts['changed']} changed, {counts['missing']} missing, "
            f"{counts['unverifiable']} unverifiable)"
        )
        if not args.json_report:
            print(
                "Use --json or --json-report to inspect exact paths, hashes, and reasons.",
                file=sys.stderr,
            )
    return 0


def _handle_recovery_report(args: argparse.Namespace) -> int:
    if args.limit < 0 or args.limit > 500:
        print("TWILIGHT error: recovery report limit must be between 0 and 500", file=sys.stderr)
        return 2
    try:
        report = build_recovery_report(args.workspace, limit=args.limit)
        if args.json_report:
            report_path = write_recovery_json(report, args.json_report)
            print(f"JSON recovery report: {report_path}", file=sys.stderr)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"TWILIGHT error: recovery report could not be generated: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["counts"]
        workspace = report["workspace"]
        print(
            f"TWILIGHT Recovery: {workspace['display']} "
            f"({counts['failed']} failed, {counts['cancelled']} cancelled, "
            f"{workspace['invalid_history']} invalid history, "
            f"{workspace['incomplete_temporary_files']} incomplete temporary files)"
        )
        for entry in report["entries"]:
            stage = f" · {entry['stage']}" if entry["stage"] else ""
            print(
                f"- [{entry['status']}] {entry['title']}{stage} "
                f"(fingerprint {entry['fingerprint']})"
            )
        if not args.json_report:
            print(
                "Use --json or --json-report for redacted details and safe recovery actions.",
                file=sys.stderr,
            )
    return 0


def _handle_workspace_index(args: argparse.Namespace) -> int:
    database = WorkspaceDatabase(args.workspace)
    try:
        if args.workspace_index_command == "rebuild":
            WorkspaceLayout(args.workspace).initialize()
            status = database.rebuild(
                max_records=args.max_records,
                replace_invalid=args.replace_invalid_index,
            )
            if args.as_json:
                print(json.dumps(status.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(
                    f"TWILIGHT Workspace Index: rebuilt {status.record_count} records "
                    f"· schema {status.database_schema_version} · "
                    f"digest {status.catalog_digest[:16]}…"
                )
                print(
                    "SQLite is a derived catalog. JSON, logs, captures, and reports "
                    "remain the authoritative workspace artifacts.",
                    file=sys.stderr,
                )
            return 0

        if args.workspace_index_command == "status":
            status = database.inspect(verify_sources=args.verify_sources)
            if args.as_json:
                print(json.dumps(status.to_dict(), ensure_ascii=False, indent=2))
            else:
                state = (
                    "healthy"
                    if status.healthy and status.fresh
                    else "stale"
                    if status.healthy
                    else "invalid"
                    if status.exists
                    else "missing"
                )
                print(
                    f"TWILIGHT Workspace Index: {state} · "
                    f"{status.record_count} records · "
                    f"schema {status.database_schema_version or '-'}"
                )
                if args.verify_sources:
                    print(
                        f"- sources: {status.verified_count} verified · "
                        f"{status.changed_count} changed · "
                        f"{status.missing_count} missing"
                    )
                print(f"- {status.message}")
            return 0 if status.healthy and status.fresh else 2

        records = database.list_records(
            kinds=tuple(args.kind or ()),
            limit=args.limit,
        )
        status = database.inspect()
        document = {
            "document_type": "twilight-workspace-index-list",
            "schema_version": "1.0",
            "workspace": str(database.root),
            "catalog_digest": status.catalog_digest,
            "record_count": len(records),
            "records": [record.to_dict() for record in records],
            "boundary": {
                "derived_catalog": True,
                "authoritative_evidence_stored_in_sqlite": False,
                "source_files_executed": False,
            },
        }
        if args.as_json:
            print(json.dumps(document, ensure_ascii=False, indent=2))
        else:
            print(
                f"TWILIGHT Workspace Index: {len(records)} catalog records "
                f"(digest {status.catalog_digest[:16]}…)"
            )
            for record in records:
                target = f" · {record.target}" if record.target else ""
                print(
                    f"- [{record.kind}/{record.status}] {record.created_at} · "
                    f"{record.title}{target} · {record.relative_path}"
                )
        return 0
    except (OSError, WorkspaceDatabaseError) as exc:
        print(f"TWILIGHT error: workspace index failed: {exc}", file=sys.stderr)
        return 2


def _handle_authenticode(args: argparse.Namespace) -> int:
    try:
        result = verify_authenticode(
            args.target,
            approve_trust_verification=args.approve_offline_trust,
            approve_network_access=args.approve_revocation_network,
            policy=(
                online_authenticode_policy()
                if args.check_revocation_online
                else None
            ),
        )
        if args.json_report:
            saved = write_authenticode_verification_json(
                result,
                args.json_report,
            )
            print(f"JSON Authenticode verification: {saved}", file=sys.stderr)
    except (OSError, AuthenticodeVerificationError) as exc:
        print(
            f"TWILIGHT error: Authenticode verification failed: {exc}",
            file=sys.stderr,
        )
        return 2
    verdict = result["verdict"]
    adapter = result["adapter"]
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            "TWILIGHT Authenticode: "
            f"{verdict['status']} · trusted={verdict['trusted']}"
        )
        print(
            f"- adapter: {adapter['name']} · "
            f"{adapter['status_code'] or 'no status'}"
        )
        signature = result["signature"]
        print(
            f"- signature source: {signature['source']} · "
            f"catalog-lookup={signature['catalog_lookup_performed']} · "
            f"catalog-match={signature['catalog_match_found']}"
        )
        if signature.get("catalog_member_tag"):
            print(
                f"- catalog member: {signature['catalog_hash_algorithm']} · "
                f"{signature['catalog_member_tag']}"
            )
        catalog_inventory = result["catalog_inventory"]
        print(
            "- catalog inventory: "
            f"supported={catalog_inventory['supported']} · "
            f"candidates={catalog_inventory['candidate_count']} · "
            f"selected={catalog_inventory['selected_index']} · "
            f"truncated={catalog_inventory['truncated']} · "
            f"all-verified={catalog_inventory['all_candidates_verified']}"
        )
        signer = result["signer"]
        if verdict["publisher_identity_extracted"]:
            print(
                f"- signer: {signer['subject']} · "
                f"certificate {signer['leaf_certificate_sha256']} "
                f"({signer['leaf_certificate_bytes']} bytes)"
            )
            print(
                f"- timestamp signers: {signer['timestamp_signer_count']} "
                f"· present={signer['timestamp_present']}"
            )
            if signer.get("timestamp_leaf_certificate_sha256"):
                print(
                    f"- timestamp authority: {signer['timestamp_subject']} · "
                    f"certificate {signer['timestamp_leaf_certificate_sha256']} "
                    f"({signer['timestamp_leaf_certificate_bytes']} bytes)"
                )
        else:
            print("- signer: not extracted")
        inventory = result["signature_inventory"]
        print(
            "- signature inventory: "
            f"supported={inventory['supported']} · "
            f"total={inventory['total_count']} · "
            f"secondary={inventory['secondary_count']} · "
            f"all-verified={inventory['all_indices_verified']}"
        )
        print(f"- policy: {result['policy']['policy_digest']}")
        if result["boundary"]["offline"]:
            print(
                "- offline boundary: network disabled, revocation not checked, "
                "target not executed"
            )
        else:
            print(
                "- online revocation boundary: Windows-selected OCSP/CRL retrieval "
                "allowed, approval not stored, target not executed"
            )
    return 0 if verdict["trusted"] else 2


def _handle_yara(args: argparse.Namespace) -> int:
    if args.recursive and not args.folder:
        print("TWILIGHT error: --recursive requires --folder.", file=sys.stderr)
        return 2
    try:
        result = (
            scan_yara_folder(args.target, args.rules, recursive=args.recursive)
            if args.folder else scan_yara_file(args.target, args.rules)
        )
    except YaraScanError as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(yara_result_document(result), ensure_ascii=True, indent=2))
    elif isinstance(result, YaraFolderResult):
        state = "complete" if result.complete else "partial"
        print(f"TWILIGHT YARA-X: {result.files_scanned} scanned · {result.files_matched} matched · {state}")
        if result.limit_reasons:
            print(f"Limits: {', '.join(result.limit_reasons)}")
        for row in result.entries:
            if row.status == "no-match":
                continue
            detail = ", ".join(f"{match.namespace}:{match.name}" for match in row.matches)
            if len(row.matches) < row.match_count:
                detail += f" (first {len(row.matches)} of {row.match_count} rules)"
            print(f"- {row.relative_path} · {row.status} · {detail or row.detail}")
    else:
        print(f"TWILIGHT YARA-X: {result.file_name} · {result.bytes_read:,} bytes · {result.match_count} matching rule(s)")
        for match in result.matches:
            print(f"- {match.namespace}:{match.name}")
        if len(result.matches) < result.match_count:
            print(f"Showing the first {len(result.matches)} matches.")
    return 2 if isinstance(result, YaraFolderResult) and not result.complete else 0


def _handle_pe_check(args: argparse.Namespace) -> int:
    try:
        result = check_pe_file(args.target)
    except LocalFileError as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2))
    else:
        print(f"TWILIGHT PE check: {ascii(result.file_name)} · {result.bytes_read:,} bytes · {result.status}")
        print(f"SHA-256: {result.file_sha256}")
        for name, state in (("Twilight", result.twilight), ("pefile", result.pefile)):
            print(f"{name}: {state.status}" + (f" · {state.detail}" if state.detail else ""))
        for row in result.fields:
            if row.different:
                print(
                    f"- {row.field}: Twilight={format_pe_value(row.field, row.twilight)}, "
                    f"pefile={format_pe_value(row.field, row.pefile)}"
                )
    return 0 if result.status == "agree" else 2


def _handle_fuzz(args: argparse.Namespace) -> int:
    command = args.fuzz_command
    if command == "casr-import":
        try:
            report = load_casr_report(args.report)
        except (CasrReportError, LocalFileError) as exc:
            print(f"TWILIGHT error: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(report.to_dict(), ensure_ascii=True, indent=2) if args.as_json else report.display_text())
        return 0
    if command == "exe-candidates":
        return _handle_fuzz_exe_candidates(args)
    if command == "exe-plan":
        return _handle_fuzz_exe_plan(args)
    if command == "harness":
        return _handle_fuzz_harness(args)
    if command == "dictionary":
        return _handle_fuzz_dictionary(args)
    if command == "self-test":
        return _print_input_tests("Policy", run_policy_input_tests())
    if command == "pe-self-test":
        return _print_input_tests("PE", run_pe_input_tests())
    if command == "sample-test":
        try:
            results = run_document_input_tests(args.format, args.sample, example=args.example)
        except DocumentInputError as exc:
            print(f"TWILIGHT error: invalid sample: {exc}", file=sys.stderr)
            return 2
        label = args.format.upper()
        if args.example != "default":
            label += f" ({args.example})"
        return _print_input_tests(label, results)
    if command == "report-triage":
        return _handle_fuzz_report_triage(args)

    try:
        if command == "crash-record":
            report_snapshot = (
                read_report_snapshot(
                    args.report, limit=(
                        MAX_TRIAGE_REPORT_BYTES if args.crash_type is None or args.signature is None
                        else MAX_REPORT_BYTES
                    ),
                ) if args.report is not None else None
            )
            crash_fields = crash_record_fields(
                report_snapshot, crash_type=args.crash_type, signature=args.signature,
            )
        WorkspaceLayout(args.workspace).initialize()
        workspace = FuzzingWorkspace(args.workspace)
        if command == "job-create":
            document = workspace.create_job(
                args.target,
                engine=args.engine,
                harness_profile=args.harness_profile,
                name=args.name,
                max_input_bytes=args.max_input_bytes,
                max_corpus_entries=args.max_corpus_entries,
                max_crash_records=args.max_crash_records,
                timeout_ms=args.timeout_ms,
            )
            _refresh_workspace_database(args.workspace)
            return _print_fuzz_document(
                args,
                document,
                (
                    f"TWILIGHT Fuzz Job: {document['job_id']} · "
                    f"{document['engine']} · configured"
                ),
            )

        if command == "job-list":
            records = workspace.list_jobs(limit=args.limit)
            return _print_fuzz_list(args, "job", records)

        if command == "job-transition":
            document = workspace.transition_job(
                args.job_id,
                args.status,
                reason=args.reason,
            )
            _refresh_workspace_database(args.workspace)
            return _print_fuzz_document(
                args,
                document,
                (
                    f"TWILIGHT Fuzz Job: {document['job_id']} · "
                    f"reported status {document['status']} · no process started"
                ),
            )

        if command == "corpus-add":
            result = workspace.add_corpus(
                args.job_id,
                args.input,
                origin=args.origin,
            )
            _refresh_workspace_database(args.workspace)
            document = {
                **result.document,
                "operation": {"deduplicated": result.deduplicated},
            }
            state = "deduplicated" if result.deduplicated else "stored"
            return _print_fuzz_document(
                args,
                document,
                (
                    f"TWILIGHT Fuzz Corpus: {result.document['entry_id']} · "
                    f"{state} · input not executed"
                ),
            )

        if command == "corpus-list":
            records = workspace.list_corpus(args.job_id, limit=args.limit)
            return _print_fuzz_list(args, "corpus", records, job_id=args.job_id)

        if command == "crash-record":
            document = workspace.record_crash(
                args.job_id,
                args.input,
                exit_code=args.exit_code,
                fault_address=args.fault_address,
                stack_hash=args.stack_hash,
                report=report_snapshot,
                **crash_fields,
            )
            _refresh_workspace_database(args.workspace)
            return _print_fuzz_document(
                args,
                document,
                (
                    f"TWILIGHT Fuzz Crash: {document['crash_id']} · "
                    f"bucket {document['bucket']['bucket_id'][:16]}… · "
                    "externally reported, not reproduced"
                ),
            )

        if command == "crash-list":
            records = workspace.list_crashes(args.job_id, limit=args.limit)
            return _print_fuzz_list(args, "crash", records, job_id=args.job_id)

        verification = workspace.verify_job(args.job_id)
        if args.json_report:
            report_path = write_fuzz_verification_json(
                verification,
                args.json_report,
            )
            print(f"Fuzz verification JSON: {report_path}", file=sys.stderr)
            _refresh_workspace_database(args.workspace)
        if args.as_json:
            print(json.dumps(verification, ensure_ascii=False, indent=2))
        else:
            counts = verification["counts"]
            print(
                f"TWILIGHT Fuzz Verification: "
                f"{'healthy' if verification['healthy'] else 'changed'} · "
                f"{counts['verified']} verified · {counts['changed']} changed · "
                f"{counts['missing']} missing · {counts['invalid']} invalid"
            )
            print(
                "Verification is read-only and does not execute, repair, or "
                "confirm a vulnerability.",
                file=sys.stderr,
            )
        return 0 if verification["healthy"] else 2
    except (OSError, FuzzingError, WorkspaceDatabaseError, LocalFileError, CrashTriageError) as exc:
        print(f"TWILIGHT error: fuzz workspace failed: {exc}", file=sys.stderr)
        return 2


def _handle_web(args: argparse.Namespace) -> int:
    try:
        scope_file = getattr(args, "scope_file", None)
        scope = BountyScope.load(scope_file) if scope_file else None
        if args.web_command == "access-compare":
            result = compare_har_accounts(args.account_a, args.account_b, scope=scope)
            print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2) if args.as_json else result.display_text(), end="" if not args.as_json else "\n")
            return 0
        if args.web_command == "api-changes":
            report = load_api_changes(args.changelog)
            print(json.dumps(report.to_dict(), ensure_ascii=True, indent=2) if args.as_json else report.display_text(), end="" if not args.as_json else "\n")
            return 0
        if args.web_command == "asset-inventory":
            report = load_asset_inventory(args.inventory)
            if args.as_json:
                print(json.dumps(report.to_dict(), ensure_ascii=True, indent=2))
            else:
                print(report.display_text(), end="")
            return 0
        if args.web_command == "recon-import":
            conversion = convert_recon_files(list(args.recon_files), scope=scope)
            if args.output is not None:
                write_recon_inventory(conversion, args.output)
            if args.as_json:
                print(json.dumps(conversion.to_dict(), ensure_ascii=True, indent=2))
            else:
                print(conversion.display_text(), end="")
            return 0
        if args.web_command == "leak-report":
            report = load_leak_report(args.report)
            print(json.dumps(report.to_dict(), ensure_ascii=True, indent=2) if args.as_json else report.display_text(), end="" if not args.as_json else "\n")
            return 0 if report.clean else 1
        if args.web_command == "json-diff":
            result = compare_json_shapes(
                args.account_a, args.account_b, origin=args.origin, method=args.method, path=args.path,
                a_entry=args.a_entry, b_entry=args.b_entry, scope=scope, include_same=args.include_same,
            )
            print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2) if args.as_json else result.display_text(), end="" if not args.as_json else "\n")
            return 0
        if args.web_command == "js-scan":
            result = analyze_js_sources(load_js_sources(args.inputs), scope=scope)
            print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2) if args.as_json else result.display_text(), end="" if not args.as_json else "\n")
            return 0
        reports = []
        for target in args.targets:
            if target.lower().endswith(".har") and Path(target).is_file():
                reports.append(har_scope_report(Path(target), scope))
            else:
                decision = scope.check(target)
                reports.append({"url": target, "in_scope": decision.allowed, "reason": decision.reason, "rule": decision.rule})
    except (
        ScopeError, JsAnalysisError, AccessCompareError, LeakReportError,
        ApiChangeError, AssetInventoryError, ReconImportError, LocalFileError,
    ) as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({"schema_version": 1, "results": reports}, ensure_ascii=True, indent=2))
    else:
        for report in reports:
            if "hosts" in report:
                print(f"{report['file']}: {report['requests']} requests, {report['out_of_scope_requests']} outside the scope")
                for row in report["hosts"]:
                    print(f"  {'in ' if row['in_scope'] else 'OUT'}  {row['requests']:>6}  {row['host']}")
            else:
                print(f"{'IN ' if report['in_scope'] else 'OUT'}  {report['url']}  ({report['reason']})")
    inside = all(
        report["out_of_scope_requests"] == 0 if "hosts" in report else report["in_scope"] for report in reports
    )
    return 0 if inside else 1


def _handle_fuzz_exe_candidates(args: argparse.Namespace) -> int:
    from twilight.reverse_workspace import build_reverse_workspace
    from twilight.triage import analyze_file

    try:
        result = analyze_file(args.target)
        disassembly = result.disassembly or {}
        if not disassembly.get("instructions"):
            raise ExeFuzzError("No disassembly was produced; select a Windows PE executable or DLL.")
        workspace = build_reverse_workspace(result)
        candidates = find_input_candidates(
            workspace.functions, image_base=int(disassembly.get("image_base", 0)), limit=args.limit,
        )
    except (ExeFuzzError, OSError, ValueError) as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({"schema_version": 1, "target": args.target.name,
                          "candidates": [item.to_dict() for item in candidates]}, ensure_ascii=True, indent=2))
        return 0
    if not candidates:
        print("No function calls a file open/read API directly. Look for a parser reached from the entry point or exports.")
        return 0
    for item in candidates:
        print(f"RVA 0x{item.rva:x}  {item.name!r}  score {item.score}  APIs: {', '.join(item.apis)}")
        print(f"    {'; '.join(item.reasons)}")
    return 0


def _handle_fuzz_exe_plan(args: argparse.Namespace) -> int:
    try:
        spec = ExeFuzzSpec(
            target_module=args.target_module,
            target_offset=parse_rva(args.target_offset) if args.target_offset else None,
            target_method=args.target_method,
            engine=args.engine,
            architecture=args.arch,
            nargs=args.nargs,
            call_convention=args.call_convention,
            coverage_modules=tuple(args.coverage_module),
            target_arguments=tuple(args.target_arguments) if args.target_arguments else ("@@",),
            timeout_ms=args.timeout_ms,
            iterations=args.iterations,
            dll=args.dll,
            dll_export=args.dll_export,
            export_input=args.export_input,
        )
        plan = generate_exe_fuzz_plan(spec)
        written = write_exe_fuzz_plan(plan, args.output_dir) if args.output_dir else ()
    except (ExeFuzzError, OSError) as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({**plan.to_dict(), "written": [str(path) for path in written]}, ensure_ascii=True, indent=2))
    else:
        if plan.harness_source:
            print(f"// {plan.harness_filename}\n{plan.harness_source}")
        print(plan.instructions(), end="")
        for path in written:
            print(f"TWILIGHT wrote {path}", file=sys.stderr)
    return 0


def _handle_fuzz_harness(args: argparse.Namespace) -> int:
    try:
        spec = HarnessSpec(
            target_function=args.target_function,
            headers=tuple(args.header),
            input_adapter=args.input_adapter,
            language=args.language,
            engine=args.engine,
            sanitizers=tuple(args.sanitizers) if args.sanitizers else ("address", "undefined"),
            fdp_fields=parse_fdp_fields(args.fdp_field),
        )
        artifacts = generate_harness(spec)
        written = write_harness_files(artifacts, args.output_dir) if args.output_dir else ()
    except (HarnessError, OSError) as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps({
            "schema_version": 1,
            "harness_filename": artifacts.harness_filename,
            "harness_source": artifacts.harness_source,
            "build_commands": list(artifacts.build_commands),
            "run_command": artifacts.run_command,
            "notes": list(artifacts.notes),
            "written": [str(path) for path in written],
        }, ensure_ascii=True, indent=2))
    else:
        print(f"// {artifacts.harness_filename}\n{artifacts.harness_source}")
        print(build_instructions(artifacts), end="")
        for path in written:
            print(f"TWILIGHT wrote {path}", file=sys.stderr)
    return 0


def _handle_fuzz_dictionary(args: argparse.Namespace) -> int:
    if args.list_presets:
        print("\n".join(preset_names()))
        return 0
    try:
        text = compose_dictionary(presets=args.preset, token_files=args.from_file, tokens=args.token)
        if args.output is not None:
            with args.output.open("x", encoding="utf-8", newline="\n") as output:
                output.write(text)
    except (FuzzDictionaryError, OSError) as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.output is None:
        print(text, end="")
    else:
        entries = sum(1 for line in text.splitlines() if line and not line.startswith("#"))
        print(f"TWILIGHT wrote {args.output} ({entries} entries)")
    return 0


def _handle_fuzz_report_triage(args: argparse.Namespace) -> int:
    try:
        result = triage_report_files(args.reports)
    except CrashTriageError as exc:
        print(f"TWILIGHT error: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=True, indent=2))
    else:
        print(
            f"TWILIGHT Crash Reports: {result.classified_count}/{len(result.reports)} "
            f"classified · {len(result.buckets)} group(s)"
        )
        for bucket in result.buckets:
            cwe = f" · suspected {bucket.suspected_cwe}" if bucket.suspected_cwe else ""
            print(f"- {bucket.count} × {bucket.signature}{cwe}")
            representative = repr(bucket.representative_file) if bucket.representative_file else "—"
            frames = " → ".join(repr(frame) for frame in bucket.user_frames) or "—"
            print(f"  representative: {representative} · user frames: {frames}")
        for row in result.reports:
            if row.status != "classified":
                print(f"- {ascii(row.file_name)}: {row.status} · {row.detail}")
    return 0 if result.complete else 2


def _print_input_tests(label: str, results: tuple[InputTestResult, ...]) -> int:
    failures = [case for case in results if not case.passed]
    print(f"TWILIGHT {label} Input Test: {len(results) - len(failures)}/{len(results)} passed")
    for case in failures:
        detail = f" ({case.detail})" if case.detail else ""
        print(f"- {case.name}: expected {case.expected}, got {case.actual}{detail}")
    return 0 if results and not failures else 2


def _print_fuzz_document(
    args: argparse.Namespace,
    document: dict[str, object],
    message: str,
) -> int:
    if args.as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print(message)
        print(
            "This command stores metadata or untrusted bytes only; it does not "
            "start a fuzzer or execute the target.",
            file=sys.stderr,
        )
    return 0


def _print_fuzz_list(
    args: argparse.Namespace,
    record_kind: str,
    records: list[dict[str, object]],
    *,
    job_id: str = "",
) -> int:
    if args.as_json:
        print(
            json.dumps(
                {
                    "document_type": "twilight-fuzz-list",
                    "schema_version": "1.0",
                    "record_kind": record_kind,
                    "job_id": job_id,
                    "record_count": len(records),
                    "records": records,
                    "boundary": {
                        "read_only": True,
                        "files_executed": False,
                        "vulnerability_confirmed": False,
                    },
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(f"TWILIGHT Fuzz {record_kind.title()}: {len(records)} records")
        for record in records:
            if record_kind == "job":
                print(
                    f"- [{record.get('status', 'unknown')}] "
                    f"{record.get('job_id', '')} · {record.get('name', '')} · "
                    f"{record.get('engine', '')}"
                )
            elif record_kind == "corpus":
                object_document = record.get("object")
                size = (
                    object_document.get("bytes", 0)
                    if isinstance(object_document, dict)
                    else 0
                )
                print(
                    f"- {record.get('entry_id', '')} · {size} bytes · "
                    f"{record.get('origin', '')}"
                )
            else:
                bucket = record.get("bucket")
                bucket_id = (
                    str(bucket.get("bucket_id", ""))[:16]
                    if isinstance(bucket, dict)
                    else ""
                )
                facts = record.get("reported_facts")
                crash_type = (
                    facts.get("crash_type", "")
                    if isinstance(facts, dict)
                    else ""
                )
                print(
                    f"- {record.get('crash_id', '')} · {crash_type} · "
                    f"bucket {bucket_id}…"
                )
    return 0


def _refresh_workspace_database(workspace: Path) -> None:
    try:
        WorkspaceDatabase(workspace).rebuild()
    except (OSError, WorkspaceDatabaseError):
        pass


def _handle_workspace_retention(args: argparse.Namespace) -> int:
    if args.retention_command == "apply" and not args.approve_cleanup:
        print(
            "TWILIGHT blocked: workspace cleanup requires --approve-cleanup "
            "after reviewing the saved plan",
            file=sys.stderr,
        )
        return 3
    try:
        if args.retention_command == "plan":
            policy = RetentionPolicy(
                temporary_min_age_hours=args.temporary_hours,
                terminal_history_min_age_days=args.terminal_days,
                run_min_age_days=args.run_days,
                dynamic_min_age_days=args.dynamic_days,
                max_candidates=args.max_candidates,
            )
            document = build_retention_plan(args.workspace, policy=policy)
            if args.json_report:
                saved = write_retention_json(document, args.json_report)
                print(f"Workspace retention plan: {saved}", file=sys.stderr)
            if args.as_json:
                print(json.dumps(document, ensure_ascii=False, indent=2))
            else:
                scan = document["scan"]
                print(
                    f"TWILIGHT Workspace Retention Preview: "
                    f"{document['workspace']['name']} · "
                    f"{scan['candidate_count']} candidates · "
                    f"{scan['candidate_bytes']} bytes"
                )
                for row in document["candidates"]:
                    print(
                        f"- [{row['kind']}] {row['relative_path']} · "
                        f"{row['size_bytes']} bytes · {row['reason']}"
                    )
                print(
                    "No file was deleted. Save and review the JSON plan before "
                    "using workspace-retention apply --approve-cleanup.",
                    file=sys.stderr,
                )
            return 0

        plan = load_retention_plan(args.plan_file)
        document = apply_retention_plan(
            args.workspace,
            plan,
            approve_cleanup=args.approve_cleanup,
        )
        if args.json_report:
            saved = write_retention_json(document, args.json_report)
            print(f"Workspace retention result: {saved}", file=sys.stderr)
        if args.as_json:
            print(json.dumps(document, ensure_ascii=False, indent=2))
        else:
            counts = document["counts"]
            print(
                f"TWILIGHT Workspace Retention: "
                f"{counts['removed']} removed · {counts['changed']} changed · "
                f"{counts['missing']} missing · {counts['blocked']} blocked"
            )
            for row in document["entries"]:
                if row["status"] != "removed":
                    print(
                        f"- [{row['status']}] {row['relative_path']}: "
                        f"{row['message']}"
                    )
        return 2 if document["counts"]["blocked"] else 0
    except (OSError, WorkspaceRetentionError) as exc:
        print(
            f"TWILIGHT error: workspace retention failed: {exc}",
            file=sys.stderr,
        )
        return 2


def _handle_schema_check(args: argparse.Namespace) -> int:
    try:
        report = inspect_evidence_file(args.evidence_file)
        if args.json_report:
            destination = (
                args.json_report
                if args.json_report.suffix.casefold() == ".json"
                else args.json_report.with_suffix(".json")
            )
            if destination.resolve() == args.evidence_file.resolve():
                raise ValueError(
                    "compatibility report destination must not replace the source Evidence JSON"
                )
            report_path = write_compatibility_json(report, args.json_report)
            print(
                f"JSON evidence compatibility report: {report_path}",
                file=sys.stderr,
            )
    except (OSError, ValueError) as exc:
        print(
            f"TWILIGHT error: Evidence compatibility could not be checked: {exc}",
            file=sys.stderr,
        )
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        detected = report["detected"]
        compatibility = report["compatibility"]
        counts = report["counts"]
        print(
            f"TWILIGHT Evidence Compatibility: {detected['title']} "
            f"schema {detected['schema_version'] or '-'} · "
            f"{compatibility['status']} "
            f"({counts['errors']} errors, {counts['warnings']} warnings)"
        )
        for check in report["checks"][:20]:
            print(
                f"- [{check['severity']}] {check['path']} · "
                f"{check['code']}: {check['message']}"
            )
        if not args.json_report:
            print(
                "Use --json or --json-report for the complete compatibility document.",
                file=sys.stderr,
            )
    return 0 if report["compatibility"]["compatible"] else 2


def _handle_package_verify(args: argparse.Namespace) -> int:
    package_root = args.package_root or discover_package_root()
    if package_root is None:
        print(
            "TWILIGHT error: no packaged installation was detected; provide package_root",
            file=sys.stderr,
        )
        return 2
    try:
        report = inspect_package(package_root, **_package_trust_options(args))
        if args.json_report:
            report_path = write_package_health_json(report, args.json_report)
            print(f"JSON package health report: {report_path}", file=sys.stderr)
    except (OSError, PackageLifecycleError) as exc:
        print(f"TWILIGHT error: package verification failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["counts"]
        package = report["package"]
        state = "healthy" if report["healthy"] else "changed"
        trust = report["trust"]
        print(
            f"TWILIGHT Package Health: {package['id']} "
            f"{package['twilight_version']} · {state} "
            f"({counts['verified']} verified, {counts['modified']} modified, "
            f"{counts['missing']} missing, {counts['unexpected']} unexpected, "
            f"{counts['unreadable']} unreadable)"
        )
        print(
            f"Trust: {trust['status']} · installable={str(report['installable']).lower()} "
            f"· release-ready={str(report['release_ready']).lower()}"
        )
        identity = package.get("application_identity")
        identity = identity if isinstance(identity, dict) else {}
        print(
            "Application identity: "
            f"{identity.get('status', 'legacy-unmeasured')} · "
            f"icon-authentication=false"
        )
        for row in report["files"]:
            if row["status"] != "verified":
                print(f"- [{row['status']}] {row['path']}: {row['message']}")
        if not args.json_report:
            print(
                "Use --json or --json-report for exact expected and current hashes.",
                file=sys.stderr,
            )
    return 0 if report["installable"] else 2


def _handle_package_stage(args: argparse.Namespace) -> int:
    try:
        report = stage_package_archive(
            args.archive,
            args.destination,
            **_package_trust_options(args),
        )
    except (OSError, PackageLifecycleError, zipfile.BadZipFile) as exc:
        print(f"TWILIGHT error: package staging failed: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"TWILIGHT Package Stage: {report['package']['twilight_version']} · "
            f"verified at {report['staging']['destination']} · "
            f"trust {report['trust']['status']}"
        )
        print(
            "No package file was executed and the current installation was not changed.",
            file=sys.stderr,
        )
    return (
        0
        if report["installable"]
        or not getattr(args, "verify_package_signatures", False)
        else 2
    )


def _handle_package_install(args: argparse.Namespace) -> int:
    try:
        result = install_verified_package(
            args.source_root,
            args.install_root,
            allow_same_version=args.allow_same_version,
            allow_downgrade=args.allow_downgrade,
            **_package_trust_options(args),
        )
    except (OSError, PackageLifecycleError) as exc:
        print(f"TWILIGHT error: package installation failed: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        previous = result["previous_version"] or "none"
        print(
            f"TWILIGHT Package Install: {previous} -> "
            f"{result['installed_version']} · healthy"
        )
        print(f"Installation: {result['installation']}")
        if result["backup"]:
            print(f"Rollback copy: {result['backup']}")
        if result["preserved_user_data"]:
            print(
                "Preserved user data: "
                + ", ".join(result["preserved_user_data"])
            )
    return 0


def _handle_update(args: argparse.Namespace) -> int:
    try:
        include_prerelease = False if args.stable_only else None
        if args.update_command == "check":
            document = check_for_updates(
                __version__,
                approve_network=args.approve_network,
                include_prerelease=include_prerelease,
            )
        else:
            document = stage_latest_update(
                __version__,
                args.destination,
                approve_network=args.approve_network,
                approve_download=args.approve_download,
                approve_package_trust=args.approve_package_trust,
                approve_package_revocation_network=(
                    args.approve_package_revocation_network
                ),
                expected_trust_policy_sha256=(
                    args.expected_trust_policy_sha256
                ),
                expected_release_metadata_sha256=(
                    args.expected_release_metadata_sha256
                ),
                include_prerelease=include_prerelease,
            )
        if args.json_report:
            saved = write_update_json(document, args.json_report)
            print(f"Trusted Update Evidence: {saved}", file=sys.stderr)
    except (
        OSError,
        UpdateError,
        PackageLifecycleError,
        zipfile.BadZipFile,
    ) as exc:
        print(f"TWILIGHT error: Trusted Update failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print(
            f"TWILIGHT Trusted Update: {document['status']} · "
            f"{document['message']}"
        )
        release = document.get("release")
        if isinstance(release, dict):
            print(
                f"Release: {release['version']} · "
                f"{release['package']['name']}"
            )
        manual = document.get("manual_download")
        if isinstance(manual, dict):
            print(f"Manual download: {manual['release_url']}")
            print(f"Assets: {manual['package_name']} · {manual['checksum_name']}")
        if document["status"] == "staged":
            print(f"Staged directory: {document['destination']}")
            print(
                "No update was installed, launched, elevated, or scheduled.",
                file=sys.stderr,
            )
    return 3 if document["status"] == "blocked" else 0


def _package_trust_options(args: argparse.Namespace) -> dict[str, object]:
    verify = bool(getattr(args, "verify_package_signatures", False))
    approve = bool(getattr(args, "approve_package_trust", False))
    approve_network = bool(
        getattr(args, "approve_package_revocation_network", False)
    )
    if approve and not verify:
        raise PackageLifecycleError(
            "--approve-package-trust requires --verify-package-signatures"
        )
    if verify and not approve:
        raise PackageLifecycleError(
            "--verify-package-signatures requires fresh --approve-package-trust"
        )
    if approve_network and not verify:
        raise PackageLifecycleError(
            "--approve-package-revocation-network requires --verify-package-signatures"
        )
    return {
        "verify_signatures": verify,
        "approve_trust_verification": approve,
        "approve_revocation_network": approve_network,
        "expected_policy_sha256": getattr(
            args,
            "expected_trust_policy_sha256",
            None,
        ),
    }


def _handle_source_build(args: argparse.Namespace) -> int:
    try:
        if args.source_build_command == "lock-check":
            report = inspect_source_build_lock(
                args.source_root,
                profile=args.profile,
                check_installed=args.installed,
            )
        elif args.source_build_command == "archive":
            report = build_source_archive(
                args.source_root,
                args.destination,
            )
        else:
            report = verify_source_archive(
                args.archive,
                source_root=args.source_root,
            )
        if args.json_report:
            saved = write_source_build_json(report, args.json_report)
            print(f"JSON source-build report: {saved}", file=sys.stderr)
    except (OSError, SourceBuildError, zipfile.BadZipFile) as exc:
        print(f"TWILIGHT error: source build failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        counts = report["counts"]
        state = "healthy" if report["healthy"] else "changed"
        print(
            f"TWILIGHT Source Build: {report['operation']} · {state} "
            f"({counts['verified']} verified, {counts['changed']} changed, "
            f"{counts['missing']} missing, {counts['invalid']} invalid)"
        )
        artifact = report["artifact"]
        if artifact:
            print(
                f"- artifact: {artifact.get('path', '-')} · "
                f"sha256 {artifact.get('sha256', '-')}"
            )
        for check in report["checks"]:
            if check["status"] != "verified":
                print(
                    f"- [{check['status']}] {check['path']}: "
                    f"{check['message']}"
                )
        if not args.json_report:
            print(
                "Exact versions are checked; dependency artifact signatures/hashes "
                "and final binary reproducibility are not claimed.",
                file=sys.stderr,
            )
    return 0 if report["healthy"] else 2


def _handle_policy(args: argparse.Namespace) -> int:
    try:
        if args.policy_command == "list":
            policies = builtin_policies()
            if args.as_json:
                print(
                    json.dumps(
                        [policy.to_document() for policy in policies],
                        ensure_ascii=False,
                        indent=2,
                    )
                )
            else:
                print("TWILIGHT Analysis Policies")
                for policy in policies:
                    targets = ", ".join(policy.applicable_targets)
                    print(
                        f"- {policy.source.removeprefix('builtin:')} · "
                        f"{policy.name} [{targets}] · {policy.digest[:16]}"
                    )
                    print(f"  {policy.description}")
                print(
                    "Policies never store network, private-scope, active-plugin, "
                    "dynamic-execution, or Sysmon EULA approval.",
                    file=sys.stderr,
                )
            return 0

        selector = (
            str(args.policy_file)
            if args.policy_command == "validate"
            else args.selector
        )
        policy = load_policy(selector)
        if args.policy_command == "export":
            saved = write_policy(policy, args.destination)
            print(f"Analysis policy JSON: {saved}")
            return 0
        if args.as_json:
            print(json.dumps(policy.to_document(), ensure_ascii=False, indent=2))
        else:
            print(f"TWILIGHT Analysis Policy: {policy.name}")
            print(f"- source: {policy.source}")
            print(f"- targets: {', '.join(policy.applicable_targets)}")
            print(f"- policy digest: {policy.digest}")
            print("- stored approvals: none")
            for key, value in policy.options.items():
                print(f"- {key}: {value}")
        return 0
    except (OSError, AnalysisPolicyError) as exc:
        print(f"TWILIGHT error: analysis policy failed: {exc}", file=sys.stderr)
        return 2


def _apply_cli_policy(
    args: argparse.Namespace,
    raw_argv: list[str],
) -> AnalysisPolicy | None:
    selector = getattr(args, "policy", None)
    if not selector:
        return None
    policy = load_policy(selector)
    mappings = {
        "require_native": ("require_native", "--require-native"),
        "max_redirects": ("max_redirects", "--max-redirects"),
        "map_site": ("map_site", "--map-site"),
        "crawl_max_pages": ("crawl_max_pages", "--crawl-max-pages"),
        "crawl_max_depth": ("crawl_max_depth", "--crawl-max-depth"),
        "with_recommended": ("with_recommended", "--with-recommended"),
        "plugin_ids": ("with_plugin", "--with-plugin"),
        "verify_authenticode_offline": (
            "verify_authenticode_offline",
            "--verify-authenticode-offline",
        ),
        "check_authenticode_revocation_online": (
            "check_authenticode_revocation_online",
            "--check-authenticode-revocation-online",
        ),
        "decompile_with_ghidra": ("decompile", "--decompile"),
        "ghidra_max_functions": ("ghidra_max_functions", "--ghidra-max-functions"),
        "dynamic_sandbox": ("dynamic_sandbox", "--dynamic-sandbox"),
        "dynamic_vm_agent": ("dynamic_vm_agent", "--dynamic-vm-agent"),
        "dynamic_anti_debug_observation": (
            "dynamic_anti_debug",
            "--dynamic-anti-debug",
        ),
        "dynamic_allow_network": ("dynamic_network", "--dynamic-network"),
        "dynamic_duration_seconds": ("dynamic_duration", "--dynamic-duration"),
        "dynamic_use_sysmon": ("dynamic_sysmon", "--dynamic-sysmon"),
    }
    for option, (attribute, flag) in mappings.items():
        if _cli_flag_present(raw_argv, flag):
            continue
        value = policy.options[option]
        setattr(args, attribute, list(value) if option == "plugin_ids" else value)
    return policy


def _cli_flag_present(argv: list[str], flag: str) -> bool:
    return any(token == flag or token.startswith(f"{flag}=") for token in argv)


def _configure_text_streams() -> None:
    """Keep Korean CLI output representable when Windows redirects to an ANSI code page."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def _handle_doctor(args: argparse.Namespace) -> int:
    report = diagnostic_report()
    if args.as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    print("TWILIGHT External Tool Doctor")
    for item in report["tools"]:
        state = "READY" if item["ready"] else "OPTIONAL"
        version = f" - {item['version']}" if item["version"] else ""
        print(f"[{state}] {item['name']}{version}")
        if item["executable"]:
            print(f"  실행 파일: {item['executable']}")
        print(f"  상태: {item['message']}")
        if not item["ready"]:
            print(f"  설치 안내: {item['install_url']}")
    print("\n격리 실행 Backend")
    for item in report.get("isolation_backends", []):
        state = "READY" if item["ready"] else "OPTIONAL"
        print(f"[{state}] Windows Sandbox")
        if item.get("executable"):
            print(f"  실행 파일: {item['executable']}")
        print(f"  상태: {item['message']}")
        if not item["ready"]:
            print(f"  설치 안내: {item['install_url']}")
    print("\nPlugin 격리 Executor")
    for item in report.get("plugin_executors", []):
        state = "READY" if item["ready"] else "OPTIONAL"
        version = f" - {item['version']}" if item.get("version") else ""
        print(f"[{state}] {item['name']}{version}")
        if item.get("executable"):
            print(f"  실행 파일: {item['executable']}")
        print(f"  상태: {item['message']}")
        print(f"  경계: {item['isolation_boundary']}")
    print("\n동적 Telemetry Collector")
    for item in report.get("telemetry_collectors", []):
        state = "READY" if item["ready"] else "OPTIONAL"
        print(f"[{state}] Sysmon")
        if item.get("executable"):
            print(f"  실행 파일: {item['executable']}")
        print(f"  상태: {item['message']}")
        if not item["ready"]:
            print(f"  설치 안내: {item['install_url']}")
    print(
        f"\n사용 가능: {report['ready']}/{report['total']} - "
        "외부 도구가 없어도 내장 오프라인 Quick Triage는 사용할 수 있습니다."
    )
    return 0


def _handle_ctf_model(args: argparse.Namespace) -> int:
    provider = "ollama" if args.provider == "ollama" else "openai-compatible"
    default_base_url = (
        "http://127.0.0.1:11434"
        if provider == "ollama"
        else "http://127.0.0.1:8080"
    )
    try:
        profile = LocalModelProfile(
            provider=provider,
            base_url=args.base_url or default_base_url,
            model=args.model,
            timeout_seconds=args.timeout,
            context_tokens=args.context_tokens,
        )
        document: dict[str, object] = {
            "document_type": "twilight-local-ctf-model-profile",
            "schema_version": "1.0",
            "command": args.ctf_model_command,
            "provider": profile.provider,
            "base_url": profile.base_url,
            "model": profile.model,
            "timeout_seconds": profile.timeout_seconds,
            "context_tokens": profile.context_tokens,
            "network_scope": "loopback-only",
            "server_contacted": False,
            "automatic_model_download": False,
            "automatic_model_start": False,
        }
        if args.ctf_model_command == "probe":
            document["probe"] = LocalCtfModelClient(profile).probe()
            document["server_contacted"] = True
    except (ValueError, LocalModelError) as exc:
        print(f"TWILIGHT error: local CTF model profile failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print("TWILIGHT Local CTF Model")
        print(f"Provider: {document['provider']}")
        print(f"Model: {document['model']}")
        print(f"Endpoint: {document['base_url']}")
        print("Network boundary: loopback-only")
        print(f"Server contacted: {document['server_contacted']}")
        if "probe" in document:
            probe = document["probe"]
            if isinstance(probe, dict):
                print(f"Requested model available: {probe.get('available', False)}")
    return 0


def _handle_ctf_solver(args: argparse.Namespace) -> int:
    try:
        draft = load_solver_draft(args.draft)
    except ValueError as exc:
        print(f"TWILIGHT error: Solver Draft validation failed: {exc}", file=sys.stderr)
        return 2

    if args.ctf_solver_command == "inspect":
        document: dict[str, object] = {
            "document_type": "twilight-ctf-solver-inspection",
            "schema_version": "1.0",
            "status": "draft_ready",
            "draft": draft.to_document(),
            "execution_started": False,
            "approval_required_per_run": True,
        }
    elif args.ctf_solver_command == "_run":
        if os.environ.get("TWILIGHT_SOLVER_CHILD") != "1":
            print("TWILIGHT error: internal Solver runner boundary is missing", file=sys.stderr)
            return 2
        document = execute_solver_draft(
            draft,
            approved_digest=args.approve_digest,
        )
    else:
        if args.approve_digest != draft.digest:
            document = execute_solver_draft(
                draft,
                approved_digest=args.approve_digest,
            )
        else:
            document = run_solver_subprocess(
                draft,
                timeout_seconds=args.timeout,
            )

    if args.as_json or args.ctf_solver_command == "_run":
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print("TWILIGHT CTF Solver")
        print(f"Status: {document.get('status', 'unknown')}")
        print(f"Draft: {draft.title}")
        print(f"Digest: {draft.digest}")
        if document.get("stdout"):
            print("\nOutput")
            print(str(document["stdout"]), end="")
        if document.get("stderr"):
            print("\nErrors", file=sys.stderr)
            print(str(document["stderr"]), file=sys.stderr, end="")
        if document.get("error"):
            print(f"Error: {document['error']}", file=sys.stderr)
    return 0 if document.get("status") in {"draft_ready", "completed"} else 2


def _handle_ctf_regression(args: argparse.Namespace) -> int:
    try:
        if args.ctf_regression_command == "describe":
            document = regression_suite_document()
        elif args.ctf_regression_command == "verify":
            document = verify_regression_record(load_regression_record(args.record))
        else:
            document = run_regression_suite(
                approved_suite_digest=args.approve_suite_digest,
                timeout_seconds=args.timeout,
            )
            if document.get("execution_started"):
                write_regression_record(
                    args.record,
                    document,
                    overwrite=args.overwrite,
                )
    except ValueError as exc:
        print(f"TWILIGHT error: CTF regression operation failed: {exc}", file=sys.stderr)
        return 2

    if args.as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print("TWILIGHT CTF Regression")
        print(f"Status: {document.get('status', 'described')}")
        print(f"Suite: {document.get('suite_id')}")
        print(f"Digest: {document.get('suite_digest')}")
        if "case_count" in document:
            print(
                f"Cases: {document.get('matched_case_count', 0)}/"
                f"{document.get('case_count', 0)}"
            )
        if document.get("error"):
            print(f"Error: {document['error']}", file=sys.stderr)
        for issue in document.get("issues", []):
            print(f"Issue: {issue}", file=sys.stderr)
    success = (
        args.ctf_regression_command == "describe"
        or document.get("status") in {"passed", "verified"}
    )
    return 0 if success else 2


def _handle_ctf_attempt(args: argparse.Namespace) -> int:
    try:
        document = verify_agent_attempt(load_agent_attempt(args.attempt))
    except ValueError as exc:
        print(f"TWILIGHT error: CTF Agent Attempt validation failed: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(document, ensure_ascii=False, indent=2))
    else:
        print("TWILIGHT CTF Agent Attempt")
        print(f"Status: {document['status']}")
        print(f"Evaluation: {document['evaluation_status']}")
        print(f"Digest: {document.get('attempt_digest')}")
        for issue in document.get("issues", []):
            print(f"Issue: {issue}", file=sys.stderr)
    return 0 if document.get("healthy") else 2


def _handle_plugins(args: argparse.Namespace) -> int:
    roots = args.plugin_root if args.plugin_root else default_plugin_roots()
    try:
        registry = PluginRegistry.discover(roots)
        runner = PluginRunner(tool_root=args.tool_root)
        if args.plugin_command == "list":
            rows = []
            for plugin in registry.list():
                available, reason = runner.availability(plugin)
                rows.append(
                    {
                        "id": plugin.id,
                        "name": plugin.name,
                        "version": plugin.version,
                        "category": plugin.category.value,
                        "runtime": plugin.runtime.value,
                        "risk": plugin.risk.value,
                        "requires_approval": plugin.requires_approval,
                        "available": available,
                        "availability": reason,
                    }
                )
            if args.as_json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            elif not rows:
                print("등록된 플러그인이 없습니다.")
            else:
                print("TWILIGHT Plugins")
                for row in rows:
                    state = "사용 가능" if row["available"] else "사용 불가"
                    approval = ", 승인 필요" if row["requires_approval"] else ""
                    print(
                        f"- {row['id']} {row['version']} "
                        f"[{row['category']}/{row['risk']}] {state}{approval}"
                    )
            return 0

        plugin = registry.get(args.plugin_id)
        if args.plugin_command == "inspect":
            data = plugin.to_dict()
            available, reason = runner.availability(plugin)
            data["available"] = available
            data["availability"] = reason
            data["source_path"] = str(plugin.source_path) if plugin.source_path else None
            if args.as_json:
                print(json.dumps(data, ensure_ascii=False, indent=2))
            else:
                print(f"{plugin.name} ({plugin.id} {plugin.version})")
                print(f"설명: {plugin.description or '-'}")
                print(f"분류: {plugin.category.value}")
                print(f"실행 환경: {plugin.runtime.value}")
                print(f"위험도: {plugin.risk.value}")
                print(f"승인 필요: {'예' if plugin.requires_approval else '아니요'}")
                print(f"상태: {'사용 가능' if available else '사용 불가'} ({reason})")
            return 0

        result = runner.run(
            plugin,
            args.target,
            args.workspace,
            approve_risk=args.approve_risk,
            approve_isolated_execution=args.approve_isolated_execution,
            allow_private_target=args.allow_private_target,
        )
        if args.as_json:
            print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        else:
            _print_plugin_run(result)
        if result.status is RunStatus.SUCCESS:
            return 0
        if result.status in {RunStatus.BLOCKED, RunStatus.UNAVAILABLE}:
            return 3
        return 4
    except (KeyError, OSError, PluginManifestError, ValueError) as exc:
        print(f"TWILIGHT plugin error: {exc}", file=sys.stderr)
        return 2


def _handle_tools(args: argparse.Namespace) -> int:
    roots = args.plugin_root if args.plugin_root else default_plugin_roots()
    try:
        registry = PluginRegistry.discover(roots)
        store = ToolStore(args.tool_root)
        if args.tool_command == "list":
            runner = PluginRunner(tool_root=args.tool_root)
            rows = []
            for plugin in registry.list():
                available, availability = runner.availability(plugin)
                if plugin.runtime.value == "host":
                    managed_status, managed_detail = store.status(plugin)
                else:
                    managed_status = "runtime_managed"
                    managed_detail = (
                        "tool provisioning belongs to the declared isolated runtime"
                    )
                rows.append(
                    {
                        "id": plugin.id,
                        "tool_version": plugin.installation.get("tested_tool_version"),
                        "managed_status": managed_status,
                        "managed_detail": managed_detail,
                        "available": available,
                        "availability": availability,
                    }
                )
            if args.as_json:
                print(json.dumps(rows, ensure_ascii=False, indent=2))
            else:
                print("TWILIGHT Tool Manager")
                for row in rows:
                    version = row["tool_version"] or "-"
                    detail = f" ({row['managed_detail']})" if row["managed_detail"] else ""
                    print(
                        f"- {row['id']} {version}: {row['managed_status']}{detail}"
                    )
            return 0

        plugin = registry.get(args.plugin_id)
        if plugin.runtime.value != "host" and args.tool_command == "verify":
            raise ToolManagerError(
                "non-host plugin tools are verified by the declared runtime image, "
                "distribution, or VM snapshot contract"
            )
        if args.tool_command == "install":
            result = ToolInstaller(args.tool_root).install(
                plugin,
                approve_download=args.approve_download,
                allow_unverified=args.allow_unverified,
            )
            if args.as_json:
                print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
            else:
                print("TWILIGHT Tool Install")
                print(f"도구: {result.plugin_id} {result.tool_version}")
                print(f"상태: {result.status.value}")
                print(f"설명: {result.message}")
                if result.executable:
                    print(f"실행 파일: {result.executable}")
                if result.asset_sha256:
                    print(f"Asset SHA-256: {result.asset_sha256}")
                print(f"Upstream Digest 검증: {'예' if result.verified else '아니요'}")
            return 3 if result.status is InstallStatus.BLOCKED else 0

        result = store.verify(plugin)
        if args.as_json:
            print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        else:
            print("TWILIGHT Tool Verify")
            print(f"도구: {result.plugin_id} {result.tool_version}")
            print(f"검증: {'성공' if result.valid else '실패'}")
            print(f"설명: {result.message}")
            if result.executable:
                print(f"실행 파일: {result.executable}")
        return 0 if result.valid else 4
    except (KeyError, OSError, PluginManifestError, ToolManagerError, ValueError) as exc:
        print(f"TWILIGHT tool error: {exc}", file=sys.stderr)
        return 2


def _print_human(result) -> None:
    print("TWILIGHT Quick Triage")
    print(f"대상: {result.target_name}")
    print(f"요약: {result.summary}")
    print(f"스캐너: {result.scanner_backend}")
    print("\n확인된 사실")
    for item in result.evidence:
        print(f"- {item.label}: {item.value}")
    if result.findings:
        print("\n해석")
        for finding in result.findings:
            print(f"- {finding.title}: {finding.interpretation}")
            print(f"  한계: {finding.uncertainty}")
    if result.control_flow is not None:
        control_flow = result.control_flow
        function_graphs = control_flow.get("function_graphs", [])
        blocks = control_flow.get("basic_blocks", [])
        edges = control_flow.get("edges", [])
        cross_edges = sum(
            isinstance(row, dict) and row.get("scope") == "cross-function"
            for row in edges
        )
        default_function = control_flow.get("default_function")
        print("\n함수별 Code Flow")
        print(
            f"- Graph model: {control_flow.get('graph_model_version', 'legacy')} · "
            f"함수 CFG {len(function_graphs)}개 · Block {len(blocks)}개 · "
            f"Edge {len(edges)}개 · 교차 함수 {cross_edges}개"
        )
        print(
            "- 기본 함수: "
            + (
                f"0x{default_function:x}"
                if isinstance(default_function, int)
                else "legacy/global decoded scope"
            )
        )
        print(
            "- 함수 범위와 교차 Edge는 제한된 정적 후보이며 "
            "Jump Table·Indirect Flow·도달 가능성을 확정하지 않습니다."
        )
    if result.api_hash_analysis is not None:
        api_hash = result.api_hash_analysis
        dictionary = api_hash.get("dictionary")
        dictionary = dictionary if isinstance(dictionary, dict) else {}
        matches = api_hash.get("matches", [])
        matches = matches if isinstance(matches, list) else []
        print("\nAPI Hash 사전 대조")
        print(
            f"- Model {api_hash.get('model_version', '-')} · "
            f"API 이름 {dictionary.get('api_name_count', 0)}개 · "
            f"Algorithm {dictionary.get('algorithm_count', 0)}개 · "
            f"관찰 상수 {api_hash.get('observed_constant_count', 0)}개 · "
            f"일치 후보 {api_hash.get('match_count', len(matches))}개"
        )
        print(
            f"- 사전 SHA-256: {dictionary.get('sha256', '-')}"
        )
        for row in matches[:10]:
            if not isinstance(row, dict):
                continue
            candidates = row.get("candidates", [])
            candidates = (
                candidates
                if isinstance(candidates, (list, tuple))
                else []
            )
            print(
                f"- {row.get('immediate_hex', '-')} · "
                f"{row.get('algorithm', '-')} · "
                f"{' / '.join(str(value) for value in candidates[:3])} · "
                f"confidence {row.get('confidence', '-')}"
            )
        print(
            "- 사전 일치는 정적 후보이며 Hash 충돌·변형 때문에 "
            "원래 API나 실제 호출을 확정하지 않습니다."
        )
    if result.pe_metadata is not None:
        metadata = result.pe_metadata
        counts = metadata.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        authenticode = metadata.get("authenticode")
        authenticode = authenticode if isinstance(authenticode, dict) else {}
        print("\nPE 출처·리소스 구조 분석")
        print(
            f"- Resource: {counts.get('resources', 0)}개 · "
            f"Debug: {counts.get('debug_entries', 0)}개 · "
            f"Rich: {counts.get('rich_entries', 0)}개 · "
            f"Certificate: {counts.get('certificates', 0)}개 · "
            f"검토 후보: {counts.get('review_candidates', 0)}개"
        )
        print(
            f"- Authenticode 구조: {authenticode.get('status', 'unknown')} · "
            "게시자·Trust Chain·Revocation 미검증"
        )
        print(
            "- 비밀값 경계: Resource·Debug·Certificate Payload 원문과 "
            "PDB Directory 미보존 · 네트워크 요청·대상 실행 없음"
        )
    if result.har_analysis is not None:
        har = result.har_analysis
        counts = har.get("counts")
        counts = counts if isinstance(counts, dict) else {}
        print("\n오프라인 HAR 분석")
        print(
            f"- Request·Response: {har.get('entry_count', 0)}개 · "
            f"Redirect: {counts.get('redirects', 0)}개 · "
            f"수동 검토 후보: {len(har.get('review_candidates', []))}개"
        )
        print("- 비밀값 경계: Body·Header·Cookie·Query 값 미보존 · 네트워크 재전송 없음")
    if result.openapi_analysis is not None:
        openapi = result.openapi_analysis
        references = openapi.get("references")
        references = references if isinstance(references, dict) else {}
        print("\n오프라인 API 계약 분석")
        print(
            f"- {openapi.get('specification', 'openapi')} "
            f"{openapi.get('specification_version', '')} · "
            f"Operation: {openapi.get('operation_count', 0)}개 · "
            f"Security Scheme: {len(openapi.get('security_schemes', []))}개 · "
            f"수동 검토 후보: {len(openapi.get('review_candidates', []))}개"
        )
        print(
            f"- 외부 $ref 미해석: {references.get('external', 0)}개 · "
            "Example·Default·Enum 값 미보존 · 네트워크 요청 없음"
        )
    if result.graphql_analysis is not None:
        graphql = result.graphql_analysis
        references = graphql.get("references")
        references = references if isinstance(references, dict) else {}
        print("\n오프라인 GraphQL 계약 분석")
        print(
            f"- {graphql.get('source_kind', 'graphql')} · "
            f"Type: {graphql.get('type_count', 0)}개 · "
            f"Field: {graphql.get('field_count', 0)}개 · "
            f"Operation: {graphql.get('operation_count', 0)}개 · "
            f"수동 검토 후보: {len(graphql.get('review_candidates', []))}개"
        )
        print(
            "- 외부 #import 미해석: "
            f"{references.get('external_import_comments', 0)}개 · "
            "Argument·Default·Directive 값 미보존 · 네트워크 요청 없음"
        )
    if result.decompilation is not None:
        decompilation = result.decompilation
        print("\nGhidra 실제 디컴파일")
        print(f"- 상태: {decompilation.get('status', 'unknown')}")
        print(
            f"- 함수: {decompilation.get('function_count', 0)}개 · "
            f"C 의사코드: {decompilation.get('decompiled_count', 0)}개 · "
            f"함수별 실패: {decompilation.get('failed_count', 0)}개"
        )
        print(f"- 설명: {decompilation.get('message', '')}")
        if decompilation.get("run_directory"):
            print(f"- 원본 결과: {decompilation['run_directory']}")
    if result.dynamic_analysis is not None:
        dynamic = result.dynamic_analysis
        title = (
            "VM Agent ETW 격리 동적 분석"
            if dynamic.get("backend") == "vm-agent-etw"
            else "Windows Sandbox 격리 동적 분석"
        )
        print(f"\n{title}")
        print(f"- 상태: {dynamic.get('status', 'unknown')}")
        print(f"- 설명: {dynamic.get('message', '')}")
        print(
            f"- 이벤트: {len(dynamic.get('events', []))}개 · "
            f"프로세스: {len(dynamic.get('processes', []))}개 · "
            f"연결: {len(dynamic.get('connections', []))}개 · "
            f"파일 변화: {len(dynamic.get('file_changes', []))}개 · "
            f"레지스트리 변화: {len(dynamic.get('registry_changes', []))}개"
        )
        print(f"- 네트워크: {'허용' if dynamic.get('network_enabled') else '차단'}")
        collector = dynamic.get("sysmon", {})
        if isinstance(collector, dict) and collector.get("requested"):
            print(
                f"- Sysmon: {collector.get('status', 'unknown')} · "
                f"정규화 {collector.get('normalized_event_count', 0)}건"
            )
            print(
                f"- DLL/Image Load: {len(dynamic.get('image_loads', []))}개 · "
                f"DNS: {len(dynamic.get('dns_queries', []))}개 · "
                f"Named Pipe: {len(dynamic.get('named_pipes', []))}개 · "
                f"Process Access: {len(dynamic.get('process_accesses', []))}개"
            )
        etw = dynamic.get("etw", {})
        if isinstance(etw, dict) and etw.get("requested"):
            print(
                f"- VM Agent ETW: {etw.get('status', 'unknown')} · "
                f"원시 {etw.get('raw_event_count', 0)}개 · "
                f"정규화 {etw.get('normalized_event_count', 0)}개 · "
                f"제외 {etw.get('rejected_event_count', 0)}개"
            )
            print(
                f"- File I/O: {len(dynamic.get('file_io', []))}개 · "
                f"Thread: {len(dynamic.get('thread_events', []))}개 · "
                f"Handle: {len(dynamic.get('handle_events', []))}개"
            )
        anti_debug = dynamic.get("dynamic_anti_debugging", {})
        if (
            isinstance(anti_debug, dict)
            and anti_debug.get("status") != "not_requested"
        ):
            correlation = anti_debug.get("correlation", {})
            correlation = (
                correlation if isinstance(correlation, dict) else {}
            )
            print(
                f"- 동적 Anti-Debug: {anti_debug.get('status', 'unknown')} · "
                f"평가 {anti_debug.get('assessment', 'unknown')} · "
                f"관찰 {anti_debug.get('observation_count', 0)}개 · "
                f"제외 {anti_debug.get('rejected_observation_count', 0)}개"
            )
            print(
                f"- 정적·동적 같은 기법군: "
                f"{correlation.get('matched_family_count', 0)}개 · "
                f"원시 SHA-256 {anti_debug.get('raw_sha256', '-')}"
            )
        behavior = dynamic.get("behavior_analysis", {})
        if isinstance(behavior, dict) and behavior:
            print(
                f"- 행위 위험도: {behavior.get('risk_level', 'unknown')} "
                f"{behavior.get('risk_score', 0)}/100 · "
                f"신뢰도 {behavior.get('confidence', 'unknown')} · "
                f"우선 조사 근거 {len(behavior.get('findings', []))}개"
            )
            techniques = behavior.get("technique_counts", {})
            if isinstance(techniques, dict) and techniques:
                print(f"- ATT&CK 후보: {', '.join(str(key) for key in techniques)}")
            chain = behavior.get("attack_chain", {})
            if isinstance(chain, dict) and chain:
                print(
                    f"- 관찰 근거 흐름: {chain.get('step_count', 0)}단계 · "
                    f"행위 단계 후보 {chain.get('phase_count', 0)}개 · "
                    f"ATT&CK 후보 {chain.get('technique_count', 0)}개"
                )
            print("- 주의: ATT&CK 연결과 점수는 관찰 기반 조사 후보이며 악성 확정이 아닙니다.")
        if dynamic.get("run_directory"):
            print(f"- 원본 결과: {dynamic['run_directory']}")
    print("\n권장 후속 분석")
    for recommendation in result.recommendations:
        print(f"- {recommendation.title} [{recommendation.plugin_id}]: {recommendation.reason}")
    print("\n현재 분석의 한계")
    for limitation in result.limitations:
        print(f"- {limitation}")


def _print_integrated(result: IntegratedAnalysisResult) -> None:
    _print_human(result.primary)
    print("\n통합 심화 분석")
    print(f"요약: {result.summary}")
    if not result.plugin_results:
        print("- 현재 대상에 적용 가능한 등록 플러그인이 없습니다.")
        return
    for plugin in result.plugin_results:
        print(f"\n[{plugin.plugin_id}] {plugin.status}")
        print(f"설명: {plugin.summary or plugin.message}")
        for fact in plugin.facts:
            print(f"- 사실: {fact}")
        for caution in plugin.cautions:
            print(f"- 주의: {caution}")
        for action in plugin.next_actions:
            print(f"- 다음: {action}")
        if plugin.run_directory:
            print(f"- 원본 결과: {plugin.run_directory}")
    if result.surface_map is not None:
        surface = result.surface_map
        print("\nWeb Surface Map")
        print(
            f"- 관찰된 Endpoint: {len(surface.nodes)}개, "
            f"연결: {len(surface.edges)}개, 취약 후보: {len(surface.findings)}개"
        )
        for finding in surface.findings:
            score = f" CVSS {finding.score:.1f}" if finding.score is not None else ""
            node = next((item for item in surface.nodes if item.id == finding.node_id), None)
            location = node.label if node else finding.node_id
            print(
                f"- [{finding.severity.upper()}{score}] "
                f"{location}: {finding.title} ({finding.confidence})"
            )


def _print_plugin_run(result) -> None:
    print("TWILIGHT Plugin Run")
    print(f"플러그인: {result.plugin_id} {result.plugin_version}")
    print(f"실행 환경: {result.runtime}")
    print(f"상태: {result.status.value}")
    print(f"설명: {result.message}")
    if result.executor:
        print(f"격리 경계: {result.executor.get('isolation_boundary', '-')}")
    if result.run_directory:
        print(f"결과 폴더: {result.run_directory}")
    if result.parse_error:
        print(f"JSON 해석 오류: {result.parse_error}")
    if result.interpretation_error:
        print(f"결과 Parser 오류: {result.interpretation_error}")
    if result.interpretation:
        interpretation = result.interpretation
        print(f"\n해석 요약: {interpretation['summary']}")
        print("\n확인된 사실")
        for fact in interpretation["facts"]:
            print(f"- {fact}")
        print("\n주의점")
        for caution in interpretation["cautions"]:
            print(f"- {caution}")
        print("\n권장 후속 분석")
        for action in interpretation["next_actions"]:
            print(f"- {action}")
    elif result.stdout_preview:
        suffix = " (미리보기 잘림)" if result.stdout_truncated else ""
        print(f"\n표준 출력{suffix}\n{result.stdout_preview}")
    if result.stderr_preview:
        suffix = " (미리보기 잘림)" if result.stderr_truncated else ""
        print(f"\n표준 오류{suffix}\n{result.stderr_preview}")


if __name__ == "__main__":
    raise SystemExit(main())
