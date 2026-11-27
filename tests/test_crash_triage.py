import unittest

from twilight.crash_triage import (
    CrashReportSnapshot,
    CrashTriageError,
    classify_report_snapshot,
    deduplicate_reports,
    parse_sanitizer_report,
)

_ASAN_WRITE = """==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x60200011 at pc 0x1
WRITE of size 1 at 0x60200011 thread T0
    #0 0x4a1b2c in parse_header /src/parser.c:88:5
    #1 0x4a2000 in handle_input /src/main.c:40:3
    #2 0x4a3000 in LLVMFuzzerTestOneInput /src/fuzz.c:12:3
"""

_UAF = """==9==ERROR: AddressSanitizer: heap-use-after-free on address 0x1
READ of size 8 at 0x1 thread T0
    #0 0x1 in use_obj /src/obj.c:5
    #1 0x2 in main /src/obj.c:20
"""

_RUNTIME_FRAMES = (
    "__sanitizer_print_stack_trace", "fuzzer::PrintStackTrace()", "fuzzer::CrashCallback()",
    "__asan_handle_no_return", "__ubsan_on_report", "__lsan_ignore_object",
    "__interceptor_abort", "__pthread_kill_implementation", "__GI_raise", "__GI_abort",
)


def _libfuzzer_log(kind: str, frames: tuple[str, ...]) -> str:
    lines = [f"ERROR: libFuzzer: {kind}"]
    lines.extend(f"    #{index} 0x{0x1000 + index:x} in {frame}" for index, frame in enumerate(frames))
    return "\n".join(lines) + "\n"


class CrashTriageTests(unittest.TestCase):
    def test_asan_overflow_cwe_follows_access_direction(self):
        write = parse_sanitizer_report(_ASAN_WRITE)
        self.assertEqual(write.crash_type, "heap-buffer-overflow")
        self.assertEqual(write.suspected_cwe, "CWE-122")
        self.assertEqual(write.access, "WRITE")

        read = parse_sanitizer_report(_ASAN_WRITE.replace("WRITE", "READ"))
        self.assertEqual(read.suspected_cwe, "CWE-125")

    def test_use_after_free_and_ubsan_and_leak_classification(self):
        self.assertEqual(parse_sanitizer_report(_UAF).suspected_cwe, "CWE-416")

        ubsan = parse_sanitizer_report(
            "/src/m.c:12:9: runtime error: signed integer overflow: 2147483647 + 1 ..."
        )
        self.assertEqual(ubsan.crash_type, "signed-integer-overflow")
        self.assertEqual(ubsan.suspected_cwe, "CWE-190")

        leak = parse_sanitizer_report(
            "==7==ERROR: LeakSanitizer: detected memory leaks\n    #0 0x1 in xmalloc /a.c:3\n"
        )
        self.assertEqual(leak.crash_type, "memory-leak")
        self.assertEqual(leak.suspected_cwe, "CWE-401")

    def test_segv_distinguishes_null_from_wild_access(self):
        null = parse_sanitizer_report(
            "==5==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000\n"
            "    #0 0x1 in deref /x.c:9\n"
        )
        self.assertEqual(null.crash_type, "null-dereference")
        self.assertEqual(null.suspected_cwe, "CWE-476")

        wild = parse_sanitizer_report(
            "==5==ERROR: AddressSanitizer: SEGV on unknown address 0x5f2a\n"
            "WRITE of size 4 at 0x5f2a\n    #0 0x1 in w /x.c:9\n"
        )
        self.assertEqual(wild.suspected_cwe, "CWE-787")

    def test_unrecognized_text_returns_none(self):
        self.assertIsNone(parse_sanitizer_report("just some log line\n"))
        self.assertIsNone(parse_sanitizer_report(""))

    def test_signature_is_build_independent_and_dedupes(self):
        # The same bug reported with different addresses must share a signature.
        shifted = _ASAN_WRITE.replace("0x4a1b2c", "0xdeadbeef").replace("0x60200011", "0x999")
        first = parse_sanitizer_report(_ASAN_WRITE)
        second = parse_sanitizer_report(shifted)
        self.assertEqual(first.signature, second.signature)

        buckets = deduplicate_reports([first, second, parse_sanitizer_report(_UAF)])
        self.assertEqual(len(buckets), 2)
        self.assertEqual(buckets[0].count, 2)
        self.assertEqual(buckets[0].crash_type, "heap-buffer-overflow")

    def test_reports_without_stack_symbols_do_not_group_by_type_alone(self):
        first = parse_sanitizer_report("/src/one.c:7:5: runtime error: division by zero")
        second = parse_sanitizer_report("/src/two.c:8:9: runtime error: division by zero")
        buckets = deduplicate_reports([first, second, first])
        self.assertEqual([bucket.count for bucket in buckets], [2, 1])

    def test_deadly_signals_at_two_abort_lines_form_two_groups(self):
        log = _libfuzzer_log(
            "deadly signal",
            _RUNTIME_FRAMES + (
                "check_record /app/src/record.cc:18:4",
                "read_config /app/src/config.cc:22",
                "load /app/src/load.cc:7",
            ),
        )
        first = parse_sanitizer_report(log)
        second = parse_sanitizer_report(log.replace("record.cc:18:4", "record.cc:30:4"))
        self.assertEqual(len(deduplicate_reports([first, second])), 2)
        self.assertEqual(first.user_frames, ("check_record (record.cc:18)", "read_config (config.cc:22)", "load (load.cc:7)"))
        self.assertEqual(second.user_frames[0], "check_record (record.cc:30)")
        self.assertIsNone(first.suspected_cwe)
        self.assertIsNone(second.suspected_cwe)

    def test_timeout_uses_the_first_three_user_frames_even_after_a_long_runtime_stack(self):
        frames = (
            "check_record /app/record.cc:18", "parse /app/record.cc:32",
            "load /app/load.cc:7", "entry /app/main.cc:3",
        )
        first = parse_sanitizer_report(_libfuzzer_log("timeout", _RUNTIME_FRAMES * 4 + frames))
        second = parse_sanitizer_report(_libfuzzer_log("timeout", _RUNTIME_FRAMES + frames[:3] + ("other_entry",)))
        self.assertEqual(first.user_frames, ("check_record (record.cc:18)", "parse (record.cc:32)", "load (load.cc:7)"))
        self.assertEqual(first.signature, second.signature)
        self.assertEqual(first.crash_type, "timeout")

    def test_deadly_signal_cwe_requires_assertion_evidence(self):
        for symbol in ("__GI___assert_fail", "ucrtbase.dll!_wassert()"):
            with self.subTest(symbol=symbol):
                report = parse_sanitizer_report(
                    _libfuzzer_log("deadly signal", _RUNTIME_FRAMES + (symbol, "check_config")),
                )
                self.assertEqual(report.suspected_cwe, "CWE-617")
                self.assertEqual(report.user_frames, ("check_config",))
        report = parse_sanitizer_report(
            "Assertion 'config_ready' failed.\n" + _libfuzzer_log("deadly signal", _RUNTIME_FRAMES),
        )
        self.assertEqual(report.suspected_cwe, "CWE-617")
        self.assertTrue(report.signature.startswith("fatal-signal|text:"))

    def test_nul_content_is_rejected_with_or_without_utf16_bom(self):
        for encoding in ("utf-8", "utf-16"):
            with self.subTest(encoding=encoding), self.assertRaisesRegex(CrashTriageError, "binary"):
                classify_report_snapshot(CrashReportSnapshot("test.log", (_ASAN_WRITE + "\0").encode(encoding)))

    def test_record_crash_kwargs_bridges_to_the_fuzzing_workspace(self):
        report = parse_sanitizer_report(_ASAN_WRITE)
        kwargs = report.record_crash_kwargs()
        self.assertEqual(set(kwargs), {"crash_type", "signature"})
        self.assertEqual(kwargs["crash_type"], "heap-buffer-overflow")


if __name__ == "__main__":
    unittest.main()
