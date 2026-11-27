# 격리 동적 Anti-Debug 관찰

TWILIGHT `0.1.0a69`는 a68 VM Agent 경계 안에서 별도 Guest Observer가 보고한
Anti-Debug 관련 런타임 관찰을 보존한다. 이 기능은 정적 지표를 “실행 확인”으로
바꾸지 않고, 같은 기법군의 독립 근거가 함께 보였는지만 설명한다.

## 선택과 승인

동적 Anti-Debug 관찰은 다음 조건을 모두 만족해야 한다.

- 로컬 PE EXE 또는 DLL이다.
- `--dynamic-vm-agent`와 측정된 `--vm-agent-profile`을 선택했다.
- 대상 격리 실행을 `--approve-dynamic-execution`으로 승인했다.
- Guest Observer의 교란 가능성을 이해하고 `--dynamic-anti-debug`와
  `--approve-dynamic-anti-debug`를 함께 선택했다.

Observer 선택은 Analysis Policy의 Capability로 저장할 수 있지만 두 실행 승인은
저장·복원되지 않는다. Windows Sandbox에서는 이 기능을 사용할 수 없다.

```powershell
twilight analyze .\sample.exe `
  --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution `
  --dynamic-anti-debug `
  --approve-dynamic-anti-debug `
  --dynamic-duration 30 `
  --workspace .\workspaces
```

## Adapter 계약

선택 시 준비 점검은 기존 ETW 조건과 함께 다음 Capability를 요구한다.

```text
ADAPTER probe --profile PROFILE --snapshot SNAPSHOT --collector etw --json \
  --capability anti-debug-observation
```

실행 명령에는 a68의 `request.json`·`attestation.json`을 바꾸지 않고 다음 두 경로를
추가한다.

```text
ADAPTER run ... \
  --anti-debug-request anti-debug-request.json \
  --anti-debug-attestation anti-debug-attestation.json
```

따라서 기존 a68 ETW Request·Attestation schema `1.0`은 그대로다. 새 Observer
문서는 각각 독립 schema `1.0`이며 VM Agent Result만 additive schema `1.1`로
올라간다. Result `1.0`은 읽기 호환으로 유지한다.

## 원시 관찰 계약

Guest Agent는 `output/anti-debug-observations.jsonl`에 한 줄 한 관찰을 UTF-8
JSON으로 기록한다. 각 행은 `sequence`, `timestamp`, `action`을 필수로 갖고
Process·PID/TID·ProcessGuid·API·Outcome·Status·Target·Detail과 최대 32개
추가 Field를 선택적으로 갖는다.

허용 Action은 다음 12개뿐이다.

| Action | 기법군 |
|---|---|
| `debugger_presence_queried` | Debugger presence |
| `process_debug_information_queried` | Native process debug query |
| `thread_hide_requested` | Thread hide/context |
| `thread_context_queried` | Thread hide/context |
| `debug_registers_queried` | Hardware debug register |
| `debug_output_emitted` | Debug output/exception |
| `exception_raised` | Debug output/exception |
| `breakpoint_instruction_executed` | Debug output/exception |
| `timing_source_queried` | Timing |
| `debugger_process_enumerated` | Environment enumeration |
| `debugger_window_searched` | Environment enumeration |
| `peb_debug_field_read` | PEB debug state |

알 수 없는 Action·최상위 필드, 역행 Sequence, 잘못된 형식은 원시 JSONL에는
남지만 정규화 View와 Finding에서는 제외한다. 사용자 정의 이름을 Anti-Debug
기법으로 자동 승격하지 않는다.

## Attestation과 무결성

Observer Attestation은 다음을 Request와 일치시켜야 한다.

- Request Digest, Target SHA-256, Profile, Snapshot
- Agent Version과 Agent SHA-256
- Network Mode
- Snapshot 복원과 원본 Target 미마운트
- Observer 이름 `guest-anti-debug-observer`
- Observer 시작·종료
- Raw 상대 경로·SHA-256·Byte 수·관찰 수

실행 후 a68 Request, Anti-Debug Request, Staging Target과 Adapter Digest를 모두
다시 확인한다. 절대 경로, `..`, 중간 Symbolic Link, Session 밖 파일, 이미 존재하는
Result 경로는 거부한다.

## 상한과 결과

- Request·Attestation: 각각 최대 1 MiB
- 원시 JSONL: 최대 16 MiB, 20,000행, 한 행 32 KiB
- 정규화 관찰: 최대 2,000건
- 추가 Field: 행당 최대 32개, 값당 최대 2,048자
- 관찰 시간: 기존 VM Agent와 같은 5–300초

세션에는 `anti-debug-request.json`, `anti-debug-attestation.json`,
`anti-debug-result.json`, 원시 JSONL을 보존한다. Result는 Action을 기법군별로
묶어 T1622 Debugger Evasion 조사 후보를 만들고, 기존 정적 Indicator ID가 명시적으로
같은 기법군일 때만 `same-family-observed` 상관을 기록한다.

## 해석 경계

- Guest Observer·Adapter·Hypervisor·Snapshot·Agent는 외부 신뢰 경계다.
- Observer는 Timing, Exception 처리, Thread Scheduling과 대상 분기를 바꿀 수 있다.
- API Query나 PEB·Register 접근 관찰은 Debugger 탐지 성공을 뜻하지 않는다.
- Thread Hide 요청이나 Exception 관찰은 우회 효과 또는 악성 의도를 뜻하지 않는다.
- 정적·동적 같은 기법군은 두 근거가 공존했다는 뜻이며 인과관계가 아니다.
- 관찰 부재는 Anti-Debug 부재, 미실행, 미관찰 또는 안전성을 뜻하지 않는다.
- CI는 가짜 Adapter로 Protocol·Digest·Attestation·상한·경로를 검증한다. 실제
  Guest Instrumentation과 대상 교란 정도는 운영 Windows VM Lab에서 수동 검증한다.
