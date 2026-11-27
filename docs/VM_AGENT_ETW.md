# VM Agent ETW 격리 동적 수집

TWILIGHT `0.1.0a68`부터 사용자가 관리하는 깨끗한 Windows VM Snapshot과 Guest
Agent를 통해 File Read/Write·Thread·Handle ETW를 수집한다. TWILIGHT는
hypervisor나 VM 이미지를 설치·수정하지 않고, Host에서 임의의 전역 ETW Session을
시작하지 않는다.

## 실행 경계

- PE EXE·DLL만 지원하며 매 실행마다 `격리 대상 실행 승인`이 필요하다.
- Windows Sandbox와 VM Agent는 한 분석에서 동시에 선택할 수 없다.
- 원본 파일은 VM에 마운트하지 않는다. `dynamic/<session-id>/input/`의 검증 복사본만
  Adapter에 전달한다.
- Network는 기본 `disabled`이며 별도로 요청·승인한 실행만
  `enabled_by_request`를 사용한다.
- Profile의 Adapter 파일은 실행 전에 SHA-256을 다시 계산한다.
- Adapter가 반환한 Attestation은 Request Digest, Target SHA-256, Profile,
  Snapshot, Agent Version/SHA-256, Network Mode, ETW 시작·종료, 원본 미마운트,
  Snapshot 복원을 모두 일치시켜야 한다.
- Adapter 실행 뒤 Request JSON을 다시 읽어 canonical SHA-256이 바뀌지 않았는지
  확인한다.

Adapter·hypervisor·VM 이미지·Guest Agent의 진실성은 TWILIGHT 밖의 신뢰
경계다. Adapter Attestation은 계약상의 진술이며 TPM이나 하드웨어 기반 원격
증명이 아니다.

## Profile

Profile은 심볼릭 링크가 아닌 UTF-8 JSON 파일이며 최대 1 MiB다. 알 수 없는 필드,
지원하지 않는 Schema, 대문자 또는 잘못된 Digest, 누락된 Adapter, Adapter Digest
불일치는 거부한다. 상대 Adapter 경로는 Profile 파일 위치 기준이다.

```json
{
  "document_type": "twilight-vm-agent-profile",
  "schema_version": "1.0",
  "name": "malware-lab",
  "adapter": "TwilightVmAdapter.exe",
  "adapter_sha256": "<64 lowercase hex>",
  "profile": "windows-11-lab",
  "snapshot": "clean-v3",
  "agent_version": "1.0.0",
  "agent_sha256": "<64 lowercase hex>"
}
```

TWILIGHT는 다음 argv 계약만 사용하며 Shell을 호출하지 않는다.

```text
ADAPTER probe --profile PROFILE --snapshot SNAPSHOT --collector etw --json
ADAPTER run --profile PROFILE --snapshot SNAPSHOT --collector etw \
  --request REQUEST.json --attestation ATTESTATION.json
ADAPTER cancel --profile PROFILE --request REQUEST.json
```

`probe`는 VM·Snapshot·ETW 준비 여부만 확인하고 Target을 실행하면 안 된다.
`run`은 Request가 지정한 세션 전용 Input/Output만 교환해야 한다. `cancel`은
협력적 취소이며 Host는 Adapter Process Tree도 제한 시간에 맞춰 종료한다.

`0.1.0a69`의 선택형 Guest Anti-Debug Observer를 함께 사용할 때만 `probe`에
`--capability anti-debug-observation`을 붙이고 `run`에 별도
`--anti-debug-request`·`--anti-debug-attestation` 경로를 전달한다. a68
Request·Attestation schema `1.0`은 바꾸지 않는다. Observer의 별도 승인·원시
관찰·상한·해석 계약은 [격리 동적 Anti-Debug 관찰](DYNAMIC_ANTI_DEBUG.md)을
참조한다.

## 원시 이벤트 계약

Agent는 `output/etw-events.jsonl`에 한 줄 한 Event인 UTF-8 JSON을 기록한다.
Attestation의 상대 경로·SHA-256·Byte 수·행 수가 실제 파일과 모두 같아야 한다.
절대 경로, `..`, 심볼릭 링크, Session 밖 경로는 거부한다.

지원하는 Category와 Action은 다음뿐이다.

| Category | Action |
|---|---|
| `process` | `process_created`, `process_terminated` |
| `file` | `file_read`, `file_written` |
| `thread` | `thread_started`, `thread_ended` |
| `handle` | `handle_created`, `handle_closed`, `handle_duplicated` |

각 행은 `sequence`, `timestamp`, `provider`, `event_id`, `category`, `action`을
필수로 가진다. PID/TID, ProcessGuid, Parent, Target, Byte 수, Status, Access,
Handle, Object Type과 최대 32개 추가 Field를 선택적으로 기록한다. 알 수 없는
최상위 필드나 잘못된 형식은 원시 JSONL에는 남지만 정규화 View에서는 제외되고
`completed_with_rejections`로 표시된다.

## 상한과 보존

- Profile·Request·Attestation: 각각 최대 1 MiB
- 실행 Target: 1 byte–512 MiB
- 원시 JSONL: 최대 64 MiB, 100,000행, 한 행 64 KiB
- GUI·행위 규칙 정규화: 최대 10,000 Event
- 관찰 시간: 5–300초
- Adapter 시작 여유: 30–300초

`session.json`, `request.json`, `attestation.json`, `result.json`과 원시 JSONL을
세션 폴더에 보존한다. Profile·Session·Request·Attestation은 Evidence Compatibility
Schema `1.0`, Result는 additive Schema `1.1`에 등록되어 독립적으로 검사할 수 있다.
Result `1.0`도 읽기 호환이며 원시 JSONL은 `result.json.etw.raw_sha256`으로 연결한다.

## CLI

```powershell
twilight analyze .\sample.exe `
  --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution `
  --dynamic-duration 30 `
  --workspace .\workspaces
```

Network가 꼭 필요한 소유·허가 범위 실행만 `--dynamic-network`를 추가한다.
Profile 경로와 실행 승인은 Policy에 저장되지 않으며 재실행 때 다시 제공해야 한다.

## 해석 한계

- ETW Event는 Guest가 회피·중단·변조할 수 있는 관찰 자료다.
- File Read/Write·Thread·Handle Event는 악성 행위, 취약점 또는 인과관계의 확정이 아니다.
- Handle Target과 Object Type은 Provider·Windows Version·권한에 따라 비거나 다를 수 있다.
- 짧은 세션, 지연 실행, 사용자 입력 대기, VM/Debugger 탐지로 행위가 나타나지 않을 수 있다.
- Network 차단 중 연결 부재는 통신 기능 부재나 안전성을 뜻하지 않는다.
- CI는 가짜 Adapter로 Protocol·Digest·Attestation·경로·상한 계약을 검증한다.
  실제 hypervisor·Snapshot·ETW 수집은 운영자가 관리하는 Windows Lab에서 별도로
  수동 검증해야 한다.
