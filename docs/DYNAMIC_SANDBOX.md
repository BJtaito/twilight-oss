# Windows Sandbox 격리 동적 분석

TWILIGHT `a43`부터 PE EXE와 DLL을 Host에서 직접 실행하지 않고 Windows
Sandbox 일회성 VM에서 제한된 시간 동안 관찰한다. 정적 분석 결과가 기능 후보를 보여준다면,
이 단계는 실제 실행에서 나타난 Process·File·Registry·TCP Endpoint 관찰값을 시간순으로
연결하기 위한 기반이다. `a44`는 선택형 Sysmon 수집기로 짧은 Process와 저수준 Event를
ProcessGuid 계보에 연결한다. `a45`는 이 계보와 Event를 Process별로 탐색하고 설명 가능한
행위 규칙·위험 점수·ATT&CK 후보로 정리한다. `a46`는 Finding의 직접 근거 Event를 관찰
시각순으로 다시 연결해 통합 HTML 조사 보고서와 Dynamic Session에 표시한다.

## 실행 조건

- Windows 10 또는 Windows 11에서 Windows Sandbox 기능이 설치되어 있어야 한다.
- GUI의 `Windows Sandbox 동적 실행`과 `격리 대상 실행 승인`을 모두 선택해야 한다.
- CLI는 `--dynamic-sandbox --approve-dynamic-execution` 두 옵션을 모두 요구한다.
- Sysmon 정밀 추적은 `--dynamic-sysmon --accept-sysmon-eula` 또는 같은 이름의 GUI 선택을
  추가로 요구한다.
- 지원 대상은 현재 `.exe`와 `.dll`이다. DLL은 Export를 추측해 호출하지 않고 별도
  PowerShell Process에서 `LoadLibraryW`로 적재해 `DllMain` 관찰 기회를 제공한다.

TWILIGHT는 Windows 기능을 자동 활성화하거나 관리자 설정을 바꾸지 않는다. 설치 상태는
`twilight doctor`의 `isolation_backends`에서 읽기 전용으로 확인한다.

Microsoft 공식 설치·설정 문서:

- <https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-install>
- <https://learn.microsoft.com/windows/security/application-security/application-isolation/windows-sandbox/windows-sandbox-configure-using-wsb-file>
- <https://learn.microsoft.com/sysinternals/downloads/sysmon>
- <https://learn.microsoft.com/windows/security/operating-system-security/sysmon/sysmon-events>

## Host 노출 최소화

세션은 `workspaces/dynamic/<session-id>`에 생성된다.

- 원래 대상의 Parent Folder는 공유하지 않는다.
- `input`에는 SHA-256을 기록한 대상 복사본과 TWILIGHT Bootstrap만 두고 읽기 전용 Mapping한다.
- `output`은 해당 세션 전용 빈 Folder만 읽기·쓰기 Mapping한다.
- Sandbox 안에서 다시 `C:\Twilight\Local`로 복사한 뒤 실행한다.
- Network, Clipboard, Audio input, Video input, Printer redirection과 vGPU는 기본 차단한다.
- Protected Client를 켜 추가 AppContainer Isolation을 사용한다.
- Memory는 4096 MiB, 관찰 시간은 5~300초로 제한한다.

Windows Sandbox의 Writable Mapped Folder는 Sandbox Process가 Host의 그 Folder를 변경할 수
있다. 따라서 출력 폴더에는 실행 전 아무 자료도 두지 않으며, 수집된 `result.json`은 크기,
Schema, Session ID와 행 수를 확인한 뒤에도 `trusted: false`인 관찰값으로만 사용한다.

## 수집 범위

- 실행 시작, 종료 코드와 시간 제한 종료
- 500ms Process Snapshot에서 새로 관찰된 PID·Parent PID·Image·Command line
- Sandbox 전체의 새로운 TCP Listen·SYN_SENT·Established Endpoint
- 사용자 Profile, ProgramData와 Temp의 실행 전후 File 생성·변경·삭제
- HKCU/HKLM `Run`·`RunOnce` 값 생성·변경·삭제
- 사용자 취소, 시작 실패, Timeout과 결과 검증 실패

## Sysmon 정밀 수집

TWILIGHT는 Sysmon을 내려받거나 Host에 설치하지 않는다. `Sysmon64.exe`, `Sysmon.exe` 또는
`Sysmon64a.exe`를 PATH·일반 설치 위치·`TWILIGHT_SYSMON` 환경 변수에서 실행하지 않고
탐색한다. 선택과 EULA 동의가 모두 있을 때만 다음 작업을 수행한다.

- 실행 파일과 제한 설정 XML을 세션 전용 Read-only Input에 복사하고 SHA-256을 Manifest에 기록
- Sandbox Local Folder로 다시 복사한 뒤 `-accepteula -i`로 일회성 설치
- Process Create/Terminate, Network, DNS, File, Registry, 비표준 DLL/Image Load, Remote Thread,
  Process Access, Named Pipe, WMI와 Process Tampering Event 수집
- Root PID와 ProcessGuid·ParentProcessGuid로 Target Process Tree에 연결된 Event를 우선 보존
- 최대 20,000개 원시 Event를 검사하고 관련 Event 5,000개까지만 결과에 포함
- 결과 수집 뒤 `-u force`로 제거하고 Sandbox 종료

FileBlock Event는 대상 동작을 바꿀 수 있으므로 설정하지 않는다. Sysmon 시작·Event Log 읽기
또는 제거가 실패해도 대상 관찰 전체를 실패시키지 않고 기존 500ms Process/TCP 표본과
File·Registry 전후 비교를 유지한다. `source=sysmon`, `source=snapshot`, `source=collector`를
통해 같은 Timeline 안에서 근거 출처를 구분한다.

Image Load 폭증을 줄이기 위해 `System32`, `SysWOW64`, `WinSxS`에서 적재된 표준 Windows
모듈은 설정 단계에서 제외한다. Target과 Child Process가 다른 위치에서 적재한 DLL은
ProcessGuid에 연결해 보존한다.

`Dynamic Session` 화면은 상태·격리 설정과 Timeline을 표시하며 원본 `session.json`, `.wsb`,
Bootstrap, `result.json`은 세션 폴더에 남긴다. 저장된 분석 이력을 열어도 이 결과를 함께
복원한다.

## Process Tree와 행위 해석

TWILIGHT는 PID만 사용하지 않고 Sysmon의 `ProcessGuid`, `ParentProcessGuid`를 우선 사용해
PID 재사용에 덜 취약한 Process Tree를 만든다. Tree에서 한 Process를 선택하면 해당 Process가
Source·Target·Parent로 연결된 DLL/Image Load, File, Registry, DNS, Network, Named Pipe,
Process Access Event와 우선 조사 근거만 Timeline에 남는다. Sysmon이 없으면 PID 기반 Snapshot
계보로 대체하지만 신뢰도를 낮게 표시한다.

현재 규칙은 다음처럼 직접 관찰된 행위에만 ATT&CK 후보를 붙인다.

- CreateRemoteThread·주입 가능한 Process Access·ProcessTampering: Process Injection 후보
- LSASS에 VM Read 접근: OS Credential Dumping 후보
- WMI Filter·Consumer·Binding 생성: WMI Event Subscription 후보
- Run·RunOnce Registry와 Startup Folder 변경: Logon Autostart 후보
- Service `ImagePath` 변경: Windows Service 후보
- Alternate Data Stream 생성: NTFS File Attributes 후보
- Encoded PowerShell, Cmd·WScript, Mshta·Regsvr32·Rundll32 생성: Script·Proxy Execution 후보

각 Finding은 Severity, Confidence, ProcessGuid, Source, Sysmon Event ID·Record ID와 원본 Timeline
Index를 보존한다. 전체 점수는 가장 높은 Finding Weight에 나머지 Weight의 20%를 더하고 100에서
제한한다. 따라서 점수는 조사 우선순위이지 악성 확률·침해 확정·자동 차단 정책이 아니다.

## 관찰 근거 흐름과 통합 보고서

`attack_chain`은 규칙 Finding의 `evidence_event_indexes`를 원본 Event 시각으로 정렬한다. 각
단계에는 행위 단계 후보, ProcessGuid, PID, 대상, ATT&CK 후보, 이유와 원본 Event Index가 남는다.
인접 단계는 다음 관계만 표현한다.

- 같은 Process에서 뒤이어 관찰됨
- Parent 다음 Child Process에서 관찰됨
- Child 다음 Parent Process에서 관찰됨
- Process 관계 없이 시간상 인접함

모든 Edge는 `causal: false`다. 즉 실제 공격자가 앞 단계를 원인으로 다음 단계를 수행했다고
확정하지 않는다. Event 시각이 없으면 원본 수집 순서만 보조값으로 쓰고 `순서 미확인`으로
보고한다. GUI에서 Process를 선택하면 이 흐름도 같은 Process 기준으로 좁혀진다.

GUI의 `HTML 보고서`·`JSON 근거`와 CLI `--html-report`·`--json-report`는 Plugin 실행 여부와
관계없이 사용할 수 있다.
보고서는 정적 Quick Triage, 동적 행위·Process Tree·관찰 근거 흐름, Plugin 실행, Network
Evidence와 분석 한계를 사용 가능한 만큼 포함한다. 외부 자산과 Script가 없는 독립형 HTML이며
관찰 문자열은 HTML Escape한다. JSON 근거 문서는 분석 원본 구조와 보고서 범위·면책 정보를
함께 보존한다.

행위 연결 기준:

- <https://attack.mitre.org/techniques/T1055/>
- <https://attack.mitre.org/techniques/T1546/003/>
- <https://attack.mitre.org/techniques/T1547/001/>
- <https://attack.mitre.org/techniques/T1564/004/>
- <https://attack.mitre.org/techniques/T1059/001/>
- <https://attack.mitre.org/techniques/T1218/011/>

## 해석 한계

- Sysmon을 사용하지 못한 세션에서는 500ms 사이에 생성·종료된 짧은 Process가 누락될 수 있다.
- Sysmon은 설정에서 활성화한 Event만 기록하며 자체적으로 악성 여부나 Alert를 판단하지 않는다.
- Sandbox Background Event가 섞일 수 있어 ProcessGuid·PID·부모 계보를 함께 확인해야 한다.
- TCP Snapshot은 Sandbox 전체 관찰이므로 PID와 Process 계보를 확인해야 대상 행위로 연결할 수 있다.
- File과 Registry는 제한된 위치의 전후 비교이며 모든 I/O를 Hook하지 않는다.
- Network 차단 상태에서 연결이 없다는 사실은 대상에 통신 기능이 없다는 뜻이 아니다.
- DLL에 필요한 Dependency가 없거나 Architecture가 맞지 않으면 `LoadLibraryW`가 실패할 수 있다.
- Sandbox·VM 감지, 사용자 입력 대기, 지연 실행과 Runtime 복호화로 행위가 나타나지 않을 수 있다.
- 관찰 대상이 Writable Result Mapping을 변조할 수 있어 Telemetry 무결성을 증명하지 않는다.
- ATT&CK 연결은 관찰 규칙 후보이며 정상 관리 도구·설치 프로그램도 같은 Event를 만들 수 있다.
- 규칙에 맞는 Event가 없다는 사실은 안전 판정이 아니며, 수집 범위 밖 행위와 지연 실행이 남는다.

별도 VM Agent와 ETW 기반 File Read/Write·Thread·Handle Event 수집은
`0.1.0a68`에서 구현했다. Profile·Adapter Attestation·원시 JSONL 보존과 외부
신뢰 경계는 [VM Agent ETW 격리 동적 수집](VM_AGENT_ETW.md)을 참조한다.
`0.1.0a69`의 별도 승인형 Guest Observer와 정적·동적 같은 기법군 상관은
[격리 동적 Anti-Debug 관찰](DYNAMIC_ANTI_DEBUG.md)을 참조한다.
