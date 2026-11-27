# TWILIGHT Desktop GUI

TWILIGHT의 최종 사용자 화면은 Windows Desktop GUI다. CLI는 자동화, Script, CI와 문제 진단을 위해 함께 유지한다. 두 인터페이스는 같은 Python Application Service와 C 네이티브 Scanner를 호출하므로 분석 정책과 결과 Schema가 갈라지지 않는다.

## 기술 구성

- PySide6 Qt Widgets: Windows Desktop Shell
- Qt Worker Thread와 Signal: 분석 중 UI 응답성 유지
- Python Application Service: File·URL 분류와 통합 Pipeline 실행
- C Native Core: 대용량 파일 Scan과 PE 분석
- Qt WebEngine: 자체 HTML·SVG Surface Map을 앱 내부에서 표시

PySide6는 GUI 선택 의존성이므로 CLI만 사용할 때는 설치할 필요가 없다.

```powershell
py -m pip install -r requirements/gui.lock
py -m pip install --no-deps --no-build-isolation -e .
twilight-gui
```

## 현재 화면

- 파일 선택 또는 URL 직접 입력
- 권장 Plugin, Site Map, Network, Active Risk, Private Target 승인
- 정책과 분리된 매 실행 WSL2·Docker·VM 격리 Executor 승인
- Crawl Page·Depth 제한과 Workspace 선택
- Background 분석 실행과 진행 상태
- 개요·리버싱·웹·네트워크·사건 조사·실행 상태로 나뉜 분석 탐색기 트리
- 함수별 Ghidra 실제 C 의사코드 또는 명시적 정적 근사·Assembly·XREF를 동기화하는 CTF Workspace
- 전체화면·CTF 집중·도구 화면 전환 뒤에도 사용자가 정한 Sidebar 비율을 현재 창 크기에 맞춰 복원
- Block·Function·String·Import/Export XREF에서 CTF Workspace로 왕복하는 Interactive CFG
- 별도 실행 승인을 요구하는 Windows Sandbox Dynamic Session과 행위 Timeline
- 측정 Profile과 별도 실행 승인을 요구하는 VM Agent ETW File I/O·Thread·Handle Timeline
- 별도 EULA 동의를 요구하는 Sandbox 내부 Sysmon 정밀 추적과 Source별 Event 표시
- ProcessGuid Parent/Child Tree, Process별 Event 필터와 근거가 연결된 ATT&CK 행위 후보
- 사건 추가 순서의 근거 변화를 보여주는 Progression·Indicator Changes와 수동 Pivot Queue
- 사건 원본 SHA-256 범위와 조사 View를 함께 보존하는 HTML·JSON Case Handoff

Attack Graph는 Endpoint와 연결선을 깊이별로 배치하고 최소 위험도 필터, High·Critical 경로 강조와 Node 상세 보기를 제공한다. Renderer는 외부 CDN·Remote URL·Local File 접근을 사용하지 않으며, Content Security Policy nonce와 안전한 JSON escaping을 적용한다.

Network, Active Risk, WSL2·Docker·VM Executor 승인은 GUI에서도 자동 선택하지 않는다.
사용자가 Check한 값이 그대로 `AnalysisRequest`에 전달된다. `Analysis Activity`는 승인
여부와 별개로 Active 및 격리 플러그인이 실제 Process 실행 단계에 진입했는지,
차단·미설치·실패했는지를 플러그인별로 표시한다. 승인을 켰지만 해당 플러그인을 선택하지
않은 경우도 명시한다.

## 플러그인·도구 설치

`플러그인·도구 설치` 탭은 내장 Plugin의 설치 방식과 실행 엔진 무결성 상태를 표시한다.
관리 설치 가능 항목은 고정된 공식 GitHub Release만 사용자의 명시적 확인 뒤 다운로드하고
SHA-256을 검증한다. 수동 항목은 공식 설치 안내를 열며, 설치 후 자동 실행은 없다. 검증된 설치만
다음 분석에서 명시적으로 선택할 수 있고, 선택값은 `AnalysisRequest.plugin_ids`로
전달된다. 설치 다운로드는 별도 Qt Thread에서 실행되며 고정 GitHub Release 주소와
버전을 사용자에게 보여준 후 승인을 받는다.

표에는 Plugin Runtime과 WSL2·Docker·VM Executor 준비 상태도 표시한다. Host Tool
Manager는 비호스트 도구를 설치하거나 검증하지 않는다. 그 도구는 선택한 WSL2 배포판,
고정 Docker image 또는 VM Snapshot 안에 미리 준비해야 한다.

설치 시 실행 파일과 전체 파일 Inventory의 SHA-256을 기록하고 `무결성 확인`으로
다시 검사한다. GUI는 upstream digest가 없는 Release asset을 임의로 신뢰하는 선택지를
제공하지 않는다.

## 진행률, 취소와 분석 이력

GUI Worker는 1차 분석, 각 Plugin 실행, Web Surface Map 수집 단계를 상태 표시줄과
진행률 막대에 전달한다. `일시정지`는 현재 단일 작업이 끝난 후 다음 Plugin·HTTP 요청·
Pipeline 단계 직전에서 대기하며 `계속`으로 재개한다. 외부 분석 도구를 OS 수준에서
강제로 Suspend하지 않으므로 도구 상태와 출력 파일을 손상시키지 않는다.

`분석 정지`는 Plugin 자식 Process Tree를 종료하고 다음 HTTP 요청이나 Pipeline 단계가
시작되지 않도록 하는 협력적 취소다. 이미 진행 중인 단일 네트워크 요청은 해당 요청의
Timeout까지 기다릴 수 있다.

Attack Graph의 `경로 그룹` 필터는 URL의 첫 번째 Path 구간(`/api`, `/admin` 등)을
자동 추출해 큰 Surface Map에서 관심 영역만 좁혀 볼 수 있게 한다. 심각도 필터와 함께
적용되며 현재 표시 Endpoint 수를 함께 보여준다.

완료·실패·취소 결과는 선택한 Workspace의 `history` 폴더에 원자적으로 JSON 저장된다.
손상된 기록은 이력 목록과 재분석 비교에서 건너뛰며 Recovery Center에 집계된다.
`분석 이력`에서 최근 100개 작업을 확인한다. 완료 이력을 열면 저장된 결과를 다시 Typed
Model로 복원해 Summary뿐 아니라 CTF Workspace, Disassembly, Code Flow, XREF,
Packet Analysis와 Activity 화면까지 선택한 이력 기준으로 모두 교체한다.

파일 분석 완료 이력은 Quick Triage의 SHA-256을 상위 Metadata로 함께 저장한다. 같은 Digest의
파일을 다시 분석하면 가장 최근 완료 이력을 자동 기준선으로 선택해 `재실행 비교` 화면을
채운다. 파일명과 경로는 동일성 판단에 사용하지 않으며 URL과 Digest가 없는 이전 결과는 자동
비교하지 않는다.

비교 화면은 정적 Finding, 동적 행위, ATT&CK 후보, Domain, File, Registry를 신규·재관찰되지
않음·반복으로 나누고 신규 관찰을 Severity 순으로 표시한다. Sysmon 상태, Event 출처, Plugin과
Scanner 구성이 다르면 비교 신뢰도를 낮춘다. `재관찰되지 않음`은 수집 누락이나 실행 분기일 수
있으며 제거·해결을 뜻하지 않는다.

Workspace는 단순 출력 경로가 아니라 `history·runs·dynamic·fuzzing·cases·reports·exports`로 구성되는 사건
폴더다. `Workspace Home`에서 각 위치와 산출물 수를 확인하고 폴더를 직접 열 수 있다.
`workspace.sqlite3` schema 2는 이 일곱 영역의 상대 경로·상태·시각·대상과 원본
크기·수정시각·SHA-256만 보존하는 파생 카탈로그다. 통합 표에서 최근 History·Plugin run·
Dynamic session·Fuzz Job/Corpus/Crash·Case·Report·Export를 조회하고 행을 두 번 눌러
원본을 열 수 있다.
`SQLite 인덱스 다시 만들기`는 기본 10,000건 상한에서 새 DB를 만든 뒤 원자 교체하고,
`인덱스 원본 검증`은 모든 원본 SHA-256을 다시 계산한다. JSON·로그·캡처·보고서가 원본이며
SQLite 상태는 안전성·진위·보관 연속성을 증명하지 않는다.

`Fuzzing Workspace`는 Job 8열, Corpus 5열, 외부 Crash 7열 표를 제공한다. 현재 로컬
파일의 검증 복사본으로 Job을 구성하고, Corpus 입력을 SHA-256으로 중복 제거하며, 외부
Engine이 보고한 Crash input·signature와 상태 전환을 기록하고, 저장 파일 전체를 다시
해시할 수 있다. 외부 Job은 대상을 시작하거나 Crash를 재현·취약점으로 확정하지 않는다.
`내장 입력 테스트` 탭은 Job 없이 TWILIGHT 분석 설정, JSON 문서, CSV 표를 검사한다.
JSON·CSV는 기본 예제나 로컬 샘플을 선택할 수 있다. 생성한 입력의 예상·실제 결과와
실패 수를 보여주며 분석 설정과 샘플 파일은 그대로 둔다.

`리버싱 → YARA-X`는 [Awesome-Hacking](https://github.com/BJtaito/Awesome-Hacking)의 YARA
분야에서 골라 연동한 [YARA-X](https://github.com/VirusTotal/yara-x) 파일 규칙 검사 화면이다.
선택한 로컬 파일 또는 폴더를 UTF-8 `.yar`·`.yara` 규칙(최대 64 KiB)과 대조한다. `include`는
비활성화한다. `하위 폴더 포함`은 기본값이 꺼져 있고, 링크·재분석 지점과 선택한 규칙 파일은
폴더 검사 범위에서 제외된다. 파일마다 최대 32 MiB, 폴더마다 최대 256개 파일과 총 256 MiB,
탐색 항목 4,096개, 하위 폴더 8단계까지 검사한다. 규칙 컴파일 이후 파일별 대조 시간은 최대
5초이며 폴더 순회를 30초 안에 중단하기 위한 시간 상한도 적용한다.

폴더 결과는 상대 경로, 일치 여부, 검사하지 못한 사유를 표시한다. `일치 파일`이나 `오류·제외`로
필터링할 수 있으며 `결과 JSON 저장…`은 필터와 관계없이 전체 결과와 파일·규칙의 SHA-256을
저장한다. `검사 중단`을 누르면 현재 작업을 마친 뒤 부분 결과를 보여준다. CLI는 폴더 검사에서
`--folder`를 사용하고, `--recursive`는 하위 폴더를 포함한다.
일부만 검사된 경우 CLI는 부분 결과를 출력하고 `2`로 종료한다. 일치 여부만으로 파일의 악성
여부를 확정하지 않는다.

`PE Provenance → Authenticode Trust`는 별도 선택과 이번 실행의 Trust Store 조회 승인이
모두 있을 때만 채워진다. 선택형 온라인 Revocation은 인증서가 지시하는 OCSP/CRL
네트워크에 대한 두 번째 일회성 승인을 요구하며, 실행 종료 후 두 승인을 해제한다.
25열 표는 상태·Trusted·Signature·Chain·Revocation,
Embedded/Catalog Source와 Catalog Lookup·Algorithm·Member Tag, Adapter·Status Code·
후보 수·선택 Index·Inventory 완전성, Policy SHA-256, Primary Signer와 Timestamp Authority Identity,
Timestamp 상태·Signer 수, 전체/Secondary Signature 수와 인덱스 검증 상태를 표시한다.
정책 적용은 승인 Check를 항상 다시 해제한다. `trusted-offline`은 Revocation 미확인
경계를 유지하고, `trusted-current`도 Windows의 유효 Cache 재사용 가능성 때문에 실제
외부 OCSP/CRL 접속을 증명하지 않는다. 두 상태 모두 파일 안전성을 확정하지 않는다.

## 실행 상태 검증

`Evidence Compatibility`는 Workspace Index Status·List, Source Build Lock·Source Archive
Manifest·Source Build Report, Fuzzing 5종, Authenticode Verification과 Package Trust
Policy와 Trusted Update Check·Stage, Alpha Contract Freeze를 포함한 현재 38개 Evidence 계약을 표시하고 선택한 로컬
JSON을 수정 없이 검사한다.
`Package Health`는 Manifest 파일 Inventory와 함께 Source Build Lock Digest,
`windows-build` Dependency Digest, Inventory healthy, Installable, Release-ready,
Trust profile을 서로 분리해 표시한다. 선택형 Release Authenticode 검증은 Trust Store와
Revocation Network의 서로 다른 일회성 승인과 외부 Policy Digest를 받고 실행 뒤 두
승인을 즉시 지운다. 개발 무서명
패키지는 Inventory가 정상이면 설치할 수 있지만 Release-ready는 아니다. 이 표시는
정책에 고정된 Publisher/Timestamp Authority Subject·Certificate와 파일별 실제
Signer·Timestamp·Signature Inventory 대조도 상세에 표시한다. 최종 DLL·EXE 재현성,
직접 OCSP/CRL 접속, TSA의 현재 운영 상태나 파일 안전성을 증명하지 않는다.

같은 화면의 Trusted Update 영역은 Metadata Network·ZIP Download·Package Trust·
Package Revocation Network를 각각 이번 작업만 승인받는다. Release 확인과 검증 Stage는
별도 Thread에서 실행되며 성공·실패 뒤 네 승인 Check를 모두 해제한다. Private Release 조회 Token은 현재 Process 환경에서만
읽고 화면·Evidence·파일에 저장하지 않는다. Stage 전에 `외부 Trust Policy SHA-256`에
같은 GitHub Release와 독립된 경로에서 받은 소문자 64자리 값을 입력해야 한다. Update
Check가 표시한 Release Metadata SHA-256도 별도로 검토해 Stage 입력란에 복사해야 한다.
정확한 GitHub Asset·Digest·독립 Policy Digest·Metadata Continuity·
Release-ready Package Health를 통과한 패키지만 사용자가 선택한 새 폴더에 남긴다.
설치·실행·재시작·권한 상승 버튼은 제공하지 않으며 Update Evidence JSON을 별도로
내보낼 수 있다.

## 내장 1차 디스어셈블

PE32·PE32+ x86/x64 파일은 Capstone 5 안정판 계열로 정적 선형 디스어셈블한다.
PE Header의 Image Base, Entry Point RVA, Section Virtual Address와 Raw Offset을 직접
검증해 Entry Point가 속한 실행 Section을 우선 처리한다. GUI `Disassembly` 탭은 다음을
표시한다.

- 가상 Address와 파일 Offset
- 원본 Instruction Bytes
- Mnemonic과 Operand
- Call, Return, Jump, 조건 Branch의 단순 분류
- Architecture, Entry Point, 상한 도달 여부

Entry Point가 실행 Section 뒤쪽에 있어도 이후 범위를 먼저 보존한 뒤 Section 시작부터
Entry Point 직전까지 이어서 분석한다. Section Segment별 1 MiB, 전체 50,000 Instruction
상한을 적용한다. 평면 Disassembly 표는 UI 응답성을 위해 처음 15,000개만 표시하고,
전체 디코딩 결과는 함수별 CTF Workspace·Code Flow·XREF 분석에 사용한다.

## CTF Workspace

`CTF Workspace`는 `.pdata`, Entry Point, TLS Callback과 Direct Call Target 함수 후보를
우선 조사·역할 식별·기타 디코딩·코드 미확보 그룹으로 나눈다. Entry Point, TLS,
입력/비교 API, CTF 검증 문자열, Review Queue 근거를 보수적 Score로 합쳐 조사 순서를
정하며 악성도나 취약점 심각도 점수로 사용하지 않는다.

b16의 화면은 CTF Workspace에 들어오면 분석 옵션 패널과 전체 분석 메뉴를 모두 접는
집중 모드를 기본 적용한다. 기본 청백색 라이트 테마와 남색 다크 테마를 상단 버튼으로
전환하며 두 테마 모두 Checkbox 상태를 명확히 구분한다. 시작 비율은
Functions/Strings/Imports 탐색기 22%·코드 78%, 의사코드 72%·하단 Context 28%다.
왼쪽 탐색기의 최대 폭 제한은 없으며 모든 Splitter를 조절하거나 `비율 초기화`로 되돌릴
수 있다. Assembly·전체 코드/Bytes·XREF·Copilot/Solver는 의사코드 아래 탭으로 배치한다.
`decoded_gap`·INT3/NOP 패딩·빈 함수·근거가 매우 낮은 후보는 기본 목록에서 숨기지만,
검색하거나 `패딩·빈 함수`를 켜면 원래 Evidence를 그대로 확인할 수 있다. 문자열·Import·
XREF·Assembly를 더블클릭하면 같은 주소 해석기와 뒤로/앞으로 기록을 사용하고, 목적지
명령어는 의사코드·함수 Assembly·주소순 전체 코드 표에서 주황색으로 강조된다.

함수를 선택하면 같은 범위의 Assembly, Import·Function·String XREF와 정적 의사코드
근사가 함께 바뀐다. 의사코드는 자주 쓰이는 mov·lea·산술·compare·branch·call·return을
읽기 쉬운 형태로 옮긴 것으로, Hex-Rays·Ghidra처럼 타입·변수·구조체·스택·최적화 흐름을
복원하는 디컴파일러가 아니다. 원본 Assembly 검증이 항상 필요하다.

Functions에서 F2 또는 우클릭으로 함수 별칭을 지정하고 Function·의사코드·Assembly에서
노랑·연두·하늘·분홍 형광 마커를 붙일 수 있다. 표시용 별칭과 주소 마커는 원래 분석
Evidence를 수정하지 않으며 선택 Workspace의 `annotations/<file-sha256>.json`에 원자적으로
저장된다. 파일 SHA-256이 다른 분석에는 자동 적용하지 않는다.

## 정적 안티 디버깅 분석

`Anti-Debug` 탭은 검증된 PE Import Table과 내장 디스어셈블 결과, 제한된 문자열 Scan을
결합한다. Import 표에는 DLL, 함수명·Ordinal, IAT RVA를 별도로 표시한다.

현재 분류하는 정적 지표:

- `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`
- `Nt/ZwQueryInformationProcess`, `Nt/ZwSetInformationThread`
- Thread Context와 Hardware Breakpoint 관련 API
- `OutputDebugString`, VEH·SEH·Exception 관련 API
- Timing API와 `RDTSC`·`RDTSCP`
- `INT3`, `INT 2D`, `ICEBP`
- x86 `FS:[0x30]`, x64 `GS:[0x60]` PEB 접근 후보
- DR0~DR7 Operand 접근 후보
- x64dbg, WinDbg, OllyDbg, IDA, Frida 등 도구명 문자열

각 결과는 Import·Instruction·String Category와 Low·Medium Confidence, 원본 주소·IAT
근거, 오탐 가능성을 함께 표시한다. 여러 독립 Category가 결합될 때만 Strong Candidate로
올라간다. Import 존재만으로 실제 호출을 확정하지 않는다.

정적 지표는 분석 범위 안에서만 유효하므로 `no-static-indicator`는 안티 디버깅 부재를
보장하지 않는다. 아래 심화 연결도 정적 후보를 강화하는 단계이지 런타임 행위의 확정은 아니다.

### 심화 정적 연결

- Capstone Operand Detail에서 Direct Branch와 x86-64 RIP-relative Indirect Slot을 계산한다.
- Call·Jump Target이 `Image Base + IAT RVA`와 일치하면 실제 IAT XREF 후보로 승격한다.
- PE TLS Directory와 Callback Array를 VA 기준으로 검증하고 Entry Point 이전 실행 위치를 기록한다.
- TLS Callback 시작 256바이트 범위의 Timing·Exception·System Call 명령을 조기 실행 근거로 결합한다.
- `GetProcAddress`, `LdrGetProcedureAddress`, `LoadLibrary`, `LdrLoadDll` Import를 동적 API 해석 능력으로 분류한다.
- Resolver와 `ROR/ROL`, `IMUL/CRC32`가 함께 보이면 API Hash Loop 후보로 분류한다.
- `SYSCALL`, `SYSENTER`, `INT 2E`를 Direct System Call 후보로 기록한다.

별도 `Code Flow → API Hash` 탭은 같은 함수 범위에 Rotate·Hash 산술과 역방향 분기 또는
Resolver XREF가 있는 경우에만 32-bit 상수를 고정 내장 Windows API 이름 사전과 대조한다.
`ror13-add` 두 변형, DJB2, FNV-1a, CRC32, SDBM, Jenkins OAAT의 정확한 입력 규칙과 사전
SHA-256을 기록하고, Hash 충돌은 하나를 선택하지 않고 모든 API 후보를 유지한다. 표는
주소·함수·상수·Algorithm·후보·Confidence·근거·명령어를 보이며 더블클릭하면 원본
Disassembly로 이동한다. 텍스트·Algorithm·Confidence 필터는 화면 행만 숨기고 Evidence를
수정하지 않는다.

이 단계는 사용자 정의 Algorithm, DLL 이름 결합, Seed·Salt, 런타임 복호화를 완전히
역산하거나 원래 API·실제 호출을 확정하지 않는다. Indirect Control Flow 전체 추적도 아직
수행하지 않는다. 동적 분석은 미신뢰 파일을 Host에서 직접 실행하지 않는다. 현재 Windows
Sandbox Runner는 세션 전용 Target 복사본과 결과 Folder만 Mapping하고 별도 실행 승인을
받은 PE EXE·DLL만 관찰한다. 기본 Network·Clipboard·Device Redirection은 차단하며 자세한
범위와 한계는 `DYNAMIC_SANDBOX.md`에 기록한다.

## Code Flow

`Code Flow` 탭은 제한된 디스어셈블 범위에서 다음 정적 구조를 제공한다.

- Entry Point, TLS Callback, Direct Call Target, 실행 Region 시작점 기반 함수 후보
- 후보별 High·Medium·Low Confidence와 발견 출처
- 조건 분기·무조건 Jump·Return을 기준으로 나눈 Basic Block
- Block의 함수 소속과 Taken·Fallthrough CFG Edge의 내부/교차 함수 범위
- Direct·RIP-relative Call Site와 Target, 코드 범위 내부 해석 여부
- Block과 Taken·Fallthrough Edge를 표시하는 대화형 SVG Graph

Call 명령 자체는 Basic Block을 끝내지 않으며 조건 분기는 Taken과 Fallthrough Edge를
모두 생성한다. Jump Table, Exception Handler, Tail Call, Indirect Call과 난독화된 흐름은
아직 완전하지 않다. 결과는 함수 경계 확정이 아니라 CTF 초기 탐색용 후보로 표시한다.

`.pdata` 범위를 가장 강한 경계로 사용하고, 나머지 Entry Point·TLS·Direct Call·실행
Region 후보는 다음 후보 또는 디코딩 끝까지만 임시 범위로 둔다. 어느 후보도 덮지 않는
연속 Block은 실제 함수로 확정하지 않는 Low Confidence `decoded-gap` 범위로 분리한다.
`함수 CFG 범위`에서 디코딩된 함수를 선택하면 Graph·Basic Blocks·CFG Edges·Call XREF가
같은 함수로 동기화된다. Graph는 함수 내부 Edge만 그리지만 CFG Edges 표는 선택 함수의
`cross-function` 유입·유출 경계도 유지한다. Function 표를 한 번 누르면 같은 범위를
선택하고, 두 번 누르면 CTF Workspace로 이동한다.

Graph에서 Block을 선택하면 주소 범위, Instruction 수, Terminator와 연결 Edge를 표시한다.
Taken과 Fallthrough 경로는 각각 표시·숨김이 가능하다. 함수 후보 표는 20,000개, 선택기는
디코딩된 함수 10,000개, 한 Graph View는 연결된 Block 600개·Edge 2,000개, CFG Edge
표는 내부·경계 Edge 2,000개, Call XREF는 5,000개로 제한한다. Review Queue 강조
Block을 먼저 포함하고 Entry Block·나머지 연결 Component 순으로 채우며 생략 수를
UI와 Graph 안에 표시한다. 전체 `control_flow` Evidence는 축약하거나 다시 쓰지 않는다.

Renderer는 전역 `V×E` 반복 대신 인접 목록 기반 선형 탐색과 28행·18열 Band의 Compact
Layout을 사용한다. Attack Graph와 동일하게 외부 CDN·Remote URL·Local File 접근을
사용하지 않고 CSP nonce와 JSON escaping을 적용한다.

`XREF Index` 탭은 명시 주소 및 RIP-relative 코드 참조를 알려진 IAT Import와 제한된
함수 후보에 연결한다. 확인되지 않은 주소도 숨기지 않아 확정 Symbol과 후속 조사 대상을
구분할 수 있다.

Export와 상한이 적용된 ASCII·UTF-16LE 문자열도 같은 인덱스에서 해석한다. XREF 행을
더블클릭하면 참조 명령의 Disassembly 행으로 이동하며 `Symbols` 탭은 Export·문자열 주소와
Kind, Encoding, Category, Risk, XREF 수, Forwarder·해석·불확실성을 별도 열로 표시한다.
문자열 시작이 아닌 내부 주소를 참조해도 겹치지 않는 단일 범위면 원래 Symbol과 `+offset`,
Encoding을 보존한다. UTF-16LE은 2바이트 정렬을 요구하고, 겹치거나 정렬되지 않은 후보는
미해석 Address로 남긴다. XREF Index의 Symbol은 Offset과 Forwarder를 표시하고 Tooltip은
원래 Symbol 주소·Encoding을 보존한다.

문자열은 URL, IP Address, Windows File Path, Registry, Command Line, PowerShell,
Credential Term, PEM Key Material 후보로 보수적으로 분류한다. `Risk`와 한국어 해석은
우선순위 지정용이며 문자열 하나만으로 실제 실행이나 악성 행위를 단정하지 않는다.

`Review Queue`는 분류된 문자열 중 실제 정적 XREF가 존재하는 항목만 함수 후보·Basic Block과
결합해 조사 순서로 정렬한다. 항목을 더블클릭하면 참조 명령으로 이동한다. Score는 분석 편의용
우선순위이며 악성도·CVSS·취약점 심각도를 의미하지 않는다.

b10 Review Model `2.0`은 문자열 내부 XREF도 원래 Symbol 주소로 Insight와 연결하고,
관찰 Target·Symbol Base·Offset·Encoding을 보존한다. 함수의 명시적 End와 Basic Block의
반개방 범위로 Source를 귀속해 함수 사이 Gap을 이전 함수로 추측하지 않는다. GUI의
Reference 열을 더블클릭하면 Incoming XREF로 참조 Instruction을 열고, 요약은 현재 필터의
표시/전체 행과 high·medium·low 수를 보여준다. Symbols XREF 수도 Target이 아니라 보존된
Symbol Base로 집계한다.

Review Queue는 텍스트·Risk·Category 필터를 제공한다. Symbols는 자유 검색과 Kind
(`export/string`), Encoding(`ascii/utf-16le`), 동적 Category, Risk,
XREF 상태(`referenced/unreferenced`)를 함께 적용한다. 필터는 추출 문자열이나 저장
Evidence를 다시 쓰지 않는다. Review 항목을 한 번 클릭하면 연결된 Basic Block을 CFG에서
강조하고 더블클릭하면 Source Disassembly로 이동한다.

## Offline Packet Analysis

PCAP·PCAPNG 파일을 선택하면 내장 Read-only Parser가 Ethernet·IPv4·TCP·UDP Flow,
DNS Query와 단일 Packet에 완전히 포함된 HTTP Request를 분석한다. `Packet Analysis` 탭의
Flows·DNS·HTTP·TLS Table에서 결과를 확인한다. 파일 256 MiB, Packet 100,000개,
Flow 20,000개, 관찰 10,000개 상한을 적용한다. 더 상세한 Protocol 해석은 후속
TShark·Zeek Backend 대상이다.

b11은 Packet 상한 적용 전에 Capture 전체를 목록으로 만드는 대신 Classic PCAP과
PCAPNG에서 상한+sentinel 1건까지만 읽어 초과를 표시한다. PCAPNG Section Header를 만나면
해당 Section의 Interface ID·Link Type·Timestamp Resolution 표를 새로 시작한다. 따라서
여러 Section의 Interface 0이 서로 섞이지 않으며, 전체 Capture의 관찰 Link Type 집합은
그대로 보존한다.

방향별 TCP Segment는 Sequence 기준으로 Stream당 최대 1 MiB, 최대 5,000개 Stream,
Stream당 4,096개 Segment까지 제한적으로 재조립한다. 이를 통해 분할 HTTP Request와
TLS ClientHello의 SNI·Legacy Version을 관찰한다. IPv6 TCP·UDP도 지원하지만 Extension
Header, 손실·복잡한 재전송·TLS 복호화는 완전 처리하지 않는다.

b13은 첫 관찰 Segment를 기준으로 32비트 Sequence를 정규화해 경계 Wrap-around를
재조립한다. 겹친 Segment의 바이트가 다르면 추측하지 않고 Stream을 불완전 처리해 HTTP·
TLS 관찰을 만들지 않는다. ClientHello Handshake는 연속 TLS Record에서 결합하되 Extension
및 내부 Vector 길이가 정확해야 한다. 손상된 Certificate List는 앞쪽 DER도 부분 채택하지
않으며, IPv6 Fragment Header 예약 Bit가 설정되면 Atomic Fragment로 취급하지 않는다.

## x64 Runtime Function Mapping

Windows x64 PE의 Exception Directory(`.pdata`)에서 `RUNTIME_FUNCTION` Begin·End·Unwind RVA를
상한 100,000개로 파싱한다. Function Table은 `sub_<VA>` 이름, Start, End, Confidence와
`.pdata`·Entry Point·TLS·Direct Call 근거를 함께 표시한다. 이 범위는 컴파일러 메타데이터
근거가 있어 단순 Prologue 추정보다 강하지만 PDB 원본 함수명이나 Inlined Function을 복원하지는 않는다.

b12는 AMD64와 PE32+ Optional Header의 조합 및 선언된 Data Directory 개수를 확인한다.
Exception Table 전체가 하나의 Header 또는 Section Raw 범위 안에 없거나 Function End와
Unwind RVA가 `SizeOfImage` 밖이면 `.pdata` 후보를 만들지 않고 구조 제한으로 기록한다.
파일 Offset에 우연히 존재하는 바이트를 RVA Table로 대체 해석하지 않는다.

함수 범위 안의 API Import와 분류된 문자열 XREF는 Network·Registry·Process·File·Crypto·
Anti-Debug·Credential 역할 점수로 결합한다. Function Table은 원래 Symbol과 구분된
`Recommended` 이름, Role, Role Confidence와 근거를 표시한다. `_candidate_` 접미 의미대로
이는 분석 우선순위용 추천이며 원래 개발자 함수명이나 런타임 행위의 확정값이 아니다.

## GUI 구현 상태와 다음 신뢰 경계

VM Agent·ETW 기반 File Read/Write·Thread·Handle Event 수집은 구현했다. GUI는
Sandbox와 VM Agent를 상호 배타적으로 선택하고 Profile을 실행 없이 점검하며, 원시
Event SHA-256·정규화/제외 수·File I/O·Thread·Handle 수를 Dynamic Session에
표시한다.

격리된 동적 Anti-Debug 관찰은 구현했다. VM Agent 선택 때만 Guest Observer 선택과
별도 승인을 활성화하고, 정책 적용·백엔드 해제 때 승인을 지운다. Dynamic Session은
관찰·제외 수와 Raw SHA-256을, Anti-Debug 표는 정적 지표·동적 기법군과 상관 수를
함께 표시한다. 행은 조사 후보이며 탐지 성공·우회 효과·악성 판정이 아니다.

Windows Package Trust Policy, Production signing gate, Signer Certificate 추출과
측정된 Application Icon UI는 구현했다. GUI와 Windows EXE는 같은 PNG·ICO 계약을
사용하고 Package Health 상세는 Icon Identity 상태·Hash와 비인증 경계를 표시한다.
a73 GUI는 사용자가 Network·ZIP Download·Package Trust를 그 작업에만 승인한
경우에만 고정 Private GitHub Release를 확인하고 검증 Stage한다. 백그라운드 확인·자동
Download·설치·실행·재시작·권한 상승은 없으며, Inventory·Icon 일치를 Release 인증으로
승격하지 않는다.

a74 GUI는 Offline Trust에 Timestamp Authority와 전체 Signature Inventory를 추가하고
Package Health 상세에서 Publisher/TSA Pin과 Secondary Signature 0개 조건을 함께
보여준다. 이 View는 저장 Evidence를 수정하거나 새로운 실행·설치 권한을 만들지 않는다.
a75 GUI는 같은 표에 Signature Source와 bounded Catalog Lookup 근거를 추가한다.
Catalog Trust는 분석 근거로만 표시하며 Release의 Embedded Signature 요구를 충족시키지
않는다.
a76 GUI는 bounded Catalog 후보 수, 선택 Index와 전체 후보 검증 상태를 추가한다.
후보가 상한을 넘으면 신뢰 상태로 표시하지 않는다.
a78 GUI의 Package Health는 Release 검증에 Trust와 Revocation Network 승인을 각각
요구하고, 시도 뒤 두 Check를 모두 해제한다. 개발 패키지의 일반 Inventory 검사는 계속
Network 없이 동작하며 Windows Revocation Cache 재사용 가능성을 명시한다.
a79 GUI는 Update Check의 canonical Release Metadata SHA-256을 전체 표시하고, Stage가
검토한 값을 별도 입력받아 같은 Version·Asset metadata 변경을 다운로드 전에 차단한다.
a80의 Evidence Compatibility 화면은 bundled Alpha Contract Freeze도 일반 Evidence처럼
읽기 전용 검사하며 원본이나 Runtime 설정을 변경하지 않는다.

b1의 `CTF Workspace`는 Functions·Strings/Exports·Imports를 하나의 탐색기로 묶고,
Symbols·Review Queue·XREF Index·API Hash·평면 Disassembly에서 들어온 주소를 모두 같은
함수 화면으로 연결한다. 문자열은 전체 incoming XREF를 보존하면서 Review 점수가 높은
참조 함수와 정확한 Assembly 행을 먼저 선택한다. Ghidra C 또는 명시적인 정적 근사와
Assembly는 동시에 보이며, 코드 위치 이동은 뒤로/앞으로 기록에 남는다.

b2의 CTF Copilot Tool API는 이 화면과 같은 주소 해석 계약을 Qt 없이 제공한다. b3의
loopback-only Agent Runtime은 상한이 고정된 읽기 전용 도구만 사용하고, b4는 이를
CTF Workspace 오른쪽의 비동기 Copilot 패널에 연결한다. 모델 응답 중에도 코드 탐색은
계속 가능하고, 답변의 근거 주소를 누르면 같은 함수·Assembly·XREF 화면으로 이동한다.
첫 근거 주소는 자동으로 열리며 질문·답변은 Evidence에 자동 저장되지 않는다.
