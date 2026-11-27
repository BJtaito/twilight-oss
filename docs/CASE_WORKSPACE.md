# Investigation Case Workspace

TWILIGHT 사건 파일은 여러 분석의 구조화 Evidence 스냅샷을 시간순으로 묶는다. 원본 PCAP이나 분석 대상은 복사하지 않으며 대상 경로와 SHA-256만 보존한다. 새 스냅샷은 상관분석에 사용할 지표와 해당 수집 출처도 함께 기록한다.

Workspace의 `workspace.sqlite3`는 사건 파일 이름·상대 경로·수정 시각·분석 수와 원본
SHA-256을 검색용으로 색인할 수 있지만 사건 스냅샷 본문을 저장하지 않는다. 사건 JSON이
항상 원본이며 SQLite 재구축은 사건 내용을 변경·복구·검증하지 않는다.

## Case Dashboard

Desktop GUI 분석 탐색기의 `사건 조사 > Case Dashboard > 기존 사건 파일 열기`에서 기존 `.twilight-case.json`을 선택하면 다음 읽기 전용 집계를 계산한다.

- 분석별 최대 Network Risk Score와 직전 분석 대비 증감
- 전체 Flow 수와 high·medium·low·informational 분포
- 분석별 도메인·Alert 수
- 직전 분석 대비 신규·사라진 도메인과 Alert
- 도메인·Alert의 최초·최종 관찰 분석과 출현 횟수
- 모든 분석에 나타난 persistent, 여러 번 나타난 recurring, 최신 분석에서 처음 나타난 new, 과거에만 나타난 historical 상태
- 분석 사이 공통 SHA-256·Domain·Public IP·File·Registry와 ATT&CK 보조 근거
- 연결 강도·0~100 조사 우선순위·연결을 만든 정확한 지표와 수집 출처

Dashboard 집계는 사건 JSON에 캐시하거나 다시 저장하지 않는다. 따라서 화면을 여는 동작이 사건 증거의 내용, 순서, 타임스탬프 또는 해시에 영향을 주지 않는다.

## Cross-analysis evidence correlation

`Evidence Links`는 두 분석에 함께 나타난 구체적 근거가 있을 때만 연결을 만든다. 같은 대상
SHA-256은 강한 연결이고 Domain·Public IP·File·Registry는 정규화한 값이 정확히 같을 때
가중한다. ATT&CK 후보는 다른 구체적 근거가 있는 연결의 보조 설명으로만 쓰며, 기법 후보만
같은 두 분석을 연결하지 않는다.

`localhost`, 사설·루프백·Link-local IP, 일반 Windows System32·SysWOW64·WinSxS 경로는
오탐을 줄이기 위해 제외한다. `Shared Indicators`는 각 지표가 관찰된 Analysis와 수집 출처를
표시한다. 이전 사건 schema 1.0 문서에 새 `indicators` 필드가 없어도 대상 SHA-256과 기존
Network Evidence에서 사용 가능한 범위만 계산한다.

연결 점수는 조사 순서를 정하기 위한 상대값이다. 동일 악성코드, 동일 행위자, 침해 또는
관찰 사이 인과관계를 확정하지 않는다.

## Investigation progression and pivot queue

`Progression`은 사건 파일의 `analyses` 저장 순서를 유지하며 각 분석을 직전 분석과 비교한다.
단계별로 SHA-256·Domain·Public IP·File·Registry·ATT&CK 후보의 신규, 재관찰되지 않음,
반복 관찰과 Network Risk 변화를 표시하고, 해당 분석이 추가되면서 처음 만들어진 Evidence
Link를 함께 보여준다. 세부 `Indicator Changes`는 정규화한 값, 수집 출처, 최초 관찰
Analysis와 비교 기준 Analysis를 보존한다.

`Pivot Queue`는 두 개 이상 분석에 나타난 공통 지표를 기존 상관 가중치로 정렬하고 지표
종류에 맞는 다음 수동 확인 항목을 제시한다. ATT&CK 후보는 여기에서도 다른 구체 근거의
보조 후보이며 단독 연결이나 행위자 귀속에 사용하지 않는다.

Progression의 시간축은 실제 Event Timestamp가 아니라 **사건 파일에 분석이 추가된 순서**다.
따라서 신규 지표는 악성 확정이 아니고, 재관찰되지 않은 지표는 제거·해결 증거가 아니며,
단계 사이 변화와 새 Link는 시간적·기술적 인과관계를 뜻하지 않는다. 이 View는 기존 사건
JSON에 캐시하거나 다시 저장하지 않는다.

## Case handoff report

GUI의 `사건 HTML 내보내기`와 `사건 JSON 내보내기`, 또는 CLI `twilight case-report`는
열린 사건 전체를 단일 인계 산출물로 저장한다. HTML은 외부 자산과 실행 Script 없이 분석
인벤토리, Evidence Links, Shared Indicators, Progression, Indicator Changes, Pivot Queue,
Domain과 Alert 관찰을 정리한다. JSON은 같은 계산 Dashboard와 원래 사건 Evidence
스냅샷 전체를 함께 보존한다.

Handoff에는 보고서 생성 시점 사건 JSON의 정확한 원본 바이트 SHA-256과 크기를 기록한다.
이 Digest는 어떤 사건 파일에서 인계본이 만들어졌는지 확인하기 위한 것으로, 대상 파일의
현재 존재 여부, 저장된 대상 경로, PCAP, Plugin 산출물 또는 외부 로그의 무결성까지
증명하지 않는다. 보고서 생성은 사건 문서를 수정하거나 새 필드를 사건 파일에 쓰지 않는다.

Case Handoff의 Progression과 Link는 기존 View와 같은 해석 경계를 유지한다. 사건 추가
순서를 실제 발생 시각으로, 공통 지표를 악성·침해·동일 행위자·인과관계 확정으로 표현하지
않는다. HTML은 요약 인계본이며 원래 저장 스냅샷 전체는 JSON Handoff에서 확인한다.

## Case integrity verification

새 분석을 사건에 추가하면 대상 파일과 플러그인 stdout·stderr·output 및 run 디렉터리의
일반 파일을 최대 512개까지 경로·크기·SHA-256으로 기록한다. GUI의 `사건 무결성 검증` 또는
CLI `twilight case-verify`는 이 기준값과 현재 파일 바이트를 다시 비교해 `정상`, `변경`,
`누락`, `확인 불가`로 구분한다. a50 이전 사건은 `target.path`와 `target.sha256`을
읽기 전용 기준으로 사용한다.

상대 경로는 사건 JSON의 디렉터리를 기준으로만 해석한다. URL, UNC·Windows 장치 경로,
디렉터리와 심볼릭 링크는 자동 접근하지 않는다. 검증기는 참조 파일을 실행·복사·수정하지
않고 사건 JSON에도 결과를 캐시하지 않는다. `정상`은 검증 시점의 현재 SHA-256이 기록값과
같다는 뜻이며 안전성, 진위, 수집 이후의 연속 보관이나 악성 여부를 보증하지 않는다.
Handoff HTML·JSON은 보고서 생성 시점의 Case Integrity 결과와 이 해석 경계를 함께 보존한다.

## Same-file rerun comparison

사건 파일 비교와 별도로, 각 Workspace 완료 이력은 파일 Quick Triage SHA-256을 기준으로 같은
대상의 직전 실행을 찾는다. 이 비교는 파일명·위치가 아닌 Digest를 사용하며 다른 Digest를
비교하지 않는다. 정적 Finding·동적 행위·ATT&CK 후보·Domain·File·Registry의 신규,
재관찰되지 않은 항목과 반복 관찰을 계산한다.

기준선과 현재 실행의 Scanner, 동적 수집 상태, Sysmon, Event 출처와 Plugin 구성을 함께
기록한다. 중요한 수집 범위가 다르면 `confidence=low`로 표시한다. 신규 관찰은 악성 확정이
아니며 재관찰되지 않은 항목은 제거·해결 증거가 아니다. 비교 문서는 현재 분석 결과 안의
`history_comparison`에 저장되어 이력 복원과 HTML·JSON 보고서에서도 같은 내용을 사용한다.

## Schema boundaries

- Primary Analysis Evidence schema: `1.0`
- 통합 분석 Evidence schema: `1.9`
- 통합 분석 읽기 호환 범위: `1.0`~`1.9`
- 분석 이력 저장 schema: `1.0`
- 사건 저장 schema: `1.0`
- 계산된 Dashboard view schema: `1.2`
- 사건 근거 연결 view schema: `1.0`
- 사건 조사 Progression view schema: `1.0`
- 통합 Investigation report schema: `1.0`
- 사건 Handoff report schema: `1.0`
- 사건 무결성 report schema: `1.0`
- Recovery report schema: `1.0`
- Workspace SQLite Index Status schema: `1.0`
- Workspace SQLite Index List schema: `1.0`
- Fuzzing Job schema: `1.0`
- Fuzzing Corpus Entry schema: `1.0`
- Fuzzing Crash schema: `1.0`
- Fuzzing Integrity Verification schema: `1.0`
- Fuzzing Record List schema: `1.0`
- VM Agent Profile schema: `1.0`
- VM Agent Request schema: `1.0`
- VM Agent Adapter Attestation schema: `1.0`
- VM Agent Session Manifest schema: `1.0`
- VM Agent ETW Result schema: `1.1` (`1.0` 읽기 호환)
- Dynamic Anti-Debug Request schema: `1.0`
- Dynamic Anti-Debug Observer Attestation schema: `1.0`
- Dynamic Anti-Debug Result schema: `1.0`
- Evidence Compatibility report schema: `1.0`
- Evidence Schema Manifest: `1.0`
- 동일 파일 재실행 비교 schema: `1.0`

기계 판독 가능한 현재 계약은 `schemas/evidence-contracts.json`에 보존한다. CLI
`twilight schema-check`와 GUI `Evidence Compatibility`는 알 수 없는 문서 유형, 지원보다
새로운 schema, 필수 구조 오류, Evidence ID 중복과 끊어진 Finding 참조를 명시적으로
거부한다. 지원하는 구버전은 읽기 호환으로만 판정하며 자동 변환하거나 원본을 다시 쓰지
않는다. 호환 판정은 진위·안전성·악성 여부·출처·보관 연속성을 증명하지 않는다. 위험 점수와
Alert는 조사 우선순위를 위한 후보 근거이며 침해 사실을 확정하지 않는다.
