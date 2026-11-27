# TWILIGHT 초기 아키텍처

## 목표

첫 구현은 파일을 실행하지 않는 Quick Triage다. 파일을 한 번 읽어 기본 사실을 수집하고, 결과를 사용자가 이해할 수 있는 설명과 후속 분석 추천으로 변환한다.

## 구성

```text
CLI / Windows UI
        |
Python Workflow + Evidence model
        |
        +-- CFFI --> twilight_native.dll
        |              |
        |              +-- one-pass byte scan
        |
        +-- Python read-only fallback
        |
        +-- Plugin Registry --> Safe Runner --> host tool
        |          |
        |          +-- Runtime Executor --> WSL2 / Docker / VM adapter
        |          |
        |          +-- Tool Manager --> pinned Host GitHub Release
```

### Python Control Plane

- 대상과 작업공간 관리
- 파일 형식 분류
- 분석 Workflow
- Finding, Evidence, Recommendation 생성
- 사용자용 설명과 JSON 출력
- 네이티브 코어가 없을 때 읽기 전용 대체 분석

### C Data Plane

- 1 MiB 단위 Streaming 읽기
- 한 번의 순회로 SHA-256, 전체 엔트로피, ASCII 문자열 묶음 수 계산
- PE32/PE32+ Header와 Section Table 범위 검증
- Section별 엔트로피·권한, Entry Point, 보호 플래그와 Overlay 후보 분석
- UTF-8 Windows 경로를 Wide Path로 변환
- 안정적인 ABI와 명시적 메모리 해제

### Plugin Boundary

외부 분석기는 TWILIGHT 프로세스 내부에 링크하지 않는다. 제한된 Subprocess, WSL2, Docker 또는 격리 VM Worker로 실행하고 공통 결과 Schema로 변환한다.

현재 Plugin Registry는 `plugin.json`을 엄격하게 검증하고 중복 ID, 알 수 없는 치환값과
Runtime에 맞지 않는 Executor 설정을 거부한다. Safe Runner는 Host 도구를 Shell 없이
인자 배열로 실행하고 위험도 승인·시간 제한·최소 환경변수·독립 작업 폴더·원본 로그
보존을 적용한다. WSL2·Docker·VM은 별도 일회성 승인 뒤 Staging target을 전달하는 전용
Executor로 실행한다. WSL은 User·Network namespace, Docker는 고정 Local image와
권한·Resource·Network 제한, VM은 외부 Adapter의 Clean Snapshot·Network·원본 미Mount
Attestation을 각각 검사한다. `external_gui` Runtime은 아직 실행하지 않는다.

capa와 FLOSS는 첫 Built-in Adapter다. JSON 원본을 최대 64 MiB까지 별도로 해석하고, 화면 미리보기 크기와 관계없이 도구별 Parser가 capability·ATT&CK·문자열 유형별 개수를 한국어 요약, 확인된 사실, 주의점과 다음 행동으로 변환한다. 원본 JSON이 더 크거나 Schema가 달라져도 `stdout.log`는 그대로 남는다.

Tool Manager는 Manifest가 고정한 GitHub Repository, Tag, Platform Asset을 기반으로 외부 도구를 설치한다. 다운로드 승인, HTTPS Host Allowlist, upstream SHA-256 Digest, ZIP 경로·크기·파일 유형 제한, 설치 파일 Hash Inventory와 버전별 원자적 배치를 적용한다. Safe Runner는 유효한 관리형 설치를 `PATH`보다 먼저 사용한다.

## 파일 Quick Triage 안전 계약

- 분석 대상에 쓰지 않는다.
- 분석 대상을 실행하지 않는다.
- 외부 네트워크 요청을 만들지 않는다.
- 결과가 없다는 이유로 안전하다고 판정하지 않는다.
- 추정은 확인된 사실과 분리하고 한계를 표시한다.

## 구현 상태와 다음 신뢰 경계

PE Import·Export·Resource·Rich·Debug와 Certificate Table 구조 분석은 구현했다.
Certificate 구조의 존재는 Authenticode 신뢰 검증과 분리하며 게시자·Chain·Revocation
검증은 아직 수행하지 않는다.

Source Archive 바이트 재현과 runtime·GUI·Windows-build Dependency Lock 검증은
구현했다. 정확 버전 고정은 Package Artifact Hash·서명이나 최종 Binary 재현성 증명이
아니다.

WSL2·Docker·VM Executor 계약과 실행기는 구현했다. WSL Host drive mount, Docker
daemon·image·Host kernel, VM Adapter·Hypervisor·Base image는 외부 신뢰 경계이며 VM
Attestation은 Remote hardware attestation이 아니다.

Workspace SQLite와 Windows UI는 구현했다. SQLite는 JSON·로그·캡처·보고서를 대체하지
않는 상대 경로 기반 파생 카탈로그이며 원자 재구축·원본 SHA-256 재검증·Application ID·
schema·quick check·내부 Catalog Digest를 제공한다.

Fuzzing Job·Corpus·Crash 모델은 구현했다. Job target·Corpus·Crash input·Engine report를
상대 경로와 SHA-256으로 보존하고 Corpus 중복 제거, 외부 수명주기 기록, 보고 signature
기반 Crash bucket, 읽기 전용 무결성 검증을 제공한다. 이 모델은 퍼저·대상을 실행하거나
Crash를 재현·취약점으로 확정하지 않는다.

승인된 오프라인 Authenticode Trust Policy와 Windows WinVerifyTrust Adapter는
구현했다. 바이트 동일한 임시 Snapshot, Cache-only URL retrieval, Revocation 미확인,
현재 Windows Trust Store·Generic Verify V2 시간 정책, 정책 Digest와 별도 일회성 승인을 기록한다.
State Handle이 살아 있는 동안 Primary Signer의 bounded Leaf Certificate DER
SHA-256·크기·X.500 Subject와 Provider가 인식한 Timestamp Signer 수를 추출하고
Certificate·Chain Payload는 보존하지 않는다. a75는 Embedded no-signature 상태에만
SHA-256/SHA-1 Member Hash 기반 로컬 Windows Catalog Fallback을 수행한다. a76은 최대
16개 Match를 개별 검증하고 후보 Status·Signer Identity·선택 Index를 별도 Evidence로
남기며, 상한을 넘으면 fail-closed한다.
`trusted-offline`은 폐기되지 않음, 게시자 실재성 또는 안전성을 뜻하지 않는다.

a77은 같은 Snapshot·Signer·Catalog 경계에 별도 승인형 온라인 Revocation Policy를
추가했다. `WTD_REVOKE_WHOLECHAIN`과 루트 제외 Chain 확인을 요청하고 cache-only 강제를
제거하며 `trusted-current`를 별도 Evidence로 남긴다. Windows가 유효한 Cache를 재사용할
수 있으므로 실제 OCSP/CRL 접속은 비주장으로 유지한다. 이 온라인 결과는 a77에서 아직
Package Release-ready 조건을 대체하지 않는다.

a78은 Package Trust Policy `1.2`와 Package Health `1.5`에서 이 온라인 결과를 Release
필수 조건으로 승격했다. Trust Store와 Revocation Network 승인을 분리하고 필수 파일마다
`trusted-current`·Revocation·Network Request를 고정한다. 이전 `1.0/1.1` Policy는 읽을
수 있지만 오프라인 결과만으로 현재 Release-ready가 되지 않는다. Windows Cache 재사용
가능성과 파일 안전성·직접 OCSP/CRL 접속 비주장은 그대로 유지한다.
Trusted Update Stage도 Metadata Network·Download·Package Trust·Revocation Network의
네 승인을 각각 확인한 뒤 같은 Release Gate를 사용하며, 승인 하나라도 없으면 Network와
파일 생성 전에 차단한다.
a79는 Release ID·Tag·Version·게시 시각과 정확한 Package/Trust-Digest Asset metadata를
canonical SHA-256으로 고정한다. Check에서 검토한 값을 Stage가 다시 요구해 같은 Version의
Release 또는 Asset metadata가 사이에 바뀌면 다운로드 전에 차단한다. 이 Pin은 GitHub나
독립 채널 자체를 인증하지 않으며 Package Trust Policy Pin을 대체하지 않는다.
a80은 위 신뢰 경계의 현재/지원 schema와 Policy ID, 비재사용 승인, 필수 CI Gate를
`twilight-alpha-contract-freeze` Evidence `1.0`으로 고정한다. CI와 portable package가
동일 문서를 검사하지만 이는 안정 API 약속이나 보안 인증이 아니다.

함수별 CFG 범위와 대규모 Graph Layout은 구현했다. `.pdata`를 우선하고 나머지는 다음
함수 후보 또는 디코딩 끝으로 제한해 Block·Edge·Call XREF에 함수 소속을 기록한다.
GUI는 선택 함수의 연결 Subgraph만 Block 600개·Edge 2,000개 상한에서 선형 시간으로
배치하며 생략 수를 표시한다. 이 View 축약은 저장된 전체 CFG Evidence를 바꾸지 않는다.

API Hash 사전 대조와 문자열 구조화 필터는 구현했다. 함수 범위의 Rotate·Hash 산술과
역방향 분기 또는 Resolver XREF가 있는 32-bit 상수만 고정 Windows API 이름 사전의
7개 명시적 Algorithm과 대조한다. 사전 Digest·상한·모든 충돌 후보·함수 주소·근거를
독립 Evidence로 보존하며 원래 API나 실제 호출을 확정하지 않는다. Symbols View는
저장 결과를 바꾸지 않고 Kind·Encoding·Category·Risk·XREF 존재 필터를 조합한다.

VM Agent·ETW 기반 File Read/Write·Thread·Handle Event 수집은 구현했다. 측정된
Adapter Profile, 불변 Request, Snapshot·Agent·Target·Network Attestation,
원시 JSONL SHA-256을 보존하며 외부 VM Stack을 원격 증명했다고 주장하지 않는다.

격리된 동적 Anti-Debug 관찰은 구현했다. VM Agent의 별도 승인형 Guest Observer가
12개 고정 Action을 별도 Request·Attestation·Raw JSONL·Result로 보존하고 기존
정적 지표와 같은 기법군만 상관한다. Observer 교란·외부 Agent 신뢰 경계를 유지하며
Debugger 탐지 성공·우회·악성 의도를 확정하지 않는다.

Windows 패키징과 자동 업데이트보다 먼저 필요한 서명·무결성 정책은 a70과 a71에서
구현했다. Manifest schema 1.1은 별도 Package Trust Policy 파일을 Hash로 고정하고,
개발 무서명·legacy·Authenticode Release profile을 분리한다. Release는 독립적으로
배포된 Policy Digest, 필수 파일별 오프라인 Authenticode, Manifest Snapshot Hash,
고정 Leaf Certificate SHA-256을 모두 요구하며 일회성 승인을 저장하지 않는다.
a71은 WinVerifyTrust Provider State에서 Primary Signer Identity를 추출하고,
Certificate Store Thumbprint·고정 Publisher Pin·HTTPS RFC 3161 TSA를 모두 요구하는
Production build gate를 제공한다. 저장소에는 Production Key·PFX·Password가 없으며
실제 조직 Certificate와 보호된 Release Metadata 배포는 외부 운영 경계다. a74는
`WINTRUST_SIGNATURE_SETTINGS`로 Primary와 bounded Secondary Signature를 인덱스별로
검증하고 Timestamp Countersigner Leaf Identity를 추출한다. Release Policy는 독립적으로
고정한 TSA Certificate SHA-256·Subject, Timestamp Signer 정확히 1개, 완전한 Signature
Inventory와 Secondary Signature 0개를 요구한다. 이는 최신 Revocation이나 TSA 운영
상태를 증명하지 않는다. a75/a76 Catalog Trust는 분석 Evidence로만 허용하고 Release의
정확한 Embedded Signature 요구를 대체하지 않는다. a72는 측정된 PNG·ICO,
GUI Window Icon, EXE Product/Version Resource와 Manifest schema 1.2
Application Identity Descriptor를 추가했다. 이 시각적 Identity는 복제 가능하므로
게시자 인증으로 승격하지 않는다. a73은 고정 GitHub Repository의 정확한 두 Release
Asset과 GitHub SHA-256, 독립 Policy Digest, 기존 Authenticode Release Gate를 순서대로
확인하는 명시적 Update Check·Stage 계층을 추가한다. 세 승인은 저장되지 않고
백그라운드 확인·자동 설치·권한 상승·실행은 없다. 패키지 Inventory, GitHub Metadata,
Asset Digest나 Embedded Policy 하나만으로 게시자·전송 출처·최신 Revocation·파일
안전성을 주장하지 않는다. Private Repository Token은 현재 Process의 GitHub API
요청에만 붙고 교차 Host Redirect 전에 제거된다. 같은 Release의 Policy Digest Asset은
독립 신뢰 근거가 아니므로, Stage는 별도 보호 채널에서 받은 Policy SHA-256과의 일치를
ZIP Download 전에 요구한다.
