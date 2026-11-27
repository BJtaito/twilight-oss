# API Hash 사전 대조와 문자열 필터

TWILIGHT `0.1.0a67`은 PE를 실행하지 않고, 함수 범위 안에서 Hash 계산 정황이 있는
32-bit 상수를 고정 Windows API 이름 사전과 대조한다. 이 결과는 기존 Anti-Debug
휴리스틱과 분리된 `api_hash_analysis` Evidence다.

## 후보 생성 경계

모든 숫자 상수를 API 이름으로 바꾸지 않는다. 디코딩된 함수 범위에 다음 근거가
결합된 경우만 `high` 또는 `medium` 후보를 만든다.

- Hash 산술: `ROR/ROL` 또는 `IMUL/CRC32`
- Loop 정황: 같은 함수 안의 역방향 Branch·Jump
- Resolver 정황: `GetProcAddress`, `LdrGetProcedureAddress`, `LoadLibrary*`,
  `LdrLoadDll` Import XREF

Hash 산술·Loop·Resolver가 모두 있으면 `high`, Hash 산술과 Loop 또는 Resolver가
있으면 `medium`이다. 이 근거는 함수 단위 정적 정황이며 명령이 실제 Hash Loop에서
실행됐거나 후보 API가 호출됐음을 증명하지 않는다. 함수 소유권이 없는 명령과 근거가
없는 우연한 상수는 이름을 붙이지 않는다.

분석은 최대 200,000개 명령·Basic Block, 100,000개 Import XREF를 읽는다. 고유
명령 주소·상수 쌍은 최대 100,000개, 저장 일치는 최대 5,000개다. 입력 구조가
잘못된 행은 전체 분석을 중단시키지 않고 무시한다.

## 고정 사전과 Algorithm

사전 입력은 DLL 이름이나 종료 NUL을 포함하지 않는 ASCII Export 이름이다. 사전에는
Kernel32, Ntdll, Advapi32, User32, Ws2_32, WinINet, WinHTTP, Urlmon, Crypt32,
BCrypt와 Shell32의 자주 조사하는 Export가 포함된다.

정확히 다음 7개 32-bit Algorithm을 각각 대조한다.

1. `ror13-add-ascii`
2. `ror13-add-uppercase-ascii`
3. `djb2-ascii`
4. `fnv1a32-ascii`
5. `crc32-ascii`
6. `sdbm-ascii`
7. `jenkins-oaat-ascii`

Evidence의 `dictionary`에는 사전 버전, 입력 규칙, API 이름 수, Algorithm 목록과
정규 JSON의 SHA-256이 저장된다. 따라서 저장 이력과 보고서가 어떤 사전 계약으로
생성됐는지 비교할 수 있다. Digest는 내장 사전의 동일성만 나타내며 사전의 완전성,
결과의 진위 또는 원래 API를 증명하지 않는다.

## 저장 구조

각 일치는 다음 필드를 보존한다.

- 명령 주소와 함수 주소
- 32-bit 정수와 8자리 16진수 표기
- 원본 Mnemonic·Operand 문자열
- Algorithm 이름
- 정렬된 `DLL!Export` 후보 배열과 전체 후보 수
- 후보 배열이 화면 상한 16개로 잘렸는지 여부
- `high` 또는 `medium` Confidence
- 함수 범위에서 관찰한 근거 배열

Hash 충돌은 임의로 하나를 선택하지 않는다. 같은 값·Algorithm의 모든 사전 후보를
정렬해 보존하고 16개를 넘으면 전체 개수와 잘림 상태를 함께 기록한다.

## GUI, CLI와 보고서

`리버싱 → Code Flow → API Hash`는 함수 주소, 상수, Algorithm, API 후보, Confidence,
근거와 명령어를 표시한다. 자유 검색·Algorithm·Confidence 필터는 화면 행만 숨기며,
더블클릭은 원본 Disassembly 주소로 이동한다. 저장 Evidence에는 화면 필터 상태를
기록하지 않는다.

CLI 요약과 독립형 HTML/JSON 조사 보고서, 저장 이력은 같은 `api_hash_analysis`를
사용한다. HTML은 앞 500개 행만 표시할 수 있지만 JSON에는 저장 상한 안의 전체 일치가
유지되고 생략 수를 명시한다.

`Symbols`는 Export와 제한된 ASCII·UTF-16LE 문자열에 다음 구조화 필터를 제공한다.

- Kind: `export`, `string`
- Encoding: `ascii`, `utf-16le`
- Category: 분석 결과에 존재하는 문자열 의미 분류
- Risk: `high`, `medium`, `low`
- XREF 상태: `referenced`, `unreferenced`

필터는 문자열이나 XREF Evidence를 수정·제거하지 않는다. Encoding·Category·Risk가
없는 Export는 해당 문자열 전용 필터를 선택하면 자연스럽게 제외된다.

## 한계

- 내장 사전에 없는 API, Ordinal-only Export와 사용자 정의 이름은 찾지 못한다.
- DLL 이름 결합, 종료 NUL, 다른 대소문자 규칙, Seed·Salt와 Algorithm 변형은 기본
  7개 계약에 정확히 맞지 않으면 찾지 못한다.
- Operand에 나타난 값은 즉시값과 주소 변위가 텍스트상 겹칠 수 있어 오탐이 가능하다.
- 패킹, 런타임 복호화·생성 상수와 간접 제어 흐름은 이 단계에서 복원하지 않는다.
- 일치는 원래 API, 실제 호출·실행, 악성 여부 또는 취약점을 확정하지 않는다.

분석 대상은 이 기능 때문에 실행·수정되지 않으며 네트워크 요청도 만들지 않는다.
