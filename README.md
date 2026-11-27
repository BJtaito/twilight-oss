> **Twilight Open Source Project**
>
> 이 저장소는 개인 보안 연구 워크벤치 TWILIGHT의 공개판이다. 개발은 별도 저장소에서 진행하고, 공개해도 되는
> 부분만 이곳으로 내보낸다. 이 저장소의 업데이트 확인은 `BJtaito/twilight-oss` Release를 보며 GitHub 토큰 없이 동작한다
> (`TWILIGHT_GITHUB_TOKEN`을 설정하면 그 토큰을 사용한다). 아래 본문의 Private 저장소·토큰 안내는 원본 저장소
> 기준이다. 베타 소프트웨어이며 모든 기능을 검증하지는 않았다. 기여 방법은 [CONTRIBUTING.md](CONTRIBUTING.md),
> 보안 문제 제보는 [SECURITY.md](SECURITY.md)를 참고한다.

# TWILIGHT — 황혼

> **수호는 어둠을 마주하는 순간부터 시작된다.**  
> *Guardianship begins where the light fades.*

TWILIGHT는 Windows 환경에서 프로그램, 파일, 사이트 URL을 입력하면 1차 분석을 자동 수행하고, 사용자가 선택한 전문 분석 플러그인으로 심화 분석한 뒤, 모든 결과를 근거와 함께 이해하기 쉽게 설명하는 개인용 통합 보안 연구 워크벤치다.

## 프로젝트 상태

현재 버전: `0.2.0b55` · 공개판 업데이트 및 배포 고지 보완

> TWILIGHT는 개인이 만든 베타 소프트웨어다. 모든 기능을 실제 환경에서 다 검증하지는 않았으며,
> 결과는 분석을 돕는 관찰일 뿐 취약점 확정이나 안전 판정이 아니다. 라이선스에 따라 어떠한 보증도 없다.

`b54`부터 TWILIGHT 본체는 [Apache License 2.0](LICENSE)으로 배포한다. 가져온 코드·데이터, 함께 배포하는
라이브러리, 빌드·테스트 도구, 연동하는 외부 도구와 각 라이선스는 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)에
정리했고, 배포되는 라이브러리의 라이선스 원문은 `requirements/licenses/`에 있다. Windows ZIP에도
`LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`가 함께 들어간다.

`b53`부터 창 상단의 `TWILIGHT` 이름 옆에 현재 실행 중인 버전이 표시된다.
GitHub 로그인이나 릴리스 확인 없이 버전을 바로 확인하고, 표시를 선택해 복사할 수 있다.

`b52`는 같은 `자산 목록` 화면의 `정찰 결과 변환…`(CLI `twilight web recon-import`)에서 직접 실행한
subfinder·httpx·naabu JSONL 결과나 호스트·URL·`호스트:포트` 텍스트를 읽어 바로 `asset#번호` 목록으로
바꾼다. 원본 호스트·URL·포트는 유형과 범위 판정에만 쓰고 버리며, 번호와 원본의 대응표도 만들지 않는다.
범위를 강제하면 범위 밖 행은 개수만 남기고 버린다. 저장한 목록은 b51 `비식별 목록 가져오기`로 다시 열 수 있다.

`b51`은 `웹 → 버그바운티 범위·JS → 자산 목록`(CLI `twilight web asset-inventory`)에서 이미
비식별화한 JSON 목록의 중복을 묶고 유형별 고유 자산 수를 보여 준다. 각 결과에 임시 번호를 새로 붙이며,
로컬 파일만 읽는다. 입력 형식은 [테스트 가이드의 예제](TESTING_KO.md#b51-비식별-자산-목록-가져오기)에서 확인할 수 있다.

`b50`부터 `업데이트 → 새 Release 확인`은 서명 검증용 Trust Policy가 없는 새 베타도
`수동 다운로드`로 표시한다. `공식 릴리스 열기`를 누르면 GitHub에서 Windows ZIP과
`.sha256`을 받을 수 있다. 앱에서 확인할 때는 현재 프로세스의 `TWILIGHT_GITHUB_TOKEN`이
필요하며, 브라우저에서는 저장소 접근 권한이 있는 GitHub 계정으로 로그인한다.
검증 Stage는 기존처럼 서명·독립 고정값·이번 실행의 승인을 모두 요구한다.

`b49`는 같은 서비스의 로컬 OpenAPI 명세 두 버전에 사용자가 직접 실행한 oasdiff JSON changelog를 읽는다
(`twilight web api-changes`, `웹 → 버그바운티 범위·JS → API 명세 변경`). 보안 요구 변경을 맨 위에 두고 수준·
메서드·경로·설명을 보여 주며, 명세 파일 위치는 가져오지 않는다. Twilight는 oasdiff를 실행하지 않는다.

`b48`은 제보에 첨부할 파일을 모은 사본에 사용자가 직접 실행한 gitleaks JSON 리포트를 읽는다
(`twilight web leak-report`, `웹 → 버그바운티 범위·JS → 제출용 사본 점검`). 규칙·파일·줄만 남기고
비밀 값과 작성자 정보는 읽는 즉시 버리며, Twilight는 gitleaks를 실행하지 않는다.

`b47`은 권한 비교 표에서 고른 행의 A·B 응답을 JSON 구조로 비교한다(`twilight web json-diff`). 경로별 타입과
배열 길이만 보여 주고 값은 결과에 넣지 않으며, ID·토큰·이메일처럼 보이는 키는 `{key}`로 묶는다. 비교한
HAR 항목 번호를 표시하고 바꿀 수 있으며, 필요한 차이만 골라 복사할 수 있다.

`b46`은 `웹 → 버그바운티 범위·JS`의 `권한 비교`와 `twilight web access-compare A.har B.har`로 두 계정이
같은 흐름을 기록한 HAR을 요청 없이 나란히 놓는다. 같은 출처(스킴·호스트·포트)의 경로별로 객체 ID와 토큰을
가린 채 A/B 상태 코드·응답 크기·기록 유무와 관찰 표시를 보여 주며, ID 값 대신 비교 안에서만 통하는 라벨과 HAR 항목 번호만
남긴다. 관찰 표시는 권한 문제를 확정하지 않는다.

`b45`는 `웹 → 버그바운티 범위·JS`에 프로그램 범위(`example.com`, `*.example.com`, 경로 접두사,
`!` 제외)를 적어 두면 URL 분석·Redirect·Site Map 요청을 범위 안으로 제한한다. CLI는
`twilight analyze URL --scope scope.txt`로 같은 제한을 건다. 같은 화면과 `twilight web js-scan`은
저장한 `.js`나 HAR의 JavaScript 응답에서 API 경로, 비밀 값으로 보이는 문자열(값은 가림), 소스맵을
요청 없이 추리고, `twilight web scope-check`는 URL이나 HAR의 요청이 범위 안인지 점검한다.

`b44`는 `사건 조사 → Fuzzing Workspace → EXE 퍼징 준비`와 `twilight fuzz exe-candidates`,
`twilight fuzz exe-plan`으로 소스 없는 Windows EXE·DLL을 WinAFL(DynamoRIO)이나 Jackalope(TinyInst)로
퍼징할 준비를 돕는다. 정적 분석에서 파일을 열고 읽는 함수를 후보로 보여 주고, 고른 함수(RVA나 이름)나
DLL export에 맞춰 확인·퍼징 명령과 DLL 로더 하네스를 텍스트로 만든다. 실행은 허가된 대상으로 직접
준비한 격리 VM에서 한다.

`b43`은 `사건 조사 → Fuzzing Workspace → 하네스·딕셔너리`와 `twilight fuzz harness`,
`twilight fuzz dictionary`에서 대상 함수용 libFuzzer/AFL++ 하네스와 빌드·실행 명령, 그리고
딕셔너리를 텍스트로 만든다. 딕셔너리는 [AFL++](https://github.com/AFLplusplus/AFLplusplus)의
포맷별 모음 28종(v4.40c, Apache-2.0)과 고른 파일에서 뽑은 문자열을 합친다. Twilight는 컴파일하거나
실행하지 않으며, 결과는 직접 준비한 격리 환경에서 사용한다.

`b42`는 `리버싱 → ELF·Mach-O 구조`와 `twilight binary-layout`에서 버전을 고정한
[LIEF](https://github.com/lief-project/LIEF)로 ELF·Mach-O의 헤더, 섹션, 세그먼트를 읽는다.
GUI는 별도 프로세스에서 60초 제한으로 파싱하므로, 조작된 파일이 파서를 멈추거나 죽여도
앱은 계속 열려 있고 오류만 표시한다.

`b41`은 Tool Manager에 직접 설치한 [Detect It Easy](https://github.com/horsicq/DIE-engine)의
`diec.exe`를 연결해 로컬 파일(64 MiB 이하)의 형식·컴파일러·패커 단서를 정적으로 확인한다.
DiE와 서명 데이터베이스는 Windows ZIP에 포함하지 않는다.

`b40`은 `사건 조사 → Fuzzing Workspace → CASR 리포트`와 `twilight fuzz casr-import`에서
이미 만들어진 [CASR](https://github.com/ispras/casr) `.casrep` 리포트의 프로그램 이름, 오류 유형과
스택 프레임을 보여 준다. CASR을 설치하거나 실행하지 않고 JSON 파일만 읽는다.

`b39`는 `사건 조사 → Fuzzing Workspace → 리포트 분류`에서 기존 Sanitizer·libFuzzer
리포트를 읽고 서명으로 묶는다. 그룹마다 대표 파일과 상위 사용자 프레임 3개를 보여 준다.
파일마다 분류 결과를 확인할 수 있고, 선택한 리포트를
Job에 기록할 때 유형과 서명을 자동으로 채운다. CLI에서는 `twilight fuzz report-triage`로
조회하고, 기존 `twilight fuzz crash-record`에서 `--report`로 생략한 필드를 채운다.

`b38`은 빠른 트리아지에서 PE의 pefile 호환 Import Hash, Load Config 기반 Exploit 완화
정보(스택 쿠키·SafeSEH·CFG), 먼저 살펴볼 위험 API 목록을 함께 보여준다. 위험 API 목록은
검토할 위치를 알려줄 뿐 취약점을 판정하지 않는다. 함수 이름을 바꾸면 정적 의사코드의
`sub_…` 호출과 Ghidra의 `FUN_…` 이름에도 새 이름이 표시된다. 퍼징용 크래시 분류와
하네스·딕셔너리 생성 모듈도 들어 있지만 아직 화면이나 CLI에는 연결되지 않았다.

`b37`은 함수 이름을 바꿔도 의사코드의 원본 문자열과 다른 식별자를 보존하고,
이름이 바뀐 호출을 클릭하면 이전처럼 대상 함수로 이동한다. 의사코드에서 커서를 움직일 때는
주소로 어셈블리 행을 찾는다. YARA-X, pefile, simplejson 중 하나를 불러올 수 없어도
앱과 `doctor`는 열리고 해당 검사에서만 누락을 알린다.

`b36`는 `리버싱 → PE 구조 검사`에서 Twilight와 [pefile](https://github.com/erocarrera/pefile)이
같은 로컬 EXE·DLL의 헤더와 섹션을 각각 읽고 차이와 미확인 값을 표시한다. 대상은 실행하지
않는다. `내장 입력 테스트 → PE 헤더 (내장 샘플)`에서는 코드가 없는 정상·잘린 샘플로
Twilight의 파일 읽기를 확인한다. CLI에서는 `twilight pe-check <파일> --json`과
`twilight fuzz pe-self-test`를 사용한다.

`b35`는 `리버싱 → YARA-X`에서 로컬 폴더를 검사하고, 일치 파일을 필터링하거나 결과를
JSON으로 저장한다. 하위 폴더는 선택 사항이며 검사 상한에 닿으면 부분 결과임을 표시한다.
`내장 입력 테스트`는 JSON·CSV에 더해 JSONL 레코드와 TSV 표도 검사한다.

`b34`는 `리버싱 → YARA-X`에서 파일 하나를 사용자 선택 YARA 규칙과 비교한다. 테스트용
파일·규칙은 `assets/yara-example/`에 있다. `내장 입력 테스트`에서는 SecLists 원본에서 고른
HTML 표 태그 이름 9개를 JSON·CSV로 검사할 수 있다. 파일과 규칙은 읽기만 한다.

`b33`은 [simplejson](https://github.com/simplejson/simplejson)을 사용해 JSON 검사 중 긴 소수의
정밀도를 유지한다. `JSON 문서` 검사에서 소수 자리 보존을 확인할 수 있다. Windows·Linux CI는
[Hypothesis](https://github.com/HypothesisWorks/hypothesis)로 소수와 CSV 표를 생성해
읽기·쓰기 과정을 추가로 검사한다.

`b32`는 `사건 조사 → Fuzzing Workspace → 내장 입력 테스트`에서 JSON 문서와 CSV 표를
검사한다. 기본 예제 또는 UTF-8 샘플 파일을 골라, 형식만 바꾼 입력이 같은 데이터로 읽히고
잘못된 입력은 거부되는지 확인한다. CLI에서도 `twilight fuzz sample-test json` 또는
`twilight fuzz sample-test csv`로 실행할 수 있다.

`b31`은 `사건 조사 → Fuzzing Workspace → 내장 입력 테스트`에서 TWILIGHT의 분석 설정
JSON을 검사한다. 정상 값·경계값·잘못된 JSON을 자동으로 만들어 예상 수락·거부 여부와
실제 결과를 비교한다. CLI에서도 `twilight fuzz self-test`로 실행할 수 있다. 외부 EXE와
Corpus가 있는 Job은 별도의 기록 기능으로 유지한다.

`b30`은 `XREF` 목록에 참조 함수 이름을 표시한다. 다른 참조를 더블클릭해도 문자열 검색과
선택을 유지한 채 해당 의사코드 줄로 이동한다. 호출을 따라간 뒤 의사코드에서 `Esc`를
누르면 문자열 문맥과 호출 줄로 돌아온다. `Alt+←` / `Alt+→`로도 이동 기록을 오갈 수
있다. 참조가 없는 문자열의 `Hex / Data`에서 돌아오면 이전 코드 보기로 복원한다.

`b29`은 CTF Workspace에서 의사코드를 기본 보기로 열고, 문자열에서 함수를 따라가면
선택 문자열과 연결된 참조 줄을 보여준다. `분할 보기`로 어셈블리를 대조하고 `F5`로
의사코드에 돌아갈 수 있다. Ghidra C가 없는 함수는 명령어 기반 근사임을 표시한다.

`b28`은 Strings / Exports와 Symbols에서 선택한 행의 값을 `Ctrl+C`로 한 줄씩 복사한다.
문자열을 더블클릭하면 확인된 참조 함수로 이동하거나, 참조 함수가 없을 때 `Hex / Data`에서
원본 파일 바이트를 연다. 의사코드에서 밑줄 친 직접 호출은 클릭하면 대상 함수로 이동한다.
뒤로 가기는 호출 지점으로 돌아간다.

`b27`은 Ghidra 출력이 비정상일 때 1차 분석과 실행 로그를 보존한다. 손상된 이력은
목록과 비교 기준에서 제외하고 복구 화면에 집계한다. Data Flow는 선택 주소의 P-code와
함수 기준 보기를 구분하고, 실제로 빠진 연산이 있을 때만 노드 상한을 표시한다.
배포는 버전 태그의 커밋을 대조하고 이미 게시된 Windows ZIP과 체크섬을 보존한다.

`b26`은 Data Flow에서 함수 내부의 순수 정수 연산이 리터럴 상수로만 구성된 경우
정확한 비트 폭·Hex·부호/무부호 값을 계산해 표시한다. 산술·비트 연산, 부호 시프트와
확장, 바이트 결합·추출, Carry·Overflow·Bit Count를 다루며 입력값·메모리·Phi·호출 효과는
이유와 함께 미확정으로 남긴다. 계산은 512비트·64노드·깊이 8로 제한하고 상한을 표시한다.
분기 조건의 상수 계산은 실제 실행·도달 가능성의 증거로 해석하지 않는다. Copilot과 실제
ELF/PE 6종 Ghidra 검증도 같은 계산·미확정 경계를 확인하며 기존 기록은 계속 읽을 수 있다.


`b25`는 Call Graph에서 선택 함수와 대상 함수 사이의 정적 호출 경로를 여러 단계로
탐색하고 각 단계의 대표 호출 주소·대상 함수로 이동한다. 호출 단계·방문 함수·원본
Evidence 상한에 걸린 음성 결과는 경로 없음과 구분한다. 경로는 정적 호출 관계이며
실행 가능성이나 인자·반환값의 흐름을 증명하지 않는다. Copilot도 `get_call_path`와
역방향·순방향 Data Flow를 읽기 전용으로 조회한다.

기존 보안 보강 PR #113의 Solver 모듈 탐색 차단, Windows Batch 플러그인 인수 전달과
동적 Sandbox 파일명·PowerShell 인용 수정을 통합한다. 문자열 Formatter를 통한 객체
탐색·하위 모듈과 저수준 Z3 API도 차단하고, 실행 직전에 초안 본문과 승인 Digest를 다시
대조한다. 이 Python API 제한을 OS Sandbox나 악성 코드 격리로 해석하지 않는다.

`b24`는 같은 Register·Stack 저장 위치의 서로 다른 값을 Ghidra의 함수 내부 SSA ID로
구분한다. 중복 정의나 정의 연산이 맞지 않는 값은 연결에서 제외해 이전 기록의 마지막
쓰기와 잘못 연결하지 않는다. Data Flow에서 역방향(정의)·순방향(사용)·양방향 추적을
선택하고, 분기식에는 상수·연산의 비트 폭, 부호 비교와 확장을 보존한다. Phi·Loop·미지원
메모리 의미와 식 확장 상한은 검토 항목으로 표시한다. 같은 ELF 3종+PE 3종 실제 Ghidra
게이트가 SSA 정의·사용과 타입이 있는 분기 근거를 함께 검증한다.

`b23`은 같은 투명 crackme 소스 3종을 ELF뿐 아니라 MinGW-w64 Windows PE32+ x64로도
컴파일해 공식 Ghidra `12.0.4` Headless에서 실제 정적 분석한다. Loader가 판별한 실행 형식,
Language ID, Compiler Spec, Image Base와 Program 주소 범위를 함수·명령어·P-code 근거와 함께
검증하므로 전체 실제 corpus는 ELF 3종+PE 3종이다. 어떤 대상 바이너리도 CI에서 실행하지
않는다.

PE 결과의 실제 `main`·`check` RVA는 고정 ASLR 런타임 Base의 VM Agent 주소 계약으로
재생해 정적 함수에 다시 연결한다. 동일 대상 SHA-256, Module SHA-256·Base·Size와 허용된
수집기 주소가 모두 맞아야 주소 근거로 채택한다. 이 검증은 `capture_mode=replay`로 명시되어
주소 매핑 수에는 포함되지만 실제 실행 함수 수는 항상 0이다. 실제 VM Agent 결과는
`capture_mode=live`일 때만 실행 근거가 되며 API 이름 일치는 계속 상관관계로만 표시한다.

`b22`는 투명한 소스가 포함된 내장 crackme 3종을 CI에서 GCC로 컴파일하고, 공식
Ghidra `12.0.4` Headless 배포본으로 실제 schema 2.0 Export를 수행한다. 공식 ZIP은
고정 SHA-256을 먼저 검증하며 `main`·`check` 함수의 명령어 bytes, P-code, C token-주소
mapping, Parameter·Stack Frame과 실제 호출 관계가 함께 보존되는지 확인한다. 대상
바이너리는 실행하지 않고 일회용 Ghidra project에서 정적으로만 파싱한다. 결과는 소스,
컴파일된 대상, Ghidra archive, Export evidence digest에 묶인 record로 남겨 이후 검증 시
Ghidra나 crackme를 다시 실행하지 않는다.

`b21`은 Ghidra Headless Export를 schema 2.0으로 확장해 함수별 Assembly bytes와 flow,
Reference, Caller/Callee, Parameter·Local·Stack Frame, P-code, C token-주소 mapping과
Jump Table을 제한된 전체 예산 안에서 보존한다. Capstone 범위 밖의 Ghidra 함수도 같은
Assembly 화면에 합쳐지며 의사코드 cursor와 명령어 선택이 주소 mapping을 통해 왕복
동기화된다. 자동 복원된 타입·변수·P-code 조건은 계속 증명이 아닌 검토 근거로 표시한다.

CTF Workspace 하단에는 `Call Graph`, `Stack / Variables`, `Data Flow`, `Hex / Data`,
`Runtime Overlay`, `Binary Diff`가 추가된다. Hex View는 VA/RVA/File offset을 PE section에
읽기 전용으로 mapping하고, Runtime Overlay는 격리 실행의 API 상관관계와 실제 주소 근거를
분리해 정적 함수와 연결하며 API 이름 일치만으로 실행을 주장하지 않는다. Binary Diff는 이전
분석 JSON과 현재 결과의 함수 fingerprint·구조 유사도를
비교하지만 소스 동일성을 확정하지 않는다. Copilot은 새 Stack·P-code Slice·Branch
Constraint 도구도 읽기 전용으로 조회하며 Solver는 기존대로 초안 검토와 digest-bound 1회
승인 없이는 실행되지 않는다.

`b20`은 직접 GUI 점검에서 확인된 화면 최소 높이 문제를 수정한다. 분석 옵션을 스크롤
패널로 바꾸고 Copilot/Solver처럼 세로로 긴 Context를 별도 스크롤 영역에 넣어,
1366×768 이상의 일반 화면에서 창이 화면 아래로 강제 확장되지 않는다. CTF Workspace의
탐색기/코드 좌우 비율과 의사코드/Assembly 상하 비율도 전체화면 크기 변경 뒤 현재
비율로 다시 계산하며, Assembly와 전체 코드/Bytes의 기본 높이를 늘렸다.

Ghidra 수동 연결·해제 직후 메인 분석 옵션의 상태가 즉시 갱신된다. 연결되면 실제 로컬
Ghidra 버전과 경로, 다음 분석에서 실제 C 디컴파일을 사용할 수 있다는 상태를 표시하고,
미연결이면 정적 근사로 대체됨을 명확히 알린다. 분석 옵션의 `Ghidra 연결…` 버튼은
도구 관리자에서 Ghidra 행을 바로 선택한다. Tool Manager도 선택한 도구와 경로를
버튼 위에 표시하며, 파일 존재만 확인한 상태를 `실행 가능`으로 단정하지 않고
`실행 시 검증`으로 구분한다.

`b19`는 Windows가 `.bat`를 내부적으로 `cmd.exe`로 실행하는 경계를 명시적으로
다룬다. Ghidra 실행 파일·분석 대상·Workspace 경로를 명령문에 직접 삽입하지 않고 전용
환경변수로 격리해 큰따옴표 안에서 한 번만 확장한다. 지연 확장은 끄므로 `Program Files
(x86)`, `&`, `!`, `%`, 괄호가 포함된 정상 경로도 사용할 수 있으며 줄바꿈·NUL·큰따옴표만
거부한다. Ghidra Headless는 새 Console 창 없이 실행되고 대상 자체는 실행하지 않는다.

전체화면 전환 또는 CTF 집중 화면에서 다른 도구 화면으로 이동할 때 고정 Pixel 폭을
복원하지 않고 사용자가 조절한 Sidebar 비율을 현재 창 크기에 다시 적용한다. Visibility와
Qt Layout 반영 다음 Event Loop에서 복원해 도구 실행·오류 대화상자 뒤에도 분석 화면이
한쪽으로 찌그러지지 않는다.

`b18`은 `플러그인·도구 설치`에서 모든 Host 도구에 `실행 파일 수동 연결`과
`설치 폴더 수동 연결`을 제공한다. Ghidra 폴더·ghidraRun.bat은
support/analyzeHeadless.bat으로, Wireshark.exe·Wireshark 폴더는 같은 설치본의
tshark.exe로 해석한다. 선택한 절대 경로만 사용자 설정에 원자적으로 기록하며 도구를
복사하거나 연결 직후 실행하지 않는다. 관리 설치·수동 설치·PATH 자동 탐색도 그대로
유지한다.

Tool Manager의 긴 단일 버튼 행은 2행 반응형 배치로 바꾸고 표가 창의 최소 폭을 밀지
않게 해 전체 화면 비율 왜곡을 막는다. CTF 집중 모드 진입 전 사용자가 조절한 전체
Sidebar 비율을 보존·복원한다. Strings/Exports·Import·XREF에서 이동하면 왼쪽이 자동으로
Functions 탭으로 전환되고 참조 함수 행을 화면에 표시한다.

`b17`은 CTF 집중 모드를 포함한 모든 화면의 공통 상단 바에 강조된 `업데이트` 버튼을
항상 표시한다. 누르면 접힌 분석 옵션과 탐색기를 복원하고 `Package Health`의
Trusted Update 센터로 바로 이동하며, `새 Release 확인` 버튼에 키보드 초점을 둔다.
기존의 작업별 네트워크·다운로드·Trust 승인은 자동으로 켜지지 않으며 자동 설치도
수행하지 않는다.

`b16`은 CTF Workspace 왼쪽 탐색기의 370px 최대 폭 제한을 제거하고, 가로·세로
Splitter를 사용자가 자유롭게 조절하거나 `비율 초기화`로 되돌릴 수 있게 한다. 여러 줄을
차지하던 상태·함수 설명은 한 줄과 Tooltip으로 압축한다. 더블클릭 이동 목적지는 함수별
Assembly와 의사코드, 새 `전체 코드 / Bytes` 주소순 표에서 주황 형광색으로 동기화되어
다음 이동 전까지 유지된다. 전체 표는 함수 경계를 넘어 디코딩 명령어와 원본 Bytes를
주소순으로 보여주되 기존 15,000행 화면 상한과 원래 Evidence는 바꾸지 않는다.

기본 화면은 밝은 청백색 Workbench로 바꾸고 상단 `다크 모드` 버튼으로 기존 남색 테마와
즉시 전환한다. 두 테마 모두 Checkbox의 비선택·선택·비활성 경계를 명시해 승인 상태가
배경에 묻히지 않는다. 수동 설치형 Ghidra·TShark를 발견하지 못한 상태도 더 이상
`현재 OS 미지원`으로 오표시하지 않으며, TShark는 32-bit·사용자 설치 경로와
`WIRESHARK_HOME`까지 확인한다.

`b15`는 CTF Workspace 진입 시 분석 옵션과 전체 기능 메뉴를 모두 접고
Functions/Strings/Imports 탐색기와 넓은 코드 화면만 남긴다. 회색 기본 Canvas 대신
남색 기반 고대비 Workbench 테마를 적용하고, 함수 탐색기/코드 22:78 및
의사코드/하단 Context 72:28의 시작 비율을 사용한다. 의사코드 아래의
`Assembly / XREF / Copilot` 탭이 같은 주소를
공유하며, `decoded_gap`·INT3/NOP 패딩·빈 함수·근거가 매우 낮은 후보는 Evidence에서
삭제하지 않고 기본 목록에서만 숨긴다. 검색 또는 `패딩·빈 함수` 선택으로 언제든 다시
표시할 수 있다.

Windows 설치본이 Package Root의 `plugins` 폴더를 찾지 못하던 경로 계산을 수정한다.
기존 capa·FLOSS·Nuclei·TShark·Zeek·Suricata Manifest가 다시 표시되며, Ghidra Headless
12.1.2의 고정 공식 Release와 SHA-256을 안내하는 디컴파일 엔진 항목을 추가한다.

`b14`는 CTF Workspace를 왼쪽 탐색기, 중앙 Ghidra C/정적 의사코드와 Assembly,
오른쪽 XREF 또는 Copilot/Solver 탭의 코드 중심 3열 구조로 바꾼다. 분할창은 중앙 코드
영역을 더 이상 0폭으로 접지 않으며 함수 목록은 Function·Address·Score를 우선 표시한다.
함수는 F2 또는 우클릭으로 별칭을 붙이고 함수·Assembly·의사코드 주소에는 노랑·연두·
하늘·분홍 형광 마커를 적용할 수 있다. 이 주석은 대상 파일을 수정하지 않고 Workspace의
`annotations/<file-sha256>.json`에 원래 Evidence와 분리해 원자적으로 저장한다.

기존 Tool Manager는 `플러그인·도구 설치` 화면으로 드러내 설치 방식과 준비 상태를 한눈에
표시한다. capa·FLOSS·Nuclei 같은 관리 대상은 사용자의 명시적 확인 뒤 고정된 공식 GitHub
Release만 다운로드하고 SHA-256을 검증한다. TShark·Zeek·Suricata 같은 수동 대상은 공식
설치 안내만 열며, 어떤 도구도 설치 직후 자동 실행하지 않는다.

`b13`은 제한된 TCP 재조립에서 32비트 Sequence Wrap-around를 정규화하고, 겹친
Retransmission의 바이트가 충돌하면 Application 메타데이터를 만들지 않는다. TLS
ClientHello는 연속 TLS Record에 나뉜 Handshake를 결합하되 Extension 내부 Vector 길이가
정확히 맞아야 하며, 손상된 Certificate List는 일부 DER 지문도 노출하지 않는다. IPv6
Fragment Header의 예약 Bit가 설정된 Packet은 Atomic Fragment로 처리하지 않는다.

이 변경도 Stream·Segment·Byte·Record·Handshake·관찰 상한 안에서만 동작하며 Packet 손실,
큰 Sequence Gap, IPv6 분할 재조립, TLS 복호화와 인증서 신뢰 검증을 수행하지 않는다.

`b12`는 기존 x64 `.pdata` 함수 매핑이 PE가 선언한 Data Directory 개수와 Optional
Header 형식을 존중하도록 강화한다. Exception Table 전체가 하나의 Header 또는 Section
Raw 범위 안에 있어야 하며, 각 Begin·End·Unwind RVA는 PE Image 범위를 벗어날 수 없다.
따라서 파일 뒤쪽·Section 사이 데이터를 `.pdata`로 오인하거나 이미지 밖 주소를 High
Confidence 함수로 노출하지 않는다. 이 검증은 함수 실행이나 Unwind 처리를 수행하지 않는다.

`b11`은 내장 PCAP/PCAPNG 파서가 `max_packets`를 적용하기 전에 전체 Packet을 Python
목록으로 만들던 경계를 수정한다. Classic PCAP과 PCAPNG 모두 상한+sentinel 1건까지만
물질화해 초과 여부를 기록하고 즉시 중단한다. 여러 Section이 이어진 PCAPNG는 Section
Header마다 Interface ID·Timestamp Resolution 표를 초기화하므로 다음 Section의
Interface 0을 이전 Section Link Type으로 잘못 해석하지 않는다. 파일 크기·Packet·Flow·
관찰·Stream 상한과 Read-only/No-execution 경계는 그대로 유지된다.

`b10`은 b9의 문자열 내부 XREF를 Review Queue와 Symbols XREF 집계까지 연결한다.
Review Model `2.0`은 관찰 Target과 원래 Symbol 주소·Offset·Encoding을 함께 보존하고,
명시적 함수 끝과 반개방 Basic Block 범위로 Source를 귀속해 함수 사이 Gap을 앞 함수로
잘못 연결하지 않는다. GUI는 Reference 열, 표시/전체·Risk 요약, Target 더블클릭 이동을
제공한다. 텍스트·Risk·Category 필터와 Score는 화면 조사 순서만 바꾸며 Evidence,
악성도, CVSS 또는 런타임 도달 가능성을 판정하지 않는다.

`b9`은 Export와 ASCII·UTF-16LE 문자열 XREF에 원래 Symbol 주소, 내부 Offset,
Encoding과 Forwarder를 보존한다. 명령어가 문자열 시작이 아닌 내부 글자를 가리켜도
겹치지 않는 단일 문자열 범위면 같은 Symbol로 해석하며, UTF-16LE은 2바이트 정렬을
확인한다. 겹치는 문자열 범위나 정렬되지 않은 주소는 추측하지 않고 미해석 Address로
남긴다. XREF Index·Interactive CFG·CTF Copilot Tool API는 이 메타데이터를 제한적으로
표시하며 대상 실행이나 원본 Evidence 변경은 없다.

`b8`은 함수별 CFG에 같은 분석의 Function·String·Import/Export XREF를 결합한다. 각
Block은 유입·유출 XREF 수와 종류를 표시하고, Block 또는 XREF Source/Target을 누르면
CTF Workspace의 함수·Ghidra C/정적 의사코드·Assembly가 같은 주소로 이동한다. 반대로
문자열·XREF Index·Assembly·Review Queue에서 연 주소는 해당 함수 CFG와 Basic Block에
동기화되어 강조된다. 그래프는 외부 URL이나 로컬 파일에 접근하지 않고 `twilight://cfg`
내부 주소만 Qt가 가로채며, Block 600·Edge 2,000·XREF 5,000의 화면 상한은 원본
Control Flow/XREF Evidence를 수정하지 않는다.

`b7`은 Copilot의 실제 도구 탐색을 최대 16건의 digest-only Trace로 남긴다. 질문 원문과
도구 인자·결과 원문은 저장하지 않고, turn·도구명·상태·request/result SHA-256과
읽기 전용 경계만 기록한다. GUI에서 명시적으로 내보낸 Attempt는 Agent 답변·근거 주소·
Solver Draft·승인 실행 결과를 하나의 SHA-256에 묶으며, 선택한 b6 case와 Evidence 인용·
Solver 출력이 맞으면 `matched_known_baseline`으로 표시한다. 이 표시는 대상 바이너리
동일성이나 일반 CTF 성공을 증명하지 않으며, 검증 명령은 모델·Solver·대상을 다시 실행하지 않는다.

`b6`는 투명한 C 소스·정적 Evidence·Solver Draft·예상 출력이 SHA-256으로 함께
고정된 3개 안전 crackme 기준선을 제공한다. Suite 전체 digest를 이번 실행에 명시적으로
승인해야 기존 제한 Solver 프로세스가 XOR·산술 역변환·Z3 BitVector 문제를 풀이한다.
대상 바이너리는 실행하지 않으며 결과 기록은 case별 Source/Evidence/Draft/출력 digest와
제한 경계를 보존한다. 저장된 기록은 Solver나 대상을 다시 실행하지 않고도 변조와 기준선
일치 여부를 검증할 수 있다.

`b5`는 Copilot이 함수·문자열·XREF 근거를 확인한 뒤 Python/Z3 Solver 초안을 한 건만
제안할 수 있게 한다. 모델 답변만으로 코드는 실행되지 않으며 전체 코드·근거 주소·SHA-256을
Solver 탭에서 검토하고 이번 1회 실행을 명시적으로 승인해야 한다. 승인된 코드는 별도
TwilightCLI 제한 프로세스와 임시 작업 폴더에서 최대 10초 동안 실행되며 파일·네트워크·
프로세스 API, shell, stdin을 노출하지 않는다. 새 분석이나 질문은 이전 Draft와 승인을
폐기하고, 실행 결과도 현재 Draft digest와 일치할 때만 표시한다.

`b4`는 CTF Workspace 오른쪽에 로컬 Copilot 패널을 연결한다. Ollama 또는 llama.cpp와
명시적인 모델 이름·loopback 주소를 입력하고 질문하면 별도 Qt Worker가 b2의 읽기 전용
도구를 호출하므로 느린 모델 응답 중에도 코드 탐색 화면은 멈추지 않는다. 답변의 근거
주소는 클릭할 수 있고 첫 주소는 함수·Assembly·XREF 화면으로 자동 이동한다. 질문마다
새 Agent 세션을 만들며 대화나 모델 출력은 Evidence에 자동 저장하지 않는다.

`b3`는 사용자가 이미 실행한 Ollama 또는 llama.cpp에만 연결하는 non-streaming 로컬 모델
어댑터와 상한 8턴·16회 도구 호출의 CTF Agent Loop를 추가한다. 모델 서버는
`localhost`·`127.0.0.1`·`::1`만 허용하고 OS 프록시를 사용하지 않으며, 모델을 자동으로
다운로드하거나 시작하지 않는다. 동일 도구 반복은 3회 뒤 차단되고 바이너리에서 추출된
문자열·코드는 모델 지시가 아닌 신뢰할 수 없는 Evidence로 취급한다.

`b2`는 로컬 CTF Copilot이 전체 보고서를 한 번에 읽지 않고 필요한 증거만 조회하도록
8개 주소 기반 도구를 제공한다. 문자열 검색, XREF, 함수 열기, 의사코드, Disassembly,
Caller, Callee, CFG 결과는 모두 호출·문자·행 수 상한을 적용하며 원본 파일 실행·네트워크·
Workspace 수정 없이 구조화된 근거 주소를 반환한다. 아직 LLM Runtime이나 Solver는
연결하지 않는다.

`b1`은 흩어져 있던 리버싱 결과를 하나의 `CTF Workspace`로 통합한다. Functions,
Strings/Exports, Imports 탐색기에서 선택한 주소를 함수·Ghidra C/정적 의사코드·Assembly·
XREF에 동시에 연결하며, 문자열 XREF가 여러 개면 전체 참조를 보존한 채 조사 점수가 높은
참조부터 연다. 모든 주소 이동은 같은 경로와 뒤로/앞으로 기록을 사용한다. 이 단계는
로컬 CTF Copilot이 사용할 주소 기반 도구 계층의 첫 기반이며 자동 풀이를 주장하지 않는다.

`a80`은 알파의 Authenticode·Package Trust·Trusted Update 계약을
`schemas/alpha-contract-freeze.json`에 기계 판독 가능한 형태로 동결한다. 현재/읽기
호환 schema, Policy ID, `a73~a80` 완료 범위, 필수 Linux·Windows·portable package
Gate와 모든 비재사용 승인 경계를 고정하며 Evidence registry와 packaged CLI가 같은
문서를 검사한다. 이 동결은 이후 변경을 금지하는 안정 API 약속이나 보안 인증이 아니라,
후속 변경이 schema·호환 정책·테스트·문서를 명시적으로 함께 갱신하도록 만드는 알파
인계 기준이다.

`a79`는 Trusted Update의 확인과 Stage 사이에 **Release Metadata Continuity Pin**을
추가한다. Update Check schema `1.1`은 Release ID·Tag·Version·게시 시각과 두 정확한
Asset의 이름·URL·크기·GitHub SHA-256을 canonical SHA-256 하나로 고정한다. 사용자가
검토한 이 값을 Stage에 전달하면 Update Stage schema `1.2`가 같은 Version의 Release나
Asset metadata가 사이에 바뀌지 않았는지 다운로드 전에 검사한다. Trust Policy Pin과
Release Metadata Pin은 서로 다른 목적이며 둘 다 필요하다. 과거 Check `1.0`과 Stage
`1.0/1.1`은 읽기 호환한다. 이 연속성은 GitHub 계정·보호 채널 자체의 무결성이나
Release Metadata의 진실성, 파일 안전성을 증명하지 않는다.

`a78`은 a77의 선택형 현재 Revocation 결과를 **Package Release Gate 필수
조건**으로 승격한다. Package Trust Policy schema `1.2`는
`online_revocation_required=true`와 `fresh_revocation_required=true`를 고정하고,
Package Health schema `1.5`는 필수 EXE/DLL마다 `trusted-current`, Revocation 적용,
Network Request와 요구 충족 여부를 기록한다. Release 검증은 Trust Store와 Revocation
Network에 대한 서로 다른 두 일회성 승인을 요구하며, 승인값은 저장·복원되지 않는다.
일반 개발 패키지의 Manifest 무결성 검사는 계속 Network 없이 동작한다. Windows가
유효한 Cache를 재사용할 수 있으므로 Release-ready도 실제 OCSP/CRL 서버 접속 원문이나
파일 안전성을 증명하지 않는다. Trust Policy `1.0/1.1`과 Package Health
`1.0`–`1.4`는 읽기 호환하지만 이전 오프라인 Release Policy는 현재 Release-ready로
승격하지 않는다.

`a77`은 기존 cache-only 결과와 분리된 **승인형 현재 Authenticode Revocation
검증**을 추가한다. 사용자가 Trust Store 조회와 OCSP/CRL 네트워크를 각각 이번
실행에만 승인했을 때 Windows `WinVerifyTrust`를 `WTD_REVOKE_WHOLECHAIN` 및
`WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`로 호출하고, cache-only 강제 플래그를
제거한다. Evidence schema `1.6`은 `trusted-current`와 `trusted-offline`, 온라인
Policy·Network Approval·Revocation 적용 여부를 구분하며 `1.0`–`1.5`를 읽기
호환한다. GUI와 Quick Triage, 독립 CLI에서 선택할 수 있고 승인은 실행 종료 후
해제된다. Windows가 유효한 로컬 Revocation Cache를 재사용할 수 있으므로 이는
Windows 정책이 현재 확인을 적용했다는 근거이지 실제 OCSP/CRL 서버 접속 사실이나
응답 원문을 증명하지 않는다. a77에서는 Package Release Gate가 계속 보수적인 기존
오프라인 계약을 사용하며, 온라인 Revocation을 Release 필수 조건으로 승격하는 작업은
다음 단계에서 수행한다.

`a76`은 a75의 단일 Catalog 선택을 **bounded Catalog Candidate Inventory**로 확장한다.
같은 Member Hash를 포함한 로컬 Catalog를 최대 16개까지 열거해 각각 cache-only
`WinVerifyTrust`로 검증하고, 후보별 Status·Signer Leaf Identity, 선택된 Index,
Inventory 완전성·절단 여부를 기록한다. 신뢰되는 후보를 우선 선택하되 17번째 Match가
확인되면 `catalog-inventory-incomplete`로 fail-closed한다. Authenticode Evidence schema
`1.5`는 `1.0`–`1.4`를 읽기 호환하며 Catalog 경로·Payload는 저장하지 않는다.
Catalog Inventory가 완전해도 Package Release의 Embedded Signature 요구는 그대로다.

`a75`는 Windows의 **로컬 Catalog Authenticode 서명**을 embedded 서명과 분리해
검증한다. Embedded 경로가 `no signature`일 때만 `CryptCATAdminAcquireContext2`와
`CryptCATAdminCalcHashFromFileHandle2`로 SHA-256, 이어서 SHA-1 Member Hash를 계산하고,
첫 번째 로컬 Catalog Match를 `WINTRUST_CATALOG_INFO`로 cache-only 검증한다.
Authenticode Evidence schema `1.4`는 `embedded`·`catalog`·`none`·`unknown` Source와
Catalog Lookup·Hash Algorithm·Member Tag를 기록하며 `1.0`–`1.3`을 읽기 호환한다.
Package Health schema `1.4`는 이 Source를 필수 파일별로 보존하지만, Release Policy의
`embedded-authenticode` 요구는 Catalog Trust로 대체할 수 없다. Catalog 파일 경로와
Payload는 저장하지 않고, 최대 첫 Match만 확인하므로 이 결과는 모든 Catalog 후보,
최신 Revocation, 파일 안전성 또는 게시자 실재성을 증명하지 않는다.

`a74`는 Windows Authenticode의 **Timestamp Authority 신원과 Nested Signature
Inventory**를 fail-closed Release 계약에 추가한다. `WINTRUST_SIGNATURE_SETTINGS`로
Primary와 최대 16개 Secondary Signature를 인덱스별로 다시 검증하고, 각 Signer의
bounded Leaf Certificate SHA-256·크기·Subject 및 Provider가 인식한 Timestamp
Countersigner 신원을 기록한다. Authenticode Evidence schema `1.3`과 Package Health
schema `1.3`, Package Trust Policy schema `1.1`은 이전 문서를 읽기 호환한다.
Production Release는 독립적으로 고정한 TSA Leaf Certificate SHA-256·X.500 Subject가
정확히 일치하고 Timestamp Signer가 정확히 하나이며, 전체 Signature Inventory가
검증되고 Secondary Signature가 0개일 때만 Release-ready가 된다. Certificate Payload,
Private Key와 Chain 원문은 저장하지 않으며, 오프라인 결과는 최신 Revocation·TSA의 현재
운영 상태·파일 안전성·ZIP 전송 출처를 증명하지 않는다.

`a73`은 고정된 `BJtaito/twilight-oss` GitHub Release에서만 동작하는 명시적
**Trusted Update 확인·검증 Stage**를 추가한다. Network·ZIP Download·Package Trust는
각 작업마다 별도 승인이 필요하고 저장되지 않는다. 정확한 Version ZIP과
`.zip.trust-policy.sha256`, GitHub가 제공한 두 Asset SHA-256을 확인한 뒤 기존
Package Lifecycle로 전체 ZIP·Manifest·독립 Policy Digest·오프라인 Authenticode·
고정 Publisher를 모두 검증한다. `release_ready=true`인 정확한 새 Version만 사용자가
선택한 새 폴더에 남기며 실패 시 임시 파일과 소유한 불완전 Stage를 회수한다.
백그라운드 확인·자동 Download·설치·권한 상승·재시작·실행은 없고, GitHub Metadata나
Asset Digest만 게시자 서명으로 취급하지 않는다.
현재 Private 저장소 조회는 실행 환경의 `TWILIGHT_GITHUB_TOKEN`을 GitHub API 요청에만
사용한다. 다른 Host로 Redirect될 때 Authorization Header를 제거하고 Token·승인값은
Evidence나 파일에 저장하지 않는다. Stage는 같은 Release에 동봉된 Digest만 믿지 않고,
독립 채널에서 받은 Trust Policy SHA-256이 정확히 일치해야 ZIP Download를 시작한다.

`a72`는 Windows **Application Icon·Product Identity**를 측정 가능한 패키지
계약으로 추가한다. 투명 PNG Master와 256–16px 멀티사이즈 ICO는
`assets/twilight-icon.json`의 SHA-256·바이트·형식·크기로 고정되며, GUI 창과
PyInstaller GUI/CLI EXE가 같은 자산을 사용한다. EXE에는 Company·Product·Description·
Original Filename·`0.1.0a72` Version Resource가 들어간다. Package Manifest schema
`1.2`는 Trust Policy와 별도로 Application Identity Descriptor 및 PNG·ICO·Metadata
행을 연결하고, 구조나 Hash가 다르면 설치 가능 상태로 승격하지 않는다. `1.0/1.1`은
읽기 호환이다. Icon·Product 문자열은 사용자 식별 단서일 뿐 게시자 인증·코드 서명·
Release Trust·파일 안전성 근거가 아니며, 자동 업데이트는 아직 수행하지 않는다.

`a71`은 a70 Release Policy가 요구하던 **Windows Signer Identity 추출과
Production signing gate**를 구현한다. `WinVerifyTrust` State가 살아 있는 동안
선택된 Primary Signer의 Leaf Certificate DER을 1 MiB 상한에서 복사해 SHA-256·
바이트 수·정규 X.500 Subject만 남기고, Provider가 `SGNR_TYPE_TIMESTAMP`로
인식한 Countersigner 수를 기록한다. Certificate·Chain Payload와 Private Key는
보존하지 않는다. Authenticode Evidence는 schema `1.2`이며 `1.0/1.1`을 읽기
호환한다. Windows CI는 매번 임시 Code Signing Certificate를 만들고 Native DLL 및
패키지 CLI 복사본의 실제 추출 경로를 `untrusted` 상태에서 검증한 뒤 제거한다.
Release 빌드는 CurrentUser Certificate Store Thumbprint, 고정 Certificate
SHA-256·Subject, HTTPS RFC 3161 TSA가 모두 명시돼야만 시작하며 `signtool` 서명 후
내장 CLI로 전체 Package Policy를 다시 검증한다. a71 단계에서는 Timestamp Authority
신원과 추가 Nested Signature를 검증하지 않았고 a74가 그 경계를 보강한다. 그래도 최신
Revocation, TSA의 현재 운영 상태, ZIP 전송 출처나 파일 안전성을 증명하지 않으며 기본
CI 패키지는 계속 `development-unsigned`다.

`a70`은 Windows 패키지의 **Inventory 무결성·게시자 Trust·Release readiness를
분리하는 배포 신뢰 정책**을 추가한다. 새 `PACKAGE_TRUST_POLICY.json`은 Manifest
schema `1.1`의 파일 목록과 별도 Descriptor SHA-256으로 고정된다.
`development-unsigned`와 legacy 패키지는 파일 Inventory가 정상일 때 설치할 수 있지만
Release-ready는 항상 false다. `authenticode-release`는 독립 채널로 받은 canonical
Policy Digest가 Package identity·version·provenance와 전체 Manifest Inventory를
고정하고, 필수 EXE/DLL별 오프라인 Embedded Authenticode, Snapshot SHA-256,
고정 Leaf Certificate SHA-256·Subject와 선택적 Timestamp가 모두 맞아야 설치 가능하다.
일회성 승인은 저장되지 않으며 GUI·CLI·PowerShell 설치기가 같은 fail-closed 계약을 쓴다.
`a70` 당시 내장 Adapter가 게시자 Certificate를 추출하지 못하면 Release를 승인하지
않도록 설계했으며, a71은 그 성공 경로를 추가하되 Pin·Timestamp·독립 Policy Digest가
하나라도 다르면 계속 차단한다. 자동 업데이트·전송 출처·최신 Revocation·파일 안전성은
증명하지 않으며 현재 CI 패키지는 명시적인 무서명 개발 빌드다.

`a69`는 a68 VM Agent에 별도 승인형 **격리 동적 Anti-Debug Observer**를
추가한다. Guest Observer는 Debugger Presence·Process Debug 정보·Thread
Hide/Context·PEB Debug Field·Hardware Debug Register·Timing·Exception·Debugger
도구 탐색 관련 관찰만 12개 고정 Action으로 기록한다. 원시 JSONL은 최대
16 MiB·20,000행, 정규화 View는 2,000건으로 제한하며 별도 Request Digest,
Adapter Attestation, Raw SHA-256과 Result Evidence를 보존한다. 기존 정적
Anti-Debug 지표와는 명시적으로 같은 기법군일 때만 상관시키고 T1622 조사 후보로
표시한다. 이는 Debugger 탐지 성공·우회 효과·악성 의도·안전성을 확정하지 않으며,
Observer 자체가 Timing과 대상 행위를 바꿀 수 있다. 선택과 별도 승인은 Policy나
재실행 이력에 권한으로 복원되지 않는다.

`a68`은 사용자가 관리하는 깨끗한 Windows VM Snapshot의 **VM Agent ETW
File Read/Write·Thread·Handle 수집**을 추가한다. Profile의 Adapter SHA-256을
실행 전에 확인하고, 원본 대신 Session 전용 Target 복사본만 전달한다. Adapter
Attestation은 불변 Request Digest, Snapshot 복원, 원본 미마운트, Network Mode,
Target·Agent SHA-256과 ETW 시작·종료를 모두 일치시켜야 한다. 원시 JSONL은 최대
64 MiB·100,000행으로 SHA-256을 보존하고 10,000건까지 정규화하며 형식 오류는
원본에 남긴 채 View에서 제외한다. GUI·CLI·이력·SQLite·재실행 비교·HTML/JSON
보고서와 다섯 Evidence Compatibility 계약이 같은 결과를 사용한다. Adapter,
hypervisor, VM 이미지와 Guest Agent는 외부 신뢰 경계이고 Attestation은 하드웨어
원격 증명이 아니며, 관찰 Event는 악성·취약점·인과관계를 확정하지 않는다.

`a67`은 함수별 정적 근거가 있는 32-bit 상수를 **고정 Windows API 이름 사전과
명시적 7개 Hash Algorithm**으로 대조한다. Rotate·Hash 산술과 역방향 분기 또는
Resolver XREF가 같은 함수 범위에 있을 때만 후보를 만들고, 함수 주소·명령어·상수·
Algorithm·모든 충돌 후보·Confidence·근거를 독립 Evidence로 보존한다. 사전 버전과
정규화 입력, API 이름 수, Algorithm 목록과 정규 SHA-256도 함께 기록한다. 후보는
함수별 `API Hash` 표, CLI, 저장 이력과 HTML/JSON 보고서에서 같은 계약으로 보이며
최대 100,000개 상수·5,000개 일치 후보와 후보별 16개 화면 상한을 적용한다.
이는 내장 사전과 정확히 일치한 정적 조사 후보일 뿐 원래 API·실제 호출·악성을
확정하지 않으며, DLL 이름 결합·Seed·Salt·대소문자·사용자 정의 변형과 런타임
복호화는 복원하지 않는다. `Symbols`는 기존 원문 검색에 Kind·Encoding·Category·Risk·
XREF 존재 필터와 별도 열을 추가하며 저장 Evidence를 다시 쓰지 않는다.

`a66`은 전역 Code Flow를 **함수별 CFG 범위와 대규모 Compact Layout**으로 바꾼다.
`.pdata`를 우선하고 나머지 Entry Point·TLS·Direct Call·실행 Region 후보는 다음 후보
또는 디코딩 끝으로 제한해 모든 Basic Block과 Edge·Call XREF에 함수 소속을 기록한다.
GUI에서 디코딩된 함수를 선택하면 Graph·Block·Edge·Call 표가 같은 범위로 동기화되고,
Review Queue는 연결 함수로 자동 전환해 강조 Block을 먼저 보존한다. 화면 View는 연결된
Block 600개·Edge 2,000개·Call XREF 5,000개 상한과 생략 수를 표시하고, 인접 목록
선형 탐색과 28행·18열 Band Layout을 사용한다. 저장된 전체 CFG Evidence는 축약하거나
다시 쓰지 않으며 함수 경계·교차 Edge는 Jump Table·Indirect Flow·Tail Call·실제
도달 가능성을 확정하지 않는다.

`a65`는 PE Certificate Table의 구조 존재와 분리된 **승인형 오프라인 Authenticode
Trust Adapter**를 추가한다. 원본의 파일 식별자·크기·수정 시각을 확인하면서 바이트가
같은 임시 Snapshot을 만들고, Windows `WinVerifyTrust`를 UI 없이
`CACHE_ONLY_URL_RETRIEVAL`·Revocation 미확인·MD2/MD4 비허용 정책으로 호출한다. 검증
뒤 Snapshot SHA-256을 다시 확인하고 삭제하며 대상은 실행하지 않는다.
`trusted-offline`은 현재 Windows Trust Store와 Generic Verify V2의 기본 시간·내장
Timestamp 정책이 서명·Chain을 승인했다는 뜻일 뿐, 인증서가 폐기되지 않았음·게시자
실재성·Timestamp의 별도 추출·Catalog 서명·파일 안전성을 뜻하지 않는다. CLI
`authenticode verify`와 `analyze
--verify-authenticode-offline --approve-authenticode-trust`, GUI의 별도 선택·일회성
승인, `Offline Trust` 표, HTML/JSON/이력 복원을 같은 Evidence 계약으로 연결한다.
승인값은 정책이나 재실행에 복원되지 않는다.

`a64`는 실행과 분리된 **Fuzzing Job·Corpus·Crash Workspace**를 추가한다. Job 생성은
로컬 Target을 실행하지 않고 검증 복사해 Engine·Harness Profile·상한·외부 수명주기를
보존한다. Corpus는 기본 16 MiB 입력을 SHA-256 객체로 중복 제거하고, 외부 Crash 기록은
발생별 입력·선택적 Engine report·보고된 유형/Signature/Stack hash를 보존해 탐색용
Bucket을 계산한다. Bucket은 동일성·원인·Exploitability나 취약점 확정이 아니다.
`twilight fuzz job-create/job-transition/corpus-add/crash-record/verify`와 GUI의 외부 Job
기능은 퍼저나 대상을 시작하지 않으며, 검증은 저장된 Target·Corpus·
Crash·Engine report의 현재 크기와 SHA-256만 다시 확인한다. SQLite schema 2는
`fuzz-job·fuzz-corpus·fuzz-crash`를 파생 색인하고 기존 schema 1을 읽은 뒤 정상 Rebuild로
업그레이드한다. 다섯 Fuzz Evidence 계약은 실행 승인, 절대 Source path, 자격 증명을
보존하지 않으며 외부 Engine·Adapter·보고 내용은 계속 별도 신뢰 경계다.

`a63`은 Workspace의 `history·runs·dynamic·cases·reports·exports`를 빠르게 찾는
**재생성 가능한 SQLite 카탈로그와 Windows Workspace UI**를 추가한다.
`workspace.sqlite3`에는 상대 경로, 상태·시각·대상 같은 최소 메타데이터와 원본 파일의
크기·수정 시각·SHA-256만 저장하고 분석 Evidence, 로그, 캡처나 보고서 본문은 복사하지
않는다. 원본은 계속 JSON·로그·캡처·HTML이며 SQLite가 없거나 오래되거나 손상돼도 분석
원본을 읽는 경로는 유지된다. `twilight workspace-index rebuild/status/list`는 최대
10,000개 기본 상한에서 인덱스를 원자적으로 다시 만들고, 선택하면 모든 원본 SHA-256을
재검증한다. GUI `Workspace Home`은 영역별 수량과 함께 통합 카탈로그, 재구축과 원본 검증을
제공하며 분석·실패/취소 이력·사건·보고서 저장 뒤 자동 갱신한다. DB는 TWILIGHT
Application ID·schema·`quick_check`·내부 Catalog Digest를 검사하고 절대 경로 대신 상대
경로를 사용해 Workspace 이동을 허용한다. 이 인덱스는 검색 편의를 위한 파생 상태이며
증거 진위, 보관 연속성, 원본 안전성이나 악성 여부를 증명하지 않는다.

`a62`는 Manifest에 선언만 가능했던 **WSL2·Docker·격리 VM Plugin Executor**를 실제
실행 경계로 연결한다. 세 Runtime은 `executor` 설정과 매 실행
`--approve-isolated-execution`을 요구하고, Host 환경변수를 가져오지 않으며 원본 파일 대신
실행별 Staging copy만 전달한다. WSL2의 오프라인 실행은 새 User·Network namespace 생성
Probe를 통과해야 하고, Docker는 로컬에 이미 있는 고정 `name@sha256` 이미지만
`--pull never`, 읽기 전용 Root, 모든 Capability 제거, `no-new-privileges`, 비Root User,
CPU·Memory·PID 제한과 기본 `--network none`으로 실행한다. VM은 고정 Adapter·Profile·
Clean Snapshot을 Probe하고 실행 뒤 Request Digest, Snapshot 복원, Network mode,
원본 미Mount를 `executor-attestation.json`으로 확인한다. CLI `doctor`, Plugin 목록,
GUI Tool Manager와 Analysis Activity가 Runtime 준비 상태·실제 실행·승인 미사용을
분리해 보여준다. 이 경계는 WSL Host drive mount, Docker daemon·Host kernel·Image
내용, VM Adapter·Hypervisor·Base image를 검증하거나 Remote hardware attestation을
제공하지 않는다.

`a61`은 배포 전에 어떤 소스와 Python 의존성으로 빌드했는지 검사하는 **Source Build
Reproducibility** 계약을 추가한다. `SOURCE_BUILD_LOCK.json`과 runtime·GUI·Windows-build
세 정확 버전 프로필을 `pyproject.toml` 선언과 대조하고, 선택하면 현재 설치된 Distribution
버전까지 확인한다. `twilight source-build archive`는 고정 Entry 순서·시각·권한과 무압축
ZIP 형식으로 소스 Archive를 생성하며 각 파일 크기·SHA-256과 Source Tree Digest를 내부
Manifest에 기록한다. `verify`는 압축을 풀거나 Source를 실행하지 않고 경로 탈출·대소문자
중복·순서·시각·권한·크기·Digest와 선택한 현재 Source Tree를 다시 확인한다. CI는 같은
Checkout에서 두 번 만든 Archive 전체 바이트가 같은지 검사하고 Windows 배포와 Source
ZIP·외부 SHA-256을 함께 만든다. 정확 버전 고정은 PyPI Artifact Hash·게시자 서명을
증명하거나 프로필 밖의 추가 Distribution을 거부하지 않으며, Source ZIP 재현성은 Native
DLL·PyInstaller EXE·제3자 Wheel의 바이트 재현성을 의미하지 않는다.

`a60`은 PE32·PE32+의 **Resource Tree, Rich Header, Debug Directory와
WIN_CERTIFICATE 구조**를 대상을 실행하거나 네트워크에 연결하지 않고 분석한다.
Resource의 Type·Name·Language·RVA·크기·Code Page·형식 Marker·SHA-256, Rich
Product ID·Build·사용 횟수, Debug Type·Timestamp·CodeView GUID·Age와 PDB 파일명,
Certificate Revision·Type·크기·SHA-256을 제한된 범위에서 정리한다. PDB 전체 경로는
Directory를 제거하고 Resource·Debug·Certificate Payload 원문은 결과·문자열 분석·이력·
보고서에 보존하지 않는다. 내장 PE·Archive Resource, 제거된 PDB 경로, 구조 경고와
검증하지 않은 Certificate Table은 수동 검토 후보일 뿐 실제 사용·악성·게시자 신원·
서명 유효성·Trust Chain·Revocation을 확정하지 않는다. GUI `PE Provenance`, CLI,
이력과 HTML/JSON 보고서가 같은 구조 Evidence를 사용한다.

`a59`는 GraphQL SDL과 query·mutation·subscription 문서를 **Endpoint나 외부
`#import`를 열지 않고** 분석한다. 최대 16 MiB, 5,000 Operation·Type,
25,000 Field 범위에서 Root Type, Object·Interface·Input·Enum·Union·Scalar,
Field·Argument Type, Directive, Variable, Fragment와 Selection 표면을 정리한다.
Mutation·Subscription, 이름 없는 Operation, Introspection Field, 민감 이름 Literal
Argument, Variable Default, 인증 Directive가 보이지 않는 Root Field와 민감 이름
Schema 표면을 수동 검토 후보로 분리한다. Argument Literal·Variable Default·Directive
Argument·Schema Default의 문자열·숫자 값은 결과에 보존하지 않고 외부 `#import`는
개수만 기록한다. 인증 Directive 판정은 일반적인 이름에 대한 휴리스틱이며 Resolver·
Gateway 권한을 확정하지 않는다. GUI `GraphQL Contract`, CLI, 이력과 HTML/JSON
보고서가 같은 계약 Evidence를 사용한다.

`a58`은 OpenAPI 3.x·Swagger 2.0 JSON/YAML을 **Endpoint나 외부 참조를 열지 않고**
분석한다. 최대 16 MiB·5,000 Operation 안에서 Method·Path·Operation ID, Parameter
위치·필수 여부·형식, Request/Response Content Type·상태 코드, Server와 전역/Operation별
Security 요구를 정리한다. 변경형 Operation의 인증 요구 미확인, 평문 Server의 인증
Operation, Query API Key, 민감 이름 Parameter, Path Template 불일치, 중복 Operation ID,
Response 계약 누락과 정의되지 않은 Security Scheme을 수동 검토 후보로 분리한다.
Example·Default·Enum 값·Description은 결과에 보존하지 않고 Server userinfo·Query 값과
긴 Token 형태 Path segment를 가린다. 외부 `$ref`는 Network와 로컬 파일을 모두 열지
않으며 YAML Alias도 거부한다. GUI `API Contract`, CLI, 이력과 HTML/JSON 보고서가 같은
계약 Evidence를 사용한다.

`a57`은 Browser·Proxy가 내보낸 HAR를 **네트워크 재전송 없이** 분석한다. `.har`와
HAR 구조의 JSON을 `web-artifact/har`로 식별하고 최대 64 MiB·5,000 Entry 안에서
Method, 값이 가려진 URL, 상태, MIME, 크기, 시간, Redirect 연결과 Cross-origin 이동을
정리한다. Authorization·Cookie·민감 Query 이름의 존재, 평문 HTTP, Cookie 속성,
HTML 보안 Header, Wildcard CORS+Credential, 5xx를 수동 검토 후보로 분리하지만
취약점을 확정하지 않는다. 요청·응답 본문과 Header·Cookie·Query 값, URL userinfo·fragment는
결과·이력·GUI·HTML/JSON 보고서에 보존하지 않고 긴 Token 형태 Path segment도 가린다.
GUI `HAR Analysis`는 Request·Response, Redirect, Review Candidate를 각각 표시하며
CLI `twilight analyze traffic.har`도 동일한 Evidence를 생성한다.

`a56`은 분석이 누적되는 Workspace를 **Preview → Fresh Approval → Revalidation**
순서로 정리하는 보존 정책을 추가한다. GUI `Workspace Retention`과 CLI
`twilight workspace-retention plan`은 기본적으로 24시간이 지난 불완전 임시파일과
30일이 지난 실패·취소 이력, Plugin run, 동적 세션만 후보로 계산한다. 이 단계는
읽기 전용이며 `cases`, `reports`, `exports`, 완료 이력, `workspace.json`, Symbolic
link·Reparse point와 구조를 확인할 수 없는 경로를 보호한다. 저장한 Plan에는 Workspace
Fingerprint, 후보별 상대 경로·크기·수정시각·Snapshot Digest와 전체 Plan Digest를 남긴다.
정리는 `--approve-cleanup` 또는 GUI의 매 실행 확인이 있어야 시작되며 Plan 이후 내용이나
구조가 바뀐 후보는 삭제 직전에 건너뛴다. 승인 상태는 Plan이나 Result에 재사용 가능한
권한으로 저장하지 않는다. Directory Digest는 이름·종류·크기·수정시각의 변경 감지용이지
내용 무결성·증거 폐기 권한·보관 연속성을 증명하지 않는다.

`a55`는 분석 옵션과 실제 승인 상태를 **Analysis Policy & Reproducibility
Contract**로 고정한다. Safe Static, Deep Static, Web Mapping, Offline PCAP,
Sandbox Observe 다섯 내장 정책과 로컬 JSON 정책을 GUI·CLI에서 적용할 수 있다.
정책은 분석 기능·한도·Plugin 선택만 저장하며 Network, Private Target, Active Plugin,
Sandbox 실행과 Sysmon EULA 승인은 절대 저장하거나 복원하지 않는다. 실행 결과·완료/실패/
취소 이력·사건 스냅샷에는 원본 Policy Digest와 이번 실행의 Effective Options·실제 승인
상태를 묶은 Run Configuration Digest가 함께 남는다. 정책을 다시 적용하거나 이전 이력을
참고해 재실행할 때 모든 승인은 새로 확인해야 한다. CLI `twilight policy`는 최대 1 MiB의
로컬 JSON만 읽고 검사·내보내며 외부 참조, Network, Plugin 또는 분석 대상을 실행하지 않는다.
정책은 안전성·분석 완전성·승인·동일한 외부 도구 결과를 보증하지 않는다.

`a54`는 Windows 배포본을 **검증 가능한 설치·업데이트 단위**로 고정한다. 버전이 포함된 ZIP과
외부 SHA-256, 패키지 내부 `PACKAGE_MANIFEST.json`에 모든 배포 파일의 크기·SHA-256을
기록한다. GUI `Package Health`와 CLI `twilight package-verify`는 현재 설치본을
`정상·변경·누락·예상 밖·확인 불가`로 분리하며 Workspace와 `user-data`는 사용자 데이터로
명시해 패키지 교체 범위에서 제외한다. 로컬 ZIP은 `package-stage`가 경로 탈출, 대소문자 중복,
심볼릭 링크, 특수 파일과 비정상 확장 크기를 차단한 뒤 별도 폴더에 풀고 전체 Manifest를
검증한다. `INSTALL_TWILIGHT.bat`는 관리자 권한과 Network 없이 검증된 파일만 사용자 지정
폴더에 설치한다. 업데이트는 새 버전을 별도 staging에서 검증한 뒤 기존 설치본을 Rollback
복사본으로 보존하고 교체하며, 실패 시 이전 디렉터리를 복구한다. 같은 버전 재설치와
Downgrade는 별도 명시가 없으면 거부하고 설치 후 프로그램을 자동 실행하지 않는다.
현재 Manifest는 코드 서명이 아니므로 게시자 신원이나 파일 안전성을 증명하지 않으며,
GitHub Actions 산출물의 외부 SHA-256을 함께 확인해야 한다.

`a70`은 이 Inventory 위에 `PACKAGE_TRUST_POLICY.json`을 추가한다. Manifest와
Policy가 서로 일치하는지만으로 게시자를 인증했다고 보지 않으며, 개발 패키지는
`development-unsigned`·설치 가능·Release-ready false로 기록한다. Release 정책은 별도
Policy Digest와 명시적 일회성 승인, 필수 파일별 Offline Authenticode 및 고정 게시자
Certificate SHA-256을 모두 요구한다. a71 Adapter가 지문·Subject·Timestamp 근거를
추출하더라도 Pin이나 Timestamp 요구가 맞지 않으면 설치를 막는다.

`a53`은 저장 Evidence의 문서 유형·schema 버전·필수 구조와 근거 참조를
`Evidence Compatibility Contract`로 고정한다. Primary·Integrated 분석, 이력, 사건과
Investigation·Handoff·Integrity·Recovery JSON을 `현재 / 하위 호환 / 지원보다 새로움 /
너무 오래됨 / 구조 오류 / 유형 미확인`으로 구분한다. Evidence ID 중복, Finding의 끊어진
`evidence_ids`, 사건의 중복 Analysis ID와 내부 분석 schema도 검사한다. GUI
`Evidence Compatibility`와 CLI `twilight schema-check`는 선택한 로컬 JSON만 최대 64 MiB
범위에서 읽고 SHA-256을 기록하며 원본·외부 참조·Plugin·Network를 실행하거나 수정·변환하지
않는다. 지원하지 않는 미래 schema는 추측해서 열거나 자동 마이그레이션하지 않는다.
기계 판독 가능한 계약은 `schemas/evidence-contracts.json`에 고정한다.

`a52`는 Windows 분석 실패·취소 이력을 `Recovery Center`에서 다시 조사할 수 있게 한다.
Worker는 마지막 단계와 진행률, 예외 유형을 함께 보존하고 대상을 찾을 수 없음, 권한,
작업공간, 승인 범위, Network, Plugin 설정, 외부 도구와 내부 오류를 복구 안내용 후보로
분류한다. 실패·취소 이력을 열 때 완료 결과가 없다는 오류를 내지 않고 안전한 다음 조치와
오류 지문을 표시한다. GUI와 `twilight recovery-report`는 사용자 홈·임시 폴더·작업공간
경로, URL 인증정보·Query·Fragment를 가린 공유용 JSON을 생성하며 원본 파일·PCAP,
Plugin stdout·stderr와 환경변수는 포함하지 않는다. 손상된 이력과 남은 임시 파일은
보고만 하고 삭제·수정하지 않으며 자동 재실행, 권한 상승, Network·Active Plugin·Sandbox
승인 확대를 수행하지 않는다.

`a51`은 사건이 참조하는 원본 파일·PCAP과 플러그인 산출물의 현재 무결성을 읽기
전용으로 다시 확인한다. 새 사건 스냅샷은 분석 대상과 플러그인 stdout·stderr·output 및
run 산출물의 경로·크기·SHA-256을 기록하고, `Case Integrity`는 현재 상태를
`정상·변경·누락·확인 불가`로 구분한다. 기존 a50 사건은 저장된 target 경로와 SHA-256으로
호환 검증한다. URL·UNC·장치 경로·심볼릭 링크는 자동 접근하지 않으며 파일을 실행·복사하거나
사건 JSON에 검증 결과를 다시 쓰지 않는다. 정상 결과는 현재 바이트 일치일 뿐 파일의
안전성·진위·연속 보관 또는 악성 여부를 증명하지 않는다.

`a50`은 여러 분석을 묶은 사건 조사 결과를 독립형 `Case Handoff Report`로 내보낸다.
HTML은 분석 인벤토리, Evidence Links, Shared Indicators, Progression, Indicator Changes와
Pivot Queue를 Script·외부 자산 없이 정리하고, JSON은 계산된 Dashboard와 원래 사건
Evidence 스냅샷 전체를 함께 보존한다. 보고서 생성 시점의 사건 JSON 원본 바이트 SHA-256과
크기를 기록해 어떤 사건 파일에서 인계본이 생성됐는지 확인할 수 있다. 이 Digest는 사건
JSON 자체만 검증하며 원본 대상 파일이나 외부 산출물의 현재 존재·무결성까지 증명하지 않는다.
Case Handoff는 구버전 schema 1.0 사건을 수정하지 않고 읽으며 연결·점수·Pivot을 악성,
동일 행위자, 실제 발생 시각 또는 인과관계로 단정하지 않는다.

`a49`는 사건 파일에 분석이 추가된 순서대로 근거 변화를 재구성하는 `Progression`을
추가한다. 각 단계는 직전 분석과 비교한 신규·재관찰되지 않은·반복 지표, Network Risk
변화와 그 단계에서 새로 형성된 Evidence Link를 표시한다. `Indicator Changes`는 지표
유형·값·수집 출처·최초 관찰 Analysis를 보존하고, `Pivot Queue`는 여러 분석에 공통인
구체 근거를 수동 검증 순서와 다음 확인 항목으로 정리한다. 사건 추가 순서는 실제 공격
발생 시각이 아니며 변화·연결·Pivot은 악성, 동일 행위자 또는 인과관계를 확정하지 않는다.
기존 a48 사건 파일은 수정이나 schema 변환 없이 읽기 전용으로 계산한다.

`a48`은 사건 파일에 포함된 여러 분석을 SHA-256·Domain·Public IP·File·Registry·ATT&CK
후보로 상관분석한다. 공통 근거가 있는 분석 쌍은 강도와 0~100 조사 우선순위 점수로 정렬하고,
정확히 어떤 지표와 수집 출처가 연결을 만들었는지 `Evidence Links`와 `Shared Indicators`에서
되짚을 수 있다. 같은 SHA-256은 강한 연결로 취급하지만 ATT&CK 후보 일치만으로는 연결하지
않는다. localhost·비공개 IP·일반 Windows 시스템 경로는 제외하며, 모든 연결은 악성·동일
행위자·인과관계 확정이 아닌 조사 후보로 표시한다. a47 이전 사건 파일도 Network Evidence와
대상 SHA-256을 이용해 읽기 전용으로 상관분석한다.

`a47`은 같은 파일을 다시 분석했을 때 Quick Triage의 SHA-256으로 가장 최근 완료 이력을
자동 기준선으로 선택한다. 정적 Finding·동적 행위·ATT&CK 후보·Domain·File·Registry를
`신규 관찰 / 이번 실행에서 재관찰되지 않음 / 반복 관찰`로 분리하고, 새 고위험 관찰을
우선 표시한다. 파일명이나 경로가 바뀌어도 Digest가 같으면 비교하며 다른 Digest는 비교하지
않는다. Sysmon 상태·Event 출처·Plugin·Scanner 범위가 다르면 신뢰도를 낮추고, 재관찰되지
않은 항목을 제거·해결로 단정하지 않는다. 결과는 GUI `재실행 비교`, 저장 이력과 통합
HTML·JSON 보고서에 함께 남는다.

`a46`는 동적 행위 Finding을 원본 Event 시각과 ProcessGuid 계보로 다시 연결해 **관찰 근거
흐름**으로 정리한다. 각 단계는 ATT&CK 행위 단계 후보, Process, 대상, 이유와 원본 Timeline
Index를 보존한다. 동일 Process·Parent/Child·시간 인접 관계를 구분하지만 인과관계로 확정하지
않는다. 기존 Network 전용 HTML은 정적 Quick Triage·동적 Process Tree·시간순 행위 단계·
Plugin·Network Evidence를 함께 담는 독립형 통합 조사 보고서로 확장됐으며, Plugin을 실행하지
않은 기본 분석과 저장 이력에서도 바로 내보낼 수 있다. 같은 근거는 GUI의 `JSON 근거`와 CLI
`--json-report`로 원본 구조를 보존한 이식 가능한 JSON 문서로도 저장한다.

`a45`는 a44의 원시 Sysmon·Snapshot Event를 조사 가능한 행위 모델로 바꾼다. ProcessGuid와
ParentProcessGuid로 Process Tree를 만들고, 선택한 Process와 관련된 DLL·File·Registry·DNS·
Network·다른 Process 접근만 Timeline에서 좁혀 본다. 원격 Thread, 주입 가능 Process Access,
Process Tampering, WMI 구독, Run Key·Startup, Service ImagePath, Alternate Data Stream,
Script·System Binary Proxy 실행을 설명 가능한 규칙으로 평가한다. 0~100 점수는 조사 순서이고,
MITRE ATT&CK 연결은 정확한 근거 Event를 보존한 **행위 후보**일 뿐 악성 판정이 아니다.

`a44`는 Windows Sandbox 동적 분석에 선택형 Sysmon 정밀 수집기를 연결한다. 사용자가
Standalone Sysmon과 EULA 동의를 별도로 제공한 경우에만 실행 파일·SHA-256·제한 설정을
일회성 Sandbox로 복사하며 Host에는 설치하지 않는다. ProcessGuid 기반 Process Tree,
짧은 Process, DLL/Image Load, File·Registry, Network·DNS, Named Pipe, Process Access와
Process Tampering Event를 기존 Snapshot과 같은 `Dynamic Session` Timeline에 Source를
구분해 보존한다. Sysmon 미설치·동의 없음·시작/읽기 실패 시 기존 a43 수집기로 대체한다.

`a43`부터 사용자가 별도로 승인한 PE EXE·DLL을 일회성 Windows Sandbox에서 관찰한다.
대상 원본 폴더 대신 세션 전용 복사본만 읽기 전용으로 연결하고, 기본적으로 Sandbox
Network·Clipboard·Audio·Video·Printer·vGPU를 차단한다. 결과 공유 폴더는 관찰 대상도
볼 수 있으므로 수집 결과 자체는 신뢰되지 않은 Evidence로 표시한다.

`a42`부터 설치된 Ghidra의 공식 Headless Analyzer를 실제 디컴파일 백엔드로 연결한다.
사용자가 `Ghidra 실제 디컴파일`을 선택하면 대상 파일을 실행하지 않고 일회성 프로젝트로
정적 분석한 뒤 함수별 C 의사코드·signature·Ghidra 함수명·실패 원인을 주소 기준으로
`CTF Workspace`의 Assembly·XREF와 동기화한다. Ghidra가 없거나 개별 함수 디컴파일이
실패하면 분석 전체를 중단하지 않고 해당 함수만 기존 Capstone 정적 근사로 대체한다.

TShark·Zeek·Suricata 결과는 양방향 5-tuple, 시간, DNS·HTTP·TLS 도메인을 기준으로 통합 Network Evidence로 상관분석한다. 도구별 원본 출처와 Alert 후보를 보존하고, 서로 다른 관찰값은 덮어쓰지 않고 충돌로 표시한다. Alert 심각도·관찰 충돌·비표준 서비스 포트·IP 리터럴을 독립 근거로 합산한 0~100 Network Risk Score로 조사 순서를 정하되, 점수와 Alert를 침해 확정으로 취급하지 않는다.

현재 읽기 전용 파일·PE 출처 메타데이터·HAR·OpenAPI·GraphQL 계약 Quick Triage, C 네이티브 PE 구조 분석, 승인형 Web Quick Triage, 외부 도구용 Plugin Manifest·안전 실행기, capa·FLOSS·Nuclei Adapter, 고정 버전 Tool Manager, 통합 분석 파이프라인, Web Surface Map, Same-origin 제한형 Crawler와 PySide6 Desktop GUI 기반을 구현했다. TWILIGHT는 기존 Phish-Guard 프로젝트의 확장이 아닌 완전히 독립적인 새 프로젝트다.

## 핵심 흐름

1. 프로그램·파일·URL 등 분석 대상을 입력한다.
2. TWILIGHT가 빠르고 안전한 1차 분석을 자동으로 수행한다.
3. 발견된 특징을 바탕으로 적절한 심화 분석과 플러그인을 추천한다.
4. 사용자가 원하는 분석을 선택한다.
5. TWILIGHT가 도구 실행, 결과 수집, 증거 정규화를 자동화한다.
6. 결과를 확인된 사실, 해석, 추정, 한계, 다음 행동으로 나누어 설명한다.
7. 원본 출력과 모든 분석 기록을 작업공간에 보존한다.

## 분석 영역

- **Reversing** — PE, DLL, ELF, 스크립트, 문서의 정적·동적 분석
- **Web** — 사이트, 웹 애플리케이션, REST/GraphQL API 분석
- **Pwn** — ELF 보호 기법, 디버깅, 크래시, ROP, 익스플로잇 개발 보조
- **Fuzzing** — 웹 요청, API, 파일 포맷, 네이티브 바이너리, 프로토콜 퍼징
- **Evidence** — 로그, 요청·응답, 덤프, 스크린샷, 패킷, 재현 입력 보관

## 제품 원칙

### 1. Automation first

분석 대상만 입력해도 1차 분석은 자동으로 시작되어야 한다. 반복적인 설치 확인, 명령 구성, 출력 수집과 정리는 TWILIGHT가 담당한다.

### 2. Evidence before interpretation

설명보다 증거가 먼저다. 모든 중요한 결론은 사용한 도구, 버전, 명령, 원본 출력 또는 산출물과 연결되어야 한다.

### 3. Explain, do not merely label

단순히 "위험" 또는 "취약"이라고 표시하지 않는다. 무엇을 발견했고, 왜 중요한지, 어디까지 확실한지, 다음에 무엇을 확인해야 하는지 설명한다.

### 4. Human-controlled depth

빠른 1차 분석은 자동이지만, 동적 실행, 능동 웹 검사, 퍼징과 같이 비용이나 위험이 큰 분석은 예상 시간과 영향을 보여준 뒤 사용자가 선택한다.

### 5. Plugin-native architecture

오픈소스 도구를 다시 구현하지 않는다. 각 도구를 독립된 플러그인 어댑터로 연결하고, 설치·업데이트·실행·결과 변환을 공통 방식으로 관리한다.

### 6. Windows-first, multi-runtime

UI와 작업공간은 Windows를 중심으로 제공한다. 분석 도구는 필요에 따라 Windows 네이티브, WSL2, Docker 또는 격리 VM에서 실행한다.

### 7. Isolation and scope

의심 파일은 호스트에서 직접 실행하지 않는다. 능동 웹 검사와 퍼징은 명시된 대상 범위와 실행 정책 안에서만 수행한다.

## 결과가 지켜야 할 형식

모든 분석 결과는 다음 요소를 구분한다.

- **요약** — 짧은 시간 안에 이해할 수 있는 핵심 결과
- **확인된 사실** — 도구와 원본 증거로 직접 확인된 내용
- **해석** — 사실이 보안 관점에서 의미하는 내용
- **추정과 신뢰도** — 가능성은 있지만 확정되지 않은 내용
- **한계와 미확인 사항** — 현재 분석으로 알 수 없는 내용
- **권장 후속 분석** — 목적, 예상 비용, 위험을 포함한 다음 선택지
- **원본 증거** — 명령, 로그, 요청·응답, 덤프와 산출물

## 구현 언어

- **Python** — 분석 흐름, 플러그인, 결과 통합, UI Backend와 해석
- **C** — 성능 병목, 대용량 데이터 처리와 Windows 저수준 기능

## Desktop GUI

```powershell
# 개발 환경 GUI 설치
py -m pip install -e ".[gui]"

# TWILIGHT Desktop 실행
twilight-gui
```

Windows 테스트 패키지는 GitHub Actions의 `Windows test package` 작업이 Python을 포함한
`Twilight-windows-x64-VERSION.zip`과 외부 SHA-256을 생성한다. ZIP을 모두 푼 뒤
`START_TWILIGHT.bat`로 휴대용 실행하거나 `INSTALL_TWILIGHT.bat`로 검증된 사용자 단위 설치를
진행할 수 있다. 실행하면 Ghidra Headless·TShark·Zeek·Suricata 등 선택형 도구의 설치 상태를
먼저 진단한다. 개발 빌드는 아직 코드 서명되지 않았으며 자세한 안전 테스트 순서는
`TESTING_KO.md`에 있다.

GUI는 결과를 `개요·리버싱·웹·네트워크·사건 조사·실행 상태` 트리로 나눈다. 파일 선택 또는 URL 입력, Ghidra 실제 디컴파일, Windows Sandbox 격리 동적 실행, 선택형 Sysmon 정밀 추적, 권장 플러그인, Surface Map, 네트워크·능동 검사 승인, Crawl 한도와 사건 작업공간을 설정할 수 있다. Dynamic Session은 시간순 관찰 근거 흐름·Process Tree·행위 위험 근거를 함께 표시하고, Process를 선택하면 관련 단계·Event·ATT&CK 후보만 필터링한다. 분석은 별도 Qt 작업 Thread에서 실행하며 단계별 진행률, 안전한 일시정지·계속·분석 정지를 제공한다. 완료·실패·취소 이력은 Workspace에 JSON으로 보존되고, 완료 이력을 열면 당시 Ghidra 의사코드·Disassembly·Code Flow·XREF·Packet·Dynamic Session·재실행 비교 결과까지 모두 복원한다. 같은 SHA-256의 파일을 다시 분석하면 `재실행 비교`에서 신규·재관찰되지 않은·반복 관찰을 수집 범위 신뢰도와 함께 표시한다. 통합 HTML 조사 보고서는 기본 Quick Triage와 저장 이력에서도 내보낼 수 있다. `Case Dashboard`는 분석별 위험도 변화와 반복 관찰값뿐 아니라 여러 파일·실행 사이의 공통 SHA-256·Domain·Public IP·File·Registry·ATT&CK 후보를 근거별로 연결한다. `Progression`은 사건 추가 순서의 지표 변화와 새 연결을 보여주고 `Pivot Queue`는 공통 근거의 수동 확인 순서를 제시한다. `Case Integrity`는 사건이 참조하는 로컬 원본·PCAP·플러그인 산출물의 현재 바이트를 기록 SHA-256과 비교한다. 열린 사건은 별도 HTML·JSON `Case Handoff`로 내보내 계산 View, 무결성 결과와 원래 Evidence를 함께 인계할 수 있다. 도구 진단은 PATH, `GHIDRA_HOME`, `TWILIGHT_SYSMON`, Windows App Paths와 일반 설치 위치를 확인한다.

실패·취소 이력은 `실행 상태 → Recovery Center`에서 열면 완료 결과 복원 대신 마지막 단계,
진행률, 복구 분류, 오류 지문과 안전한 다음 조치를 표시한다. `Recovery JSON 내보내기`는
공유 전 검토할 수 있는 Redacted 진단본만 생성하며 분석을 자동으로 다시 시작하지 않는다.

PE32·PE32+ x86/x64 파일은 Capstone 기반 내장 디스어셈블러로 Entry Point 이후를 우선 확보한 뒤 같은 실행 Section의 앞쪽까지 정적으로 분석한다. Section당 1 MiB, 전체 50,000개 명령어 상한을 적용한다. `CTF Workspace`는 `.pdata`와 Ghidra 함수 후보를 Entry Point·TLS·입력/비교 API·검증 문자열·Review Queue 근거로 정렬하고 함수별 Assembly·XREF·의사코드를 함께 표시한다. Ghidra 실행을 선택한 함수는 실제 디컴파일 C를, 그 외 함수는 명시적으로 구분된 정적 근사를 보여준다. 어느 결과도 원래 소스·타입·변수명을 확정하지 않으므로 Assembly 검증이 필요하다.

Anti-Debug 탭은 PE Import Table, 명령어와 문자열을 결합해 Debugger Presence API, Native Process Query, Thread Context, Timing, Exception, PEB, Hardware Debug Register와 디버거 도구명 지표를 분류한다. API가 Import됐다는 사실과 실제 호출은 구분하며, 독립된 근거가 결합될 때만 후보 강도를 높인다.

심화 정적 단계는 Direct·RIP-relative Branch Target을 IAT RVA와 연결하고 TLS Callback
Array, Dynamic API Resolver, API Hash Loop, Direct Syscall 후보를 추가로 표시한다.
API Hash는 함수 범위의 Loop·Resolver 근거가 있는 32-bit 상수만 고정 사전과 7개
Algorithm으로 대조하며 충돌 후보를 모두 유지한다. 사용자 정의 변형이나 런타임 복호화를
복원하거나 원래 API·실제 호출을 확정하지 않으며, 미신뢰 파일을 Host에서 자동 실행하지 않는다.

Code Flow 탭은 Entry Point·TLS Callback·Direct Call Target 기반 함수 후보, 함수 소속
Basic Block, Taken·Fallthrough CFG Edge의 내부/교차 함수 범위와 Call XREF를 표로
제공한다. `.pdata`를 우선한 함수 범위는 현재 디스어셈블 범위 안의 정적 후보이며 Jump
Table과 Indirect Control Flow는 후속 분석 대상이다.

Code Flow Graph는 선택 함수의 연결된 Block과 분기 경로를 자체 HTML·SVG로 시각화하고
선택한 Block의 주소 범위, 명령어 수, 종료 유형과 연결을 보여준다. 대규모 함수는 화면
상한과 생략 수를 명시하고 Compact Band Layout으로 배치한다. Taken·Fallthrough Edge를
각각 필터링할 수 있다.

XREF Index는 명시 주소와 RIP-relative 참조를 Import IAT 및 함수 후보와 연결한다. 확인된 Symbol과 아직 해석되지 않은 주소를 분리해 후속 분석 지점을 빠르게 찾을 수 있다.

Export와 제한된 ASCII·UTF-16LE 문자열도 XREF Symbol로 해석한다. XREF 행을 더블클릭하면
참조한 Disassembly 명령으로 이동하며, Symbols 탭에서 Kind·Encoding·Category·Risk·XREF
수를 별도 열로 확인할 수 있다.

문자열 의미 분석은 URL·IP·Windows 경로·Registry·명령줄·PowerShell·자격증명 용어·PEM Key 표식을 후보로 분류한다. 위험도와 한국어 해석을 제공하지만 문자열 존재만으로 실제 행위나 악성 여부를 확정하지 않는다.

Review Queue는 의미 있는 문자열 XREF를 함수 후보와 Basic Block에 연결하고 조사 우선순위로 정렬한다. 항목을 더블클릭하면 해당 참조 명령으로 이동하며 점수는 악성도나 취약점 심각도가 아니다.

Review Queue는 텍스트·위험도·카테고리 필터를 제공한다. Symbols는 원문 검색과
Kind·Encoding·Category·Risk·참조됨/미참조 필터를 독립적으로 조합한다. Review 항목을
선택하면 연결된 CFG Block을 붉은 테두리로 강조하고, 더블클릭하면 Disassembly Source로
이동한다.

PE Provenance는 Resource Tree, Rich Header, Debug Directory와 Certificate Table을
별도 표로 표시한다. Resource·Debug·Certificate Payload 원문과 PDB Directory는
일반 문자열 분석에서도 제외하고 SHA-256·크기·형식 Marker만 남긴다. Certificate Table
존재와 Certificate를 제외한 구조 비교 Hash는 게시자 신원, Authenticode 유효성,
Trust Chain, Revocation 또는 파일 안전성을 증명하지 않는다.

HAR 파일은 네트워크 요청을 재생하지 않고 최대 64 MiB·기본 5,000 Entry 범위에서
Request·Response 흐름을 분석한다. Method, 값이 가려진 URL, 상태, MIME, 시간, Body 크기와
Redirect 연결을 보존하고 Authorization·Cookie·민감 Query 이름은 값 없이 존재만 표시한다.
HTML 방어 Header, Cookie 속성, 평문 HTTP, Cross-origin Redirect, Wildcard CORS와 Credential
조합, 5xx는 수동 확인 후보이며 취약점 판정이 아니다. 원본 HAR의 요청·응답 Body,
Header·Cookie·Query 값은 분석 JSON·이력·보고서에 복사하지 않는다.

OpenAPI 3.x·Swagger 2.0 JSON/YAML은 최대 16 MiB·기본 5,000 Operation 범위에서
오프라인 분석한다. Operation별 Parameter, Request/Response Media Type·상태, Server,
Security Scheme과 유효 인증 상태를 정리한다. 외부 `$ref`와 Endpoint는 열지 않으며
Example·Default·Enum 값·Description을 결과에 복사하지 않는다. 인증 미지정이나 계약
불일치는 실제 취약점이 아니라 Server 구현·Gateway·Middleware와 대조할 후보로 표시한다.

GraphQL SDL과 `.graphql`·`.graphqls`·`.gql` Operation 문서는 최대 16 MiB,
기본 5,000 Operation·Type과 25,000 Field 범위에서 오프라인 분석한다. Root Type,
Field·Argument·Variable Type, Directive, Fragment와 Selection을 정리하지만
Argument Literal·Variable Default·Directive Argument·Schema Default 값은 결과에
복사하지 않는다. 외부 `#import`는 열지 않고 개수만 기록한다. Mutation·Subscription,
Introspection과 인증 Directive가 보이지 않는 Root Field는 실제 취약점이 아니라
Resolver·Gateway·Authorization 구현과 대조할 후보로 표시한다.

PCAP·PCAPNG 파일은 실행 없이 오프라인 Quick Triage한다. 내장 파서는 Ethernet·IPv4·TCP·UDP Flow, DNS Query와 단일 Packet 내 HTTP Request를 제한적으로 해석하며 Packet Analysis 탭에서 확인할 수 있다. Packet 목록은 설정 상한+sentinel 1건까지만 물질화하고, PCAPNG Interface ID는 Section별로 격리한다.

방향별 TCP Sequence를 제한적으로 재조립해 32비트 Wrap-around를 처리하고, 분할된 HTTP 요청, 여러 TLS Record에 나뉜 ClientHello의 SNI·버전·Cipher Suite·Extension·JA3·JA4와 ServerHello의 선택 버전·Cipher를 관찰하며 IPv6 TCP·UDP도 지원한다. 충돌하는 TCP Overlap과 잘못된 TLS Vector·Certificate List는 Application 메타데이터로 사용하지 않는다. 평문 TLS 1.0-1.2 Certificate 메시지에서는 DER 길이와 SHA-256 지문을 추출한다. TLS 1.3 인증서는 암호화되므로 복호화 없이 추출하지 않는다. IPv4 Fragment는 제한적으로 재조립하고 IPv6 Extension Header는 최대 8개까지 안전하게 순회하며, 예약 Bit가 설정된 IPv6 Fragment를 Atomic으로 취급하지 않는다. Network Review Queue는 평문 HTTP, DNS, TLS 관찰을 조사 순서로 정리하고 Network Timeline은 PCAP·PCAPNG 캡처 시각을 보존해 DNS·HTTP·TLS·인증서 이벤트를 시간순으로 연결한다. Correlated Evidence의 Flow를 선택하면 Evidence Drill-down에서 점수 근거와 TShark·Zeek·Suricata 원본 관찰을 함께 확인할 수 있다. GUI의 `HTML 보고서` 또는 CLI `--html-report`로 외부 자산과 실행 스크립트가 없는 독립형 통합 Investigation Report를 저장하고 브라우저 인쇄로 PDF화할 수 있다. 보고서는 정적·동적·Plugin·Network 영역을 사용 가능한 만큼 포함한다. GUI의 `JSON 근거` 또는 CLI `--json-report`는 같은 분석 원본과 보고서 범위·면책 정보를 구조화 JSON으로 저장한다. `사건에 추가` 또는 CLI `--case`는 여러 분석의 구조화 Evidence와 출처가 붙은 상관 지표를 사건 JSON에 축적한다. Case Dashboard는 저장된 스냅샷을 수정하지 않고 분석별 위험도 증감, 반복 관찰값과 분석 간 근거 연결을 계산해 보여준다. 원본 캡처는 복사하지 않고 경로와 SHA-256만 보존한다. Packet 손실·큰 Sequence Gap·IPv6 분할 재조립·TLS 복호화·인증서 신뢰 체인 검증은 완전 지원하지 않는다.

설치된 TShark는 읽기 전용 Plugin으로 연동한다. 이름 해석을 끄고 최대 10,000개 Packet을 JSON으로 분석해 Protocol·Endpoint·DNS·HTTP·TLS SNI를 정규화하며, 원본 캡처를 수정하거나 네트워크에 접속하지 않는다.

설치된 Zeek도 읽기 전용 Plugin으로 연동한다. Checksum 오류로 분석이 중단되지 않도록 오프라인 캡처를 읽고 JSON 형식의 conn·dns·http·ssl·files·notice Log를 실행별 격리 폴더에 생성한다. TWILIGHT는 전체 Log 크기를 제한한 뒤 연결·Service·Endpoint·DNS·HTTP·TLS·파일·Notice를 정규화하며 원본 캡처와 네트워크를 변경하지 않는다.

설치된 Suricata는 읽기 전용 IDS Plugin으로 연동한다. 오프라인 캡처에서 실행별 `eve.json`을 생성하고 64MiB 제한 안에서 Alert·Flow·DNS·HTTP·TLS·Fileinfo·Anomaly Event를 정규화한다. Alert는 적용된 Rule Set의 탐지 후보로만 표시하며 침해를 확정하지 않고, 원본 캡처를 수정하거나 외부 네트워크에 접속하지 않는다.

Windows x64 PE는 `.pdata` Exception Directory의 `RUNTIME_FUNCTION` 범위를 파싱해 함수 시작·끝을 High Confidence 후보로 매핑한다. PE32+ 형식과 선언된 Data Directory 개수, Table의 단일 Header/Section Raw 범위, Begin·End·Unwind RVA의 Image 범위를 먼저 검증한다. PDB가 없는 내부 함수는 `sub_<VA>` 이름을 사용하고 기존 Entry Point·TLS·Call Target 근거와 병합한다.

`.pdata` 범위 안의 Import·문자열 XREF를 결합해 함수 역할과 추천명을 생성한다. 예를 들어 `network_activity_candidate_<VA>`, `registry_access_candidate_<VA>`, `process_execution_candidate_<VA>`처럼 표시하며 원래 함수명이나 실제 행위를 확정하지 않는다.

## 현재 CLI

```powershell
# 선택형 외부 네트워크 도구 설치·버전 진단
twilight doctor
twilight doctor --json

# 대상 파일을 실행하지 않는 1차 분석
twilight analyze .\sample.exe

# PE Resource·Rich·Debug·Certificate 구조와 출처 단서를 오프라인 분석
twilight analyze .\sample.exe --workspace .\workspaces `
  --json-report .\workspaces\exports\sample-pe-provenance.json `
  --html-report .\workspaces\reports\sample-pe-provenance.html

# HAR를 재전송 없이 분석하고 값이 가려진 구조화 Evidence·HTML 보고서 저장
twilight analyze .\traffic.har --workspace .\workspaces `
  --json-report .\workspaces\exports\traffic-har.json `
  --html-report .\workspaces\reports\traffic-har.html

# OpenAPI·Swagger 계약을 외부 $ref나 Endpoint 접근 없이 분석
twilight analyze .\openapi.yaml --workspace .\workspaces `
  --json-report .\workspaces\exports\openapi-contract.json `
  --html-report .\workspaces\reports\openapi-contract.html

# GraphQL SDL·Operation을 외부 #import나 Endpoint 접근 없이 분석
twilight analyze .\schema-and-operations.graphql --workspace .\workspaces `
  --json-report .\workspaces\exports\graphql-contract.json `
  --html-report .\workspaces\reports\graphql-contract.html

# 설치된 Ghidra Headless로 함수별 실제 C 의사코드 생성
twilight analyze .\sample.exe --decompile --workspace .\workspaces

# Network가 차단된 일회성 Windows Sandbox에서 30초간 EXE 또는 DLL 관찰
twilight analyze .\sample.exe --dynamic-sandbox --approve-dynamic-execution `
  --dynamic-duration 30 --workspace .\workspaces

# Microsoft Sysmon EULA에 동의하고 Sandbox 내부에서만 정밀 Event 수집
twilight analyze .\sample.exe --dynamic-sandbox --approve-dynamic-execution `
  --dynamic-sysmon --accept-sysmon-eula --dynamic-duration 30 `
  --workspace .\workspaces

# 내부망 노출 가능성을 이해하고 필요한 경우에만 격리 세션 Network 별도 허용
twilight analyze .\sample.exe --dynamic-sandbox --approve-dynamic-execution `
  --dynamic-network --dynamic-duration 30 --workspace .\workspaces

# 측정된 Adapter·Snapshot·Agent Profile로 VM Agent ETW 수집
twilight analyze .\sample.exe --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution --dynamic-duration 30 `
  --workspace .\workspaces

# Observer 교란 가능성을 이해하고 별도 승인한 동적 Anti-Debug 관찰
twilight analyze .\sample.exe --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution --dynamic-anti-debug `
  --approve-dynamic-anti-debug --dynamic-duration 30 `
  --workspace .\workspaces

# URL에 단일 GET 기반 Web Quick Triage (네트워크 요청 명시적 승인)
twilight analyze https://target.example --approve-network

# 소유하거나 허가받은 내부 개발 서버만 별도 Scope 승인
twilight analyze http://127.0.0.1:8080 `
  --approve-network --allow-private-target

# 등록된 capa·FLOSS·Nuclei와 설치 상태 확인
twilight plugins list
twilight plugins inspect mandiant.capa

# 공식 고정 Release 설치 상태 확인 및 설치
twilight tools list
twilight tools install mandiant.capa --approve-download
twilight tools install mandiant.floss --approve-download
twilight tools install projectdiscovery.nuclei --approve-download

# 설치 후 모든 파일의 SHA-256 재검증
twilight tools verify mandiant.capa

# capa/FLOSS 읽기 전용 정적 분석과 한국어 결과 해석
twilight plugins run mandiant.capa .\sample.exe --workspace .\workspaces
twilight plugins run mandiant.floss .\sample.exe --workspace .\workspaces

# 사용자 Manifest의 WSL2·Docker·VM 플러그인은 별도 일회성 Executor 승인 필요
twilight plugins run my.docker-scanner .\sample.exe `
  --workspace .\workspaces --approve-isolated-execution

# 위험 권한도 요청하는 격리 플러그인은 두 승인을 모두 명시
twilight analyze .\sample.exe --with-plugin my.vm-sandbox `
  --approve-risk --approve-isolated-execution

# Quick Triage 뒤 등록된 권장 플러그인을 자동 실행하고 하나의 보고서로 통합
twilight analyze .\sample.exe --with-recommended --workspace .\workspaces

# 원하는 플러그인만 선택하거나 여러 번 지정
twilight analyze .\sample.exe `
  --with-plugin mandiant.capa --with-plugin mandiant.floss

# Nuclei 능동 검사는 별도 위험 승인 필요 (기본 Rate limit 5 req/s)
twilight plugins run projectdiscovery.nuclei https://target.example `
  --workspace .\workspaces --approve-risk

# Web Quick Triage와 권장 Nuclei를 연속 실행하려면 두 승인을 모두 명시
twilight analyze https://target.example --approve-network `
  --with-recommended --approve-risk --workspace .\workspaces

# JSON 결과의 surface_map에서 Endpoint·연결·CVSS 취약 후보 확인
twilight analyze https://target.example --approve-network `
  --with-recommended --approve-risk --json

# 동일 Origin의 GET 링크를 최대 25 Page, 깊이 2까지 Site Map으로 수집
twilight analyze https://target.example --approve-network --map-site --json

# 수집 한도를 더 작게 지정
twilight analyze https://target.example --approve-network --map-site `
  --crawl-max-pages 10 --crawl-max-depth 1 --json

# 여러 분석이 담긴 사건을 독립형 HTML·JSON Handoff로 내보내기
twilight case-report .\workspaces\cases\default.twilight-case.json `
  --html-report .\workspaces\reports\case-handoff.html `
  --json-report .\workspaces\exports\case-handoff.json

# 사건이 참조하는 로컬 원본·PCAP·플러그인 산출물의 현재 무결성 재검증
twilight case-verify .\workspaces\cases\default.twilight-case.json `
  --json-report .\workspaces\exports\case-integrity.json

# 실패·취소 이력과 남은 임시 파일을 수정 없이 점검하고 Redacted JSON 생성
twilight recovery-report .\workspaces `
  --json-report .\workspaces\exports\twilight-recovery-report.json

# JSON·로그·사건·보고서 원본에서 SQLite 파생 카탈로그를 원자적으로 다시 생성
twilight workspace-index rebuild .\workspaces

# 인덱스 내부 상태와 모든 원본 파일의 현재 SHA-256을 재검증
twilight workspace-index status .\workspaces --verify-sources --json

# 전체 Evidence JSON을 다시 읽지 않고 최근 사건·분석 이력 메타데이터 조회
twilight workspace-index list .\workspaces --kind case --kind history --limit 100

# 대상을 실행하지 않고 Fuzz Job Target snapshot 구성
twilight fuzz job-create .\workspaces .\parser.exe `
  --engine libfuzzer --harness-profile parser-v1 --json

# Corpus 입력을 SHA-256으로 중복 제거해 보존
twilight fuzz corpus-add .\workspaces <job-id> .\seed.bin --origin regression

# 외부 실행기가 보고한 Crash input과 사실 기록(재현·취약점 확정 아님)
twilight fuzz crash-record .\workspaces <job-id> .\crash.bin `
  --crash-type heap-buffer-overflow --signature parser.cc:42 --report .\asan.log

# Target·Corpus·Crash·Engine report 현재 무결성을 읽기 전용으로 재검증
twilight fuzz verify .\workspaces <job-id> `
  --json-report .\workspaces\exports\fuzz-verification.json --json

# 현재 Windows Trust Store만 사용해 내장 Authenticode 서명을 별도 승인 후 검증
twilight authenticode verify .\sample.exe `
  --approve-offline-trust `
  --json-report .\workspaces\exports\authenticode-verification.json --json

# Quick Triage·이력·HTML/JSON 보고서에 같은 오프라인 검증 Evidence 연결
twilight analyze .\sample.exe `
  --verify-authenticode-offline --approve-authenticode-trust `
  --workspace .\workspaces

# 오래된 정리 후보를 삭제 없이 계산하고 Plan JSON으로 보존
twilight workspace-retention plan .\workspaces `
  --json-report .\workspaces\exports\twilight-workspace-retention-plan.json

# Plan을 검토한 뒤 이번 실행에 한해 승인하고, 바뀌지 않은 후보만 정리
twilight workspace-retention apply .\workspaces `
  .\workspaces\exports\twilight-workspace-retention-plan.json `
  --approve-cleanup `
  --json-report .\workspaces\exports\twilight-workspace-retention-result.json

# 저장 Evidence JSON의 문서 유형·schema·근거 참조를 수정 없이 검사
twilight schema-check .\workspaces\cases\default.twilight-case.json `
  --json-report .\workspaces\exports\evidence-compatibility.json

# 내장 분석 정책 확인·내보내기·검사
twilight policy list
twilight policy export safe-static .\policies\safe-static.json
twilight policy validate .\policies\safe-static.json

# 정책을 적용하되 Network·Private Target·Active Plugin·실행 승인은 별도로 재확인
twilight analyze .\sample.bin --policy deep-static --json

# runtime 잠금과 선언을 검사하고, 필요하면 현재 설치 버전도 대조
twilight source-build lock-check . --profile runtime --installed `
  --json-report .\build\source-build-lock.json

# 같은 Source Tree에서 바이트가 재현되는 소스 ZIP 생성·검증
twilight source-build archive . .\build\Twilight-source-0.2.0b24.zip
twilight source-build verify .\build\Twilight-source-0.2.0b24.zip `
  --source-root . --json-report .\build\source-archive-verify.json

# 현재 추출·설치된 Windows 패키지의 전체 파일 무결성 검사
twilight package-verify .\Twilight-windows-x64-0.2.0b24 `
  --json-report .\workspaces\exports\twilight-package-health.json

# 새 ZIP을 실행하지 않고 별도 폴더에 안전하게 풀어 Manifest까지 검증
twilight package-stage .\Twilight-windows-x64-0.2.0b24.zip `
  .\staged\Twilight-0.2.0b24

# 고정 GitHub Release를 명시적으로 확인하고, 최신 서명 Release를 설치 없이 Stage
twilight update check --approve-network `
  --json-report .\workspaces\exports\twilight-update-check.json
twilight update stage .\staged\Twilight-update `
  --approve-network --approve-download --approve-package-trust `
  --approve-package-revocation-network `
  --expected-trust-policy-sha256 INDEPENDENT_TRUST_POLICY_SHA256 `
  --expected-release-metadata-sha256 REVIEWED_RELEASE_METADATA_SHA256 `
  --json-report .\workspaces\exports\twilight-update-stage.json

# 검증된 추출 폴더에서 사용자 단위 설치·업데이트
twilight package-install .\staged\Twilight-0.2.0b24 `
  "$env:LOCALAPPDATA\Programs\Twilight"
```

플러그인 실행은 인자 배열과 `shell=False`를 사용하고, 실행 시간 제한과 최소 환경변수를 적용한다. 표준 출력·오류 및 실행 메타데이터는 작업공간에 원본 그대로 보존한다.

Tool Manager는 Manifest가 고정한 공식 GitHub Repository·Tag·정확한 Windows AMD64 Release Asset만 선택한다. 네트워크 승인이 있어야 다운로드하며, upstream SHA-256 Digest를 확인한 뒤 안전한 ZIP 해제와 전체 파일 Hash Inventory를 기록한다. 설치된 실행 파일이 변조되면 Plugin Runner가 자동으로 사용을 거부한다.

Web Quick Triage는 인증 정보 없이 제한된 크기의 응답만 읽는다. DNS 결과를 먼저 검사해 기본적으로 사설·Loopback·Link-local·예약 주소를 차단하고, 검증한 IP에 연결해 DNS Rebinding 노출을 줄인다. Redirect는 같은 Origin 안에서만 따르며 매 Hop의 주소를 다시 검증한다.

PE Quick Triage는 C 코어에서 PE32/PE32+ Header, Entry Point, Image Base, Subsystem, 보호 플래그, Section 권한·엔트로피·범위, Overlay 후보와 구조 경고를 읽는다. Python 경계 분석은 Import·Export·TLS·`.pdata`에 더해 Resource Tree, Rich Header, Debug Directory와 Certificate Table을 제한적으로 읽고 민감 Payload 원문을 제외한다. 결과는 확인된 사실과 해석·불확실성을 분리해 표시하며 Certificate 존재를 서명 신뢰나 안전 판정으로 사용하지 않는다.

## 문서

- [CTF Workspace 주소 탐색 계약](docs/CTF_WORKSPACE.md)
- [CTF Copilot Tool API](docs/CTF_COPILOT.md)
- [Local CTF Model Runtime](docs/LOCAL_CTF_MODEL.md)
- [Alpha 계약 동결과 마감 감사](docs/ALPHA_CLOSEOUT.md)

- [제품 정의](docs/PRODUCT_DEFINITION.md)
- [기술 결정](docs/TECHNICAL_DECISIONS.md)
- [초기 아키텍처](docs/ARCHITECTURE.md)
- [플러그인 시스템](docs/PLUGIN_SYSTEM.md)
- [WSL2·Docker·VM Plugin Executor](docs/ISOLATED_EXECUTORS.md)
- [PE 구조 분석](docs/PE_ANALYSIS.md)
- [함수별 Code Flow Graph](docs/CODE_FLOW_GRAPH.md)
- [API Hash 사전 대조와 문자열 필터](docs/API_HASH_ANALYSIS.md)
- [PE 출처·리소스 구조 분석](docs/PE_METADATA.md)
- [Windows Authenticode 신뢰·Revocation 검증](docs/AUTHENTICODE_VERIFICATION.md)
- [소스 빌드 재현성과 의존성 잠금](docs/SOURCE_BUILD_REPRODUCIBILITY.md)
- [Web Quick Triage](docs/WEB_ANALYSIS.md)
- [오프라인 HAR 분석](docs/HAR_ANALYSIS.md)
- [오프라인 OpenAPI 계약 분석](docs/OPENAPI_ANALYSIS.md)
- [오프라인 GraphQL 계약 분석](docs/GRAPHQL_ANALYSIS.md)
- [Tool Manager](docs/TOOL_MANAGER.md)
- [통합 분석 파이프라인](docs/ANALYSIS_PIPELINE.md)
- [Web Surface Map](docs/WEB_SURFACE_MAP.md)
- [Desktop GUI](docs/GUI.md)
- [Ghidra 실제 디컴파일](docs/GHIDRA_DECOMPILATION.md)
- [Ghidra Headless 실제 E2E 검증](docs/GHIDRA_E2E.md)
- [SSA 기반 Data Flow와 분기식](docs/REVERSE_DATA_FLOW.md)
- [Runtime Overlay 주소 근거와 재생 경계](docs/RUNTIME_OVERLAY.md)
- [Windows Sandbox 격리 동적 분석](docs/DYNAMIC_SANDBOX.md)
- [VM Agent ETW 격리 동적 수집](docs/VM_AGENT_ETW.md)
- [격리 동적 Anti-Debug 관찰](docs/DYNAMIC_ANTI_DEBUG.md)
- [Fuzzing Job·Corpus·Crash Workspace](docs/FUZZING_WORKSPACE.md)
- [Workspace SQLite 파생 카탈로그](docs/WORKSPACE_DATABASE.md)
- [Windows 패키지 검증·설치·업데이트](docs/WINDOWS_PACKAGE.md)
- [Windows 패키지 Trust Policy](docs/PACKAGE_TRUST_POLICY.md)
- [Windows Application Identity](docs/APPLICATION_IDENTITY.md)
- [명시적 Trusted Update 확인·검증 Stage](docs/TRUSTED_UPDATES.md)
- [Analysis Policy와 재현성 계약](docs/ANALYSIS_POLICY.md)
- [Workspace 보존·안전한 정리](docs/WORKSPACE_RETENTION.md)
- [Investigation Case Workspace](docs/CASE_WORKSPACE.md)

## 라이선스

TWILIGHT는 [Apache License 2.0](LICENSE)으로 배포한다(`NOTICE` 참고). 포함하거나 함께 배포하는 제3자
코드·데이터·라이브러리와 연동하는 외부 도구의 라이선스는 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)에
정리했다. 연결하는 외부 도구와 플러그인은 각각의 원 라이선스를 따른다.
