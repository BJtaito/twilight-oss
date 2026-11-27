# TWILIGHT Windows 테스트 패키지

이 ZIP은 Python을 따로 설치하지 않고 GitHub `main` 기준 TWILIGHT 기능을 직접 확인하는 개발 테스트 패키지입니다.

## 실행

1. ZIP 옆 `.sha256` 값과 직접 계산한 ZIP SHA-256이 같은지 먼저 확인합니다.
2. ZIP을 일반 폴더에 **모두 압축 해제**합니다.
3. 휴대용 실행은 `START_TWILIGHT.bat`, 사용자 단위 설치는 `INSTALL_TWILIGHT.bat`를
   더블클릭합니다.
4. 설치는 관리자 권한 없이 `%LOCALAPPDATA%\Programs\Twilight`에 진행되며 완료 뒤
   프로그램을 자동 실행하지 않습니다.
5. 처음 실행할 때 외부 도구 진단을 확인한 뒤 GUI가 열릴 때까지 기다립니다.

Windows SmartScreen이 표시되면 파일 속성과 GitHub Actions 산출물의 출처를 먼저 확인하세요. 이 개발 빌드는 아직 코드 서명된 정식 설치 프로그램이 아닙니다.

## 가장 안전한 첫 테스트

1. GUI에서 이 패키지의 `TESTING_KO.md`를 분석 대상으로 선택합니다.
2. 외부 플러그인 자동 실행은 끈 상태로 기본 Quick Triage만 실행합니다.
3. 결과의 요약·확인된 사실·원본 JSON·분석 이력이 표시되는지 확인합니다.

이 파일은 평문 안내문이므로 실행 가능한 샘플이나 악성 페이로드를 포함하지 않습니다.

PCAP 기능은 직접 소유하거나 명시적으로 분석 허가를 받은 캡처만 사용하세요. TWILIGHT의 PCAP 분석은 오프라인 읽기 전용이지만, 캡처에는 계정·호스트·도메인 같은 민감 정보가 포함될 수 있습니다.

HAR도 직접 소유하거나 분석 허가를 받은 파일만 사용하세요. 분석은 요청을 재전송하지 않으며
결과에는 Body·Header·Cookie·Query 값을 보존하지 않지만, 원본 HAR 자체에는 Session과
개인정보가 들어 있을 수 있으므로 원본을 그대로 공유하지 마세요.

GraphQL SDL·Operation도 직접 소유하거나 검토 허가를 받은 계약만 사용하세요. 분석은
Endpoint나 외부 `#import`를 열지 않고 Literal·Default·Directive Argument 값을 결과에
보존하지 않지만, 원본 Source 자체에는 Test Credential이나 내부 Schema 정보가 들어 있을
수 있으므로 원본을 그대로 공유하지 마세요.

## 외부 네트워크 도구 진단

`START_TWILIGHT.bat doctor`를 실행하면 PATH, Windows App Paths, WinGet Links, Python Scripts와 일반 설치 위치에서 다음 도구를 찾고 실제 버전 명령을 실행해 점검합니다.

- capa
- FLOSS
- Nuclei
- TShark: `PATH`와 `C:\Program Files\Wireshark\tshark.exe`
- Zeek: `PATH`와 일반적인 Windows Zeek 설치 폴더
- Suricata: `PATH`와 `C:\Program Files\Suricata\suricata.exe`
- Ghidra Headless: `PATH`, `GHIDRA_HOME`과 일반적인 압축 해제 위치의 `support\analyzeHeadless.bat`
  (`플러그인·도구 설치`에서 Ghidra Root 또는 `ghidraRun.bat`을 수동 연결할 수도 있습니다.)
- Sysmon Collector: `PATH`, `TWILIGHT_SYSMON`과 일반적인 Sysinternals 설치 위치

진단은 버전 또는 안전한 사용법 명령만 전달하며 Sysmon은 실행하지 않고 경로만 확인합니다.
Plugin Executor 항목은 WSL2 배포판의 User·Network namespace 생성, Docker daemon과 VM의
Manifest별 Adapter 설정 경계를 함께 표시합니다. 다운로드, 설정 변경, 대상 실행, 네트워크
캡처를 수행하지 않습니다. 일곱 외부 도구, WSL2·Docker·VM Executor, Windows Sandbox와
Sysmon Collector는 모두 선택 사항이므로 설치되지 않아도 내장 파일·PE·PCAP Quick Triage는
사용할 수 있습니다.

설치 안내:

- TShark: <https://www.wireshark.org/download.html>
- Zeek: <https://docs.zeek.org/en/current/install.html>
- Suricata: <https://suricata.io/download/>
- Ghidra: <https://github.com/NationalSecurityAgency/ghidra/releases>
- Sysmon: <https://learn.microsoft.com/sysinternals/downloads/sysmon>

현재 Zeek 플러그인은 Windows 프로세스에서 직접 실행할 수 있는 `zeek.exe`를 찾습니다. WSL 안에만 설치된 Zeek는 이번 테스트 패키지에서 자동 연결되지 않습니다.

## 소유한 로컬 웹 실습 대상 테스트

실제 서비스 대신 OWASP Juice Shop 같은 의도적으로 취약한 로컬 실습 서버를 권장합니다.
Docker가 준비되어 있다면 다음처럼 Loopback에만 노출해 실행합니다.

```powershell
docker run --rm -d --name twilight-juice-shop `
  -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

TWILIGHT의 분석 대상에 `http://127.0.0.1:3000`을 입력하고 첫 실행에서는
`Web Surface Map 수집`, `네트워크 요청 승인`, `소유한 사설·Local 대상 허용`만 선택합니다.
최대 페이지 10·깊이 1로 시작한 뒤 `웹 → Attack Graph`, `Site Tree`, `취약 후보`를
확인합니다. Nuclei를 설치·선택한 두 번째 실행에서만 `능동 검사 승인`을 추가합니다.
승인 없이 Nuclei나 다른 Active Plugin이 실행되어서는 안 됩니다.

테스트가 끝나면 다음 명령으로 실습 서버를 종료합니다.

```powershell
docker stop twilight-juice-shop
```

TWILIGHT의 Surface Map과 Nuclei 후보는 자동 확정 판정이 아닙니다. 인증 Session을 사용한
수동 재현, Business Logic, DOM 기반 동작과 복잡한 입력 흐름은 별도 Proxy/Browser 검증이
필요합니다. 소유하거나 명시적으로 허가받은 Scope 밖에는 능동 검사를 실행하지 마세요.

## WSL2·Docker·VM Plugin Executor 확인

첫 확인은 직접 만든 무해한 `scanner` 프로그램과 사용자 Plugin Root에서 진행하세요.
비호스트 Manifest에는 Runtime별 `executor` 설정이 필요하며 Host 환경변수 이름을 넣으면
등록이 거부되어야 합니다.

```powershell
# 선택만 하고 격리 승인을 생략하면 blocked
START_TWILIGHT.bat plugins run my.docker-scanner .\TESTING_KO.md `
  --plugin-root .\my-plugins --workspace .\workspaces

# 이번 실행의 격리 승인을 명시
START_TWILIGHT.bat plugins run my.docker-scanner .\TESTING_KO.md `
  --plugin-root .\my-plugins --workspace .\workspaces `
  --approve-isolated-execution --json
```

Docker Manifest는 정확한 `name@sha256:<64 hex>` Local image를 사용해야 합니다. Tag만
쓰거나 image가 없으면 `unavailable`이어야 하며 자동 Pull이 발생하면 안 됩니다. 실행
`run.json`에서 `--pull never`, `--read-only`, `--cap-drop ALL`,
`no-new-privileges`, 비Root User, CPU·Memory·PID 제한과 기본 Network `none`을 확인하세요.
`guest_command`에는 원본 경로가 아니라 `/twilight/input/target`이 있어야 합니다.

WSL Manifest는 정확한 배포판 이름을 사용합니다. `doctor`의 namespace Probe가 실패하면
실행하지 않아야 합니다. 오프라인 실행 Command에는 `unshare --user --map-root-user --net`이
있어야 합니다. WSL의 Host drive mount는 완전 차단되지 않는다는 제한사항도 `run.json`에
남아야 합니다.

VM은 사용자가 준비한 Adapter·Profile·Clean Snapshot이 필요합니다. Adapter가
`executor-attestation.json`을 만들지 않거나 Request Digest, Snapshot 복원, Network mode,
원본 미Mount 중 하나라도 다르게 기록하면 전체 실행은 `failed`여야 합니다. 이것은 Provider
계약 확인이지 Adapter·Hypervisor·Base image의 Remote hardware attestation이 아닙니다.

모든 비호스트 파일 실행에서 `executor-input/target`은 원본의 Staging copy이고 플러그인
출력은 `artifacts`에 있어야 합니다. Target write가 승인돼도 원본 파일 SHA-256은 실행 전후
같아야 합니다. Host Tool Manager는 격리 Runtime 내부 도구를 설치·검증하지 않아야 합니다.

## 테스트 중 확인할 기능

- 파일·PE 기본 정적 분석
- 함수별 CFG 범위 선택, 내부/교차 함수 Edge와 대규모 Graph 화면 상한
- 함수 중심 CTF Workspace와 Ghidra 실제 C 의사코드·정적 근사의 명확한 구분
- Ghidra 미설치·함수별 실패·시간초과 상태와 실행 로그 보존
- 저장 이력을 바꿔 열었을 때 각 이력의 Code Flow·XREF가 함께 바뀌는지
- 같은 파일을 두 번 분석했을 때 `재실행 비교`에 SHA-256 기준선과 신규·재관찰되지 않음·반복 관찰이 표시되는지
- Sysmon 또는 Plugin 구성을 바꿔 재실행했을 때 수집 범위 차이와 낮아진 비교 신뢰도가 표시되는지
- 능동 검사 승인과 실제 실행 상태가 Analysis Activity에서 구분되는지
- WSL2·Docker·VM 승인과 실제 격리 플러그인 실행 상태가 별도로 구분되는지
- Windows Sandbox 선택과 별도 실행 승인, 기본 Network 차단 상태가 구분되는지
- VM Agent 선택·Profile 검증·별도 실행 승인과 Sandbox 상호 배제가 동작하는지
- ETW 원시 SHA-256과 File Read/Write·Thread·Handle 정규화 수가 표시되는지
- 승인한 PE EXE·DLL 동적 세션이 Process·TCP·File·Registry Timeline과 세션 폴더를 남기는지
- Sysmon 선택·EULA 동의가 분리되고 Source별 ProcessGuid·DLL/Image·DNS Event가 표시되는지
- Dynamic Session의 Process Tree에서 Child Process를 선택했을 때 관련 Event와 행위 근거만 남는지
- 위험 점수·ATT&CK가 악성 확정이 아닌 후보로 표시되고 근거 Event를 잃지 않는지
- Dynamic Session의 시간순 관찰 근거 흐름이 Process 선택에 따라 함께 필터링되는지
- PCAP/PCAPNG 내장 오프라인 분석
- HAR Request·Response·Redirect 오프라인 분석과 비밀값 미보존
- OpenAPI·Swagger Endpoint·Security 계약 오프라인 분석과 외부 `$ref` 차단
- GraphQL SDL·Operation·Variable·Directive 계약 오프라인 분석과 외부 `#import` 차단
- 설치된 TShark·Zeek·Suricata 플러그인 결과 통합
- Network Risk Score와 Evidence Drill-down
- 기본 Quick Triage와 동적 결과에서도 저장 가능한 독립형 통합 HTML·JSON 조사 보고서
- 여러 분석을 사건 JSON에 추가하고 Case Dashboard에서 변화·공통 근거 연결 비교
- 분석 일시정지·계속·중지
- 실패·취소 이력을 Recovery Center에서 열고 마지막 단계·오류 지문·복구 조치 확인
- Workspace Retention에서 정리 후보 Preview와 보호 범위, 실행별 정리 승인 확인
- 저장 Evidence JSON을 Evidence Compatibility에서 검사하고 미래 schema를 거부하는지 확인
- 다섯 내장 Analysis Policy 적용, Policy/Run Digest와 위험 승인 비복원 확인
- Package Health에서 배포 파일의 크기·SHA-256과 변경·누락·예상 밖 파일을 구분하는지 확인

## 함수별 CFG와 대규모 Graph 확인

분기와 둘 이상의 함수가 있는 승인된 PE를 분석하고 `리버싱 → Code Flow`를 엽니다.

- `함수 CFG 범위`에서 함수를 바꾸면 Graph, Basic Blocks, CFG Edges와 Call XREF가 같은
  함수로 바뀌어야 합니다.
- `.pdata` 함수의 범위 Label은 `pdata`, 그 밖의 후보는 `next-candidate` 또는
  `decoded-range`로 표시되어야 합니다. 어느 후보도 덮지 않는 연속 디코딩 Block은
  저신뢰 `decoded-gap`으로 분리되고 미소유 Block이 남으면 안 됩니다.
- CFG Edges 표의 `Scope`는 `intra-function`, `cross-function`, `unscoped` 중 하나이고
  Source/Target Function 주소와 모순되면 안 됩니다.
- Function 표를 한 번 누르면 Graph 범위가 바뀌고 두 번 누르면 같은 함수의 Reverse
  Workspace로 이동해야 합니다.
- Review Queue 항목을 한 번 누르면 연결 함수가 선택되고 해당 Block이 붉게 강조돼야
  합니다.
- Graph Block에는 같은 분석의 유입·유출 통합 XREF 수와 종류가 표시되어야 합니다.
  Block 더블클릭과 XREF Source/Target 버튼은 CTF Workspace의 같은 함수·Assembly 주소를
  열어야 합니다.
- Strings/Exports, XREF Index, Assembly 또는 Review Queue에서 주소를 연 뒤 Graph로
  돌아오면 해당 함수와 Instruction을 포함하는 Block이 선택·강조되어야 합니다.
- Graph의 `twilight://cfg/address/...` 내부 이동만 Qt가 처리해야 하며 HTTPS, File과 다른
  Scheme으로 이동하면 안 됩니다.
- ASCII 문자열 시작에서 몇 바이트 안쪽을 가리키는 RIP-relative 참조는 XREF Index에서
  같은 Symbol과 `+offset`, `ascii`, 원래 Symbol 주소를 표시해야 합니다.
- UTF-16LE 내부 참조는 2바이트 정렬일 때만 같은 Symbol로 해석해야 합니다. 홀수 Offset과
  서로 겹치는 문자열 범위는 추측하지 않고 미해석 Address로 유지해야 합니다.
- Forwarded Export XREF는 Export 이름과 bounded Forwarder를 함께 표시하고, CTF Copilot
  `get_xrefs`는 `symbol_address`, `symbol_offset`, `encoding`, `forwarded_to`를 보존해야 합니다.
- 문자열 내부 Target의 Review Queue 행은 관찰 Target과 원래 Symbol 주소·`+offset`·
  Encoding을 Reference 열에 함께 표시하고 Symbols XREF 수에도 포함해야 합니다.
- Review 필터를 바꾸면 표시/전체 및 high·medium·low 요약이 즉시 갱신되어야 합니다.
  Reference 열 더블클릭은 Incoming XREF를 통해 참조 Instruction으로 이동해야 합니다.
- 명시적 함수 End 밖이면서 다음 함수 전인 Source는 앞 함수나 Block에 귀속되면 안 됩니다.
  Review Score는 조사 순서이며 악성도·CVSS·런타임 도달 가능성으로 표시하면 안 됩니다.
- AMD64 PE의 `NumberOfRvaAndSizes`가 4보다 작으면 Exception Directory 위치에 값이 남아
  있어도 `.pdata` 함수가 생성되면 안 됩니다.
- Exception Table이 Section Raw 끝을 넘어 다음 Section 또는 Overlay로 이어지거나
  Function End·Unwind RVA가 `SizeOfImage` 밖이면 구조 오류로 거부해야 합니다.
- AMD64 Machine과 PE32 Optional Header를 섞은 입력은 x64 Runtime Function으로 해석하면
  안 됩니다.
- Packet 상한보다 큰 Classic PCAP과 PCAPNG를 작은 `max_packets`로 분석하면 상한+sentinel
  1건까지만 내부 목록에 두고, 결과 `packet_count`는 상한을 넘지 않으며 `truncated`가
  `true`여야 합니다.
- 서로 다른 Link Type의 Section 두 개가 있는 PCAPNG에서 두 번째 Section의 Interface 0은
  첫 Section Interface 0을 재사용하면 안 됩니다. 각 Section의 Timestamp Resolution도
  독립적으로 적용되고 전체 `link_types`에는 관찰한 값이 모두 남아야 합니다.
- TCP Segment가 `0xffffffff`에서 0으로 이어지면 순서대로 재조립되어야 하며, 겹친 바이트가
  다른 Retransmission은 HTTP·TLS 메타데이터를 만들지 않고 `truncated`로 표시해야 합니다.
- ClientHello가 연속 TLS Record에 나뉘어도 SNI·JA3·JA4를 복원하되, Extension 또는 내부
  Vector 길이가 남거나 모자라면 관찰을 만들면 안 됩니다.
- TLS 1.0-1.2 Certificate List의 뒤쪽 DER 길이가 손상되면 앞쪽 지문도 부분 채택하면 안
  됩니다.
- IPv6 Fragment Header의 Offset·예약 Bit·More Flag 중 하나라도 설정되면 Atomic Fragment로
  TCP·UDP를 해석하면 안 됩니다.

대규모 테스트 Fixture에서는 함수 하나에 600개를 넘는 Block 또는 2,000개를 넘는 Edge를
준비합니다. Graph와 상단 요약에 전체/표시/생략 수가 나오고 표시 Block은 최대 600개,
Edge는 최대 2,000개여야 합니다. Function 표는 20,000개, 선택기는 디코딩 함수 10,000개,
Call XREF와 통합 XREF는 각각 5,000개 화면 상한을 표시합니다. Block별 상세는 64개,
사이드 패널은 처음 16개만 표시합니다. 저장 JSON의
`analysis.control_flow.basic_blocks`와 `edges` 수는 화면 상한 때문에 줄어들면 안 됩니다.

이전 버전 이력을 열어 `function_address`가 없는 경우에는
`legacy/global decoded scope`로 제한 표시하고 원본 History JSON을 자동 수정하지 않아야
합니다. Graph HTML은 외부 CDN·Remote URL·Local File에 접근하지 않아야 하며 함수 범위와
Edge는 도달 가능성·Tail Call·취약점·악성을 확정하는 값이 아닙니다.

## API Hash 사전 대조와 문자열 필터 확인

알려진 API 이름 Hash 상수를 포함하는 무해한 자체 PE Fixture를 분석하고
`리버싱 → Code Flow → API Hash`를 엽니다. 같은 함수에 Rotate·Hash 산술과 역방향
분기 또는 Resolver XREF가 있을 때만 후보가 생성돼야 합니다.

- 사전 Model은 `1.0`, Algorithm은 정확히 7개, API 이름은 152개이며 SHA-256은
  `9819caea3474f3d0e3674bae60d10def08423eb34d5fb469aa001de5fbf93ce1`이어야 합니다.
- 각 행의 Function은 디코딩된 함수 CFG 주소 중 하나이고 Address·Constant·Algorithm·
  API Candidates·Confidence·Evidence·Instruction이 표시되어야 합니다.
- 같은 Hash의 충돌 후보가 있으면 하나를 원래 API로 선택하지 않고 후보 배열에 모두
  남겨야 합니다.
- 함수에 Hash 연산·Loop·Resolver 근거가 없는 우연한 32-bit 상수는 API 이름으로
  표시하면 안 됩니다.
- Algorithm·Confidence·자유 검색을 조합해도 저장 이력과 JSON의 `api_hash_analysis`
  후보 수가 바뀌면 안 됩니다.
- 행을 더블클릭하면 해당 정적 명령어의 Disassembly로 이동해야 합니다.

HTML/JSON 보고서와 저장 이력을 다시 열어 사전 SHA-256, 함수 주소, 충돌 후보, 상한과
면책 문구가 유지되는지 확인합니다. 상수는 최대 100,000개, 저장 일치는 최대 5,000개,
후보 표시는 일치별 최대 16개입니다. 결과는 고정 사전의 정적 후보이며 사용자 정의
Algorithm·DLL 결합·Seed·Salt·런타임 복호화, 원래 API나 실제 호출을 증명하지 않습니다.

같은 분석의 `리버싱 → Symbols`에서는 텍스트·Kind·Encoding·Category·Risk·XREF 상태를
각각 조합합니다. Export는 문자열 Encoding 필터에서 제외되고, `referenced`는 XREF 수가
1개 이상인 행만, `unreferenced`는 0인 행만 남아야 합니다. 필터 적용·해제 전후 추출
문자열, XREF, 저장 JSON은 동일해야 하며 문자열 존재만으로 실제 행위나 악성을 판정하면
안 됩니다.

오류가 발생하면 `실행 상태 → Recovery Center`에서 해당 이력을 선택하고 `Recovery JSON
내보내기`로 진단본을 생성하세요. 진단본은 주요 경로와 URL 인증정보·Query를 가리지만,
공유 전 내용을 다시 확인하세요. 민감한 원본 파일, PCAP, Plugin stdout·stderr와 환경변수는
공개 이슈에 첨부하지 마세요.

## Analysis Policy와 실행 재현성 확인

먼저 내장 정책 목록을 확인하고 Safe Static 정책을 로컬 JSON으로 내보낸 뒤 검사하세요.

```powershell
START_TWILIGHT.bat policy list
START_TWILIGHT.bat policy export safe-static .\workspaces\exports\safe-static.json
START_TWILIGHT.bat policy validate .\workspaces\exports\safe-static.json
START_TWILIGHT.bat schema-check .\workspaces\exports\safe-static.json
```

GUI의 `분석 정책`에서 정책을 적용하면 정책에 포함된 옵션과 한도는 바뀌지만 Network,
Private Target, Active Plugin, WSL2·Docker·VM Executor, Sandbox 실행과 Sysmon EULA
승인 체크는 모두 해제되어야
합니다. 분석 뒤 `Analysis Policy` 탭에서 64자 Policy Digest와 Run Configuration
Digest, Effective Options, 이번 실행의 승인 상태를 확인하세요. 같은 정책에서 실행 승인
하나만 바꾸면 Policy Digest는 같고 Run Configuration Digest는 달라야 합니다.

정책 JSON에 `approve_network`, `allow_private_target`, `approve_risk`,
`approve_isolated_execution`,
`approve_dynamic_execution`, `accept_sysmon_eula` 중 하나를 넣으면 검사와 적용이 종료
코드 `2`로 거부되어야 합니다. 이전 이력이나 정책을 참고한 재실행도 승인을 복원하거나
자동으로 분석·Plugin·Network를 시작하면 안 됩니다.

## Workspace 보존·정리 확인

먼저 오래된 후보를 삭제하지 않고 계산합니다.

```powershell
START_TWILIGHT.bat workspace-retention plan .\workspaces `
  --json-report .\workspaces\exports\twilight-workspace-retention-plan.json
START_TWILIGHT.bat schema-check `
  .\workspaces\exports\twilight-workspace-retention-plan.json
```

GUI에서는 `실행 상태 → Workspace Retention → 정리 후보 미리보기`를 사용합니다. Plan은
24시간이 지난 `.tmp/.partial/.incomplete`와 기본 30일이 지난 failed/cancelled History,
Plugin run, Dynamic session만 후보로 보여야 합니다. `cases`, `reports`, `exports`,
completed History와 `workspace.json`은 후보가 되면 안 됩니다. Symbolic link, Reparse
point, 특수 파일과 검사 한도를 넘은 경로는 확인 불가로 제외해야 합니다.

Plan만 만들거나 `workspace-retention apply`를 `--approve-cleanup` 없이 호출했을 때 파일
바이트가 바뀌면 안 됩니다. Plan을 검토한 뒤 무해한 테스트 Workspace에서만 다음을
실행하세요.

```powershell
START_TWILIGHT.bat workspace-retention apply .\workspaces `
  .\workspaces\exports\twilight-workspace-retention-plan.json `
  --approve-cleanup `
  --json-report .\workspaces\exports\twilight-workspace-retention-result.json
```

Plan 생성 뒤 후보 파일 하나를 바꾸면 Result에서 `changed`로 표시되고 남아 있어야 합니다.
변하지 않은 후보만 `removed`가 되며, 승인 여부는 다음 정리에 복원되면 안 됩니다.
Directory Snapshot Digest는 경로·종류·크기·수정시각 변경 감지용이므로 파일 내용 무결성,
증거 폐기 권한 또는 Chain of Custody를 증명하지 않습니다.

## PE 출처·리소스 구조 분석 확인

승인된 PE EXE·DLL을 GUI 분석 대상으로 선택하고 `리버싱 → PE Provenance`에서 다음을
확인하세요.

- Resources 표에 Type·Name·Language·RVA·크기·형식 Marker·SHA-256이 표시된다.
- Debug Directory 표에 Type·Timestamp·CodeView·PDB 파일명·GUID·Age가 표시되며
  원래 PDB Directory는 표시되지 않는다.
- Rich Header 표에는 해석 가능한 Product ID·Build·사용 횟수가 표시된다.
- Certificates 표에는 WIN_CERTIFICATE의 Offset·Revision·Type·크기·SHA-256만 표시된다.
- 내장 PE·Archive, 제거된 PDB 경로, 구조 경고와 검증하지 않은 Certificate는
  악성·실행·서명 실패 확정이 아닌 Review Candidate로 표시된다.
- 원본 JSON·저장 이력·HTML/JSON 보고서와 Symbols에서 Resource·Debug·Certificate
  Payload 원문 또는 PDB 전체 경로를 검색해도 나오지 않는다.
- `Authenticode 구조`가 `present-unverified`여도 게시자·Trust Chain·Revocation·
  서명 유효성이나 파일 안전성을 검증한 것으로 표시되지 않는다.

CLI에서도 대상 실행이나 Network 접근 없이 같은 분석을 실행할 수 있습니다.

```powershell
START_TWILIGHT.bat analyze .\sample.exe `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\sample-pe-provenance.json `
  --html-report .\workspaces\reports\sample-pe-provenance.html
```

기본 파일 한도는 512 MiB, Resource 5,000개, Debug·Certificate Entry 각 128개입니다.
Resource Payload Hash는 단일 64 MiB·전체 128 MiB까지만 계산합니다. Certificate
Payload의 PKCS/CMS 내용, 게시자, 서명 Digest, Timestamp, Chain과 Revocation은 이
단계에서 검증하지 않습니다.

선택형 Windows Trust Adapter는 구조 분석과 별도로 확인합니다. 승인된 PE를 사용하고
다음 명령을 실행하세요.

```powershell
START_TWILIGHT.bat authenticode verify .\sample.exe `
  --approve-offline-trust `
  --json-report .\workspaces\exports\authenticode-verification.json `
  --json

START_TWILIGHT.bat analyze .\sample.exe `
  --verify-authenticode-offline `
  --approve-authenticode-trust `
  --workspace .\workspaces
```

독립 명령은 `trusted-offline`일 때만 종료 코드 `0`이고 나머지 판정은 JSON을 남긴 뒤
`2`입니다. 결과에서 원본·Snapshot SHA-256 일치, `offline=true`,
`network_requested=false`, `target_executed=false`, `revocation_checked=false`,
`stored_for_replay=false`를 확인하세요. 승인 Flag 없이 실행하면 시작 전에 거부돼야 하며
GUI에서 정책을 다시 적용하면 Trust 승인 Check가 해제돼야 합니다. `trusted-offline`은
폐기되지 않음·게시자 실재성·모든 Catalog 후보 검증·파일 안전성을 뜻하지 않습니다.

## HAR 오프라인 분석 확인

Browser 개발자 도구나 승인된 Proxy에서 내보낸 `.har`를 GUI 분석 대상으로 선택합니다.
Network 요청 승인 없이 분석이 끝나고 `웹 → HAR Analysis`에서 다음을 확인하세요.

- Request·Response 표의 URL Query 값은 `<redacted>`로 표시된다.
- Authorization·Cookie는 값이 아니라 존재 Marker와 Cookie 이름만 표시된다.
- 3xx Redirect는 Source·Target Entry와 Cross-origin 여부를 표시한다.
- 평문 HTTP, 민감 Query 이름, Cookie 보호 속성, HTML 보안 Header와 CORS 조합은
  취약점 확정이 아닌 Review Candidate로 표시된다.
- 원본 JSON·저장 이력·HTML/JSON 보고서에서 실제 Body·Header·Cookie·Query 값을
  검색해도 나오지 않는다.

CLI에서도 네트워크 승인 없이 같은 분석을 실행할 수 있습니다.

```powershell
START_TWILIGHT.bat analyze .\traffic.har `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\traffic-har.json `
  --html-report .\workspaces\reports\traffic-har.html
```

기본 분석 한도는 64 MiB와 앞 5,000 Entry입니다. 결과가 `truncated=true`이면 일부만
분석한 것이며, HAR 생성기가 누락·마스킹한 Traffic과 본문 기반 취약점은 확인하지 못합니다.

## OpenAPI·Swagger 오프라인 분석 확인

승인된 OpenAPI 3.x 또는 Swagger 2.0 JSON/YAML을 GUI 분석 대상으로 선택합니다.
Network 요청 승인 없이 분석이 끝나고 `웹 → API Contract`에서 다음을 확인하세요.

- Operations 표에 Method·Path·Operation ID·Parameter·Content Type·Response·Security가
  표시된다.
- 전역 Security와 Operation의 override(`security: []` 포함)가 구분된다.
- API Key·HTTP·OAuth·OpenID Connect Scheme은 이름·종류·위치만 표시된다.
- Example·Default·Enum 값·Description과 Server URL의 userinfo·Query 값은 결과에 없다.
- 외부 `$ref`는 개수만 표시하고 HTTP URL이나 로컬 상대 파일을 열지 않는다.
- YAML Alias 입력은 확장형 문서 분석을 막기 위해 거부된다.
- 인증 미지정, Query API Key, Path Parameter 불일치와 Response 누락은 취약점 확정이
  아닌 Review Candidate로 표시된다.

CLI에서도 Endpoint나 외부 참조 접근 없이 같은 분석을 실행할 수 있습니다.

```powershell
START_TWILIGHT.bat analyze .\openapi.yaml `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\openapi-contract.json `
  --html-report .\workspaces\reports\openapi-contract.html
```

기본 분석 한도는 16 MiB와 앞 5,000 Operation입니다. 계약과 실제 Gateway·Middleware·
Server 구현의 일치, 권한·Business Logic과 Schema의 모든 제약은 이 단계에서 검증하지
않습니다.

## GraphQL 오프라인 계약 분석 확인

승인된 `.graphql`, `.graphqls` 또는 `.gql` SDL·Operation 문서를 GUI 분석 대상으로
선택합니다. Network 요청 승인 없이 분석이 끝나고 `웹 → GraphQL Contract`에서 다음을
확인하세요.

- Operations 표에 query·mutation·subscription, 이름, Variable Type, Top-level Field,
  Introspection과 Literal Argument 개수가 표시된다.
- Schema Fields 표에 Root Operation, Return Type, Argument Type, Directive와 민감 이름
  표면이 표시된다.
- Types 표에 Object·Interface·Input·Enum·Union·Scalar와 Field 수가 표시된다.
- 문자열·숫자 Literal, Variable·Schema Default와 Directive Argument 값은 결과에 없다.
- `#import` 주석은 개수만 표시하고 HTTP URL이나 로컬 상대 파일을 열지 않는다.
- Mutation·Subscription, 이름 없는 Operation, Introspection, 민감 이름 Literal과 인증
  Directive가 보이지 않는 Root Field는 취약점 확정이 아닌 Review Candidate로 표시된다.
- 인증 Directive 표시는 일반적인 이름에 대한 휴리스틱이며 Resolver·Gateway 권한을
  증명하지 않는다.

CLI에서도 Endpoint나 외부 참조 접근 없이 같은 분석을 실행할 수 있습니다.

```powershell
START_TWILIGHT.bat analyze .\schema-and-operations.graphql `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\graphql-contract.json `
  --html-report .\workspaces\reports\graphql-contract.html
```

기본 분석 한도는 16 MiB, 앞 5,000 Operation·Type과 25,000 Field입니다. Fragment를
Operation별로 완전히 확장하지 않으며 Resolver, Custom Scalar, Validation Rule,
Business Logic과 운영 Introspection 설정은 이 단계에서 검증하지 않습니다.

## Workspace SQLite 카탈로그 확인

테스트 Workspace에 완료·실패 이력, Plugin run, Dynamic session, Case, Report와 Export를
각각 하나 이상 준비한 뒤 파생 인덱스를 다시 만듭니다.

```powershell
python -m twilight workspace-index rebuild .\workspaces --json
python -m twilight workspace-index list .\workspaces --limit 100 --json
python -m twilight workspace-index status .\workspaces --verify-sources --json
```

Rebuild 결과의 `healthy=true`, `database_schema_version=2`, 기대한 종류별 `counts`와
64자리 `catalog_digest`를 확인합니다. List의 모든 `relative_path`는 Workspace 내부 상대
경로여야 하며 SQLite에 Evidence 본문이 들어가면 안 됩니다. Source verification은
`changed_count=0`, `missing_count=0`이어야 합니다.

원본 파일 하나를 같은 크기의 다른 바이트로 바꾸고 수정 시각을 원래대로 되돌린 뒤
`--verify-sources`를 다시 실행하면 `healthy=true`, `fresh=false`,
`changed_count=1`과 종료 코드 `2`가 되어야 합니다. 이는 SQLite 구조는 정상이지만
파생 인덱스가 원본과 달라졌다는 뜻입니다. 원본을 실행·수정하거나 자동 복구해서는 안 됩니다.

Rebuild 중 `--max-records` 상한을 넘기면 기존 `workspace.sqlite3`가 유지되고
`.workspace.sqlite3.*.tmp`가 남지 않아야 합니다. Workspace 전체 폴더를 다른 위치로
옮긴 뒤에도 상대 경로 기반 List와 원본 검증이 성공해야 합니다. Symbolic link로 연결한
Artifact는 색인하면 안 됩니다.

다른 도구가 만든 SQLite 파일을 예약 경로 `workspace.sqlite3`에 둔 뒤 Rebuild를 실행하면
기본 동작은 종료 코드 `2`로 거부하고 원본 DB를 유지해야 합니다. 파일을 별도로 검토한 뒤
`--replace-invalid-index`를 명시한 경우에만 파생 카탈로그로 교체되어야 하며, GUI의 자동
Rebuild는 이 승인을 대신하면 안 됩니다.

GUI `Workspace Home`에서 7열 카탈로그가 보이고 `SQLite 인덱스 다시 만들기`와
`인덱스 원본 검증`이 같은 결과를 표시하는지 확인합니다. 분석 완료·실패/취소 이력·사건·
보고서 저장 뒤 레코드 수가 갱신되어야 합니다. SQLite가 없거나 손상된 상태에서도 원본
History·Case JSON과 분석 동작은 막히면 안 됩니다.

## Fuzzing Job·Corpus·Crash Workspace 확인

무해한 테스트 Target과 Seed를 준비하고 Job을 구성합니다. 이 명령을 실행해도 Target
프로세스가 시작되면 안 됩니다.

```powershell
python -m twilight fuzz job-create .\workspaces .\parser-test.exe `
  --engine libfuzzer `
  --harness-profile parser-v1 `
  --max-input-bytes 1048576 `
  --json
```

출력의 `document_type=twilight-fuzz-job`, `status=configured`,
`boundary.target_executed_by_twilight=false`와 `execution_approval_stored=false`를
확인합니다. `target.relative_path`는 Workspace 상대 경로이고 저장 Target의 크기와
SHA-256은 원본과 같아야 합니다. Job JSON에 원본 절대 경로·환경변수·자격 증명·실행
승인이 들어가면 안 됩니다.

Job ID로 같은 Seed를 두 번 추가합니다.

```powershell
python -m twilight fuzz corpus-add .\workspaces <job-id> .\seed.bin `
  --origin regression --json
python -m twilight fuzz corpus-add .\workspaces <job-id> .\seed.bin `
  --origin duplicate --json
python -m twilight fuzz corpus-list .\workspaces <job-id> --json
```

첫 결과의 `operation.deduplicated=false`, 두 번째는 `true`이고 Corpus List는 한 건이어야
합니다. Input이 Job의 `max_input_bytes`보다 크거나 symbolic link면 원본을 실행·수정하지
않고 종료 코드 `2`로 거부해야 합니다.

외부 실행기의 무해한 모의 Crash input과 보고서를 기록합니다.

```powershell
python -m twilight fuzz crash-record .\workspaces <job-id> .\crash.bin `
  --crash-type access-violation `
  --signature parser-test:42 `
  --stack-hash aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa `
  --report .\engine-report.log `
  --json
```

같은 reported fact로 두 번 기록하면 `crash_id`는 달라지고 `bucket.bucket_id`는 같으며
`occurrence`가 증가해야 합니다. `confirmed_vulnerability`,
`crash_reproduced_by_twilight`, `vulnerability_confirmed`는 모두 false여야 합니다.
Bucket은 외부 보고를 묶는 탐색 Hint일 뿐 재현·원인·Exploitability·취약점 확정이 아닙니다.

```powershell
python -m twilight fuzz job-transition .\workspaces <job-id> running `
  --reason "isolated adapter reported start"
python -m twilight fuzz verify .\workspaces <job-id> `
  --json-report .\workspaces\exports\fuzz-verification.json `
  --json
```

상태 전환은 외부 상태만 기록하고 프로세스를 시작하면 안 됩니다. 정상 검증은
`healthy=true`여야 합니다. Corpus object 한 바이트를 바꾸면 `changed=1`, Crash input을
지우면 `missing=1`과 종료 코드 `2`가 되어야 하며 자동 복구하면 안 됩니다.

GUI `Fuzzing Workspace`에서 Job 8열, Corpus 5열, 외부 Crash 7열 표와 Job 생성·Corpus
추가·Crash 기록·상태 기록·무결성 검증 동작을 확인합니다. `Workspace Home` SQLite
카탈로그에는 `fuzz-job`, `fuzz-corpus`, `fuzz-crash`가 표시되어야 합니다. 기존
`workspace.sqlite3`의 `user_version=1`은 읽기 가능하지만 stale로 표시되고 정상 Rebuild
뒤 `user_version=2`가 되어야 합니다. 알 수 없는 Application ID나 손상 DB는 여전히
명시적 교체 승인 없이 덮어쓰면 안 됩니다.

## 소스 빌드 잠금·재현 Archive 확인

Repository Checkout에서 세 의존성 프로필 중 현재 목적에 맞는 하나를 확인합니다.

```powershell
python -m twilight source-build lock-check . --profile runtime
python -m twilight source-build lock-check . --profile gui --installed
python -m twilight source-build lock-check . --profile windows-build --installed
```

`--installed`가 없으면 `SOURCE_BUILD_LOCK.json`, 정확 버전 requirements 파일과
`pyproject.toml` 선언만 대조합니다. 옵션을 추가하면 현재 Python 환경의 Distribution
버전도 모두 같아야 `healthy=true`입니다.

같은 Checkout에서 Archive를 두 번 만든 뒤 전체 SHA-256이 같은지 확인합니다.

```powershell
python -m twilight source-build archive . .\build\source-one.zip
python -m twilight source-build archive . .\build\source-two.zip
Get-FileHash .\build\source-one.zip -Algorithm SHA256
Get-FileHash .\build\source-two.zip -Algorithm SHA256
python -m twilight source-build verify .\build\source-one.zip --source-root .
```

두 Hash가 같고 검증 결과가 `healthy`여야 합니다. 검증은 ZIP을 풀거나 Source를 실행하지
않습니다. 배포 Artifact의 `Twilight-source-<version>.zip.sha256`은 받은 ZIP의 바이트
동일성 확인에 사용합니다. 이 결과는 PyPI Wheel Hash·게시자 서명이나 Native DLL·최종
EXE의 바이트 재현성을 증명하지 않습니다.

## Windows 패키지 검증·설치·업데이트 확인

압축을 푼 직후 다음 명령을 실행하세요.

```powershell
START_TWILIGHT.bat package-verify . `
  --json-report .\workspaces\exports\twilight-package-health.json
```

종료 코드가 `0`이고 `healthy=true`, `installable=true`, `release_ready=false`,
`trust.status=development-unsigned`, `modified=0`, `missing=0`, `unexpected=0`,
`unreadable=0`이어야 합니다. 현재 CI 패키지는 서명된 Release가 아니라 검증 가능한
개발 패키지이므로 Release-ready가 false인 것이 정상입니다. GUI에서는 `실행 상태 → Package Health`의
`현재 패키지 검증`으로 같은 상태를 확인할 수 있습니다. `workspaces`와 `user-data`는
사용자 데이터이므로 파일을 추가해도 예상 밖 패키지 파일로 세지지 않습니다.

현재 패키지는 Manifest schema `1.2`, Package Health schema `1.5`이며
`package.application_identity.status=verified`, `required=true`, `valid=true`여야
합니다. 세 Application Identity 파일의 Manifest Hash를 먼저 검증한 뒤 PNG·ICO 구조와
메타데이터를 확인합니다. Windows CI는 GUI/CLI EXE의 Company·Product·Description·
Version Resource와 내장 32px Icon이 측정된 ICO와 같은지도 별도로 검사합니다. Icon과
Product 문자열은 복제할 수 있으므로 게시자 인증·코드 서명·Release Trust가 아닙니다.

새 ZIP은 현재 설치본에 바로 덮어쓰지 말고 먼저 staging할 수 있습니다.

```powershell
START_TWILIGHT.bat package-stage `
  .\Twilight-windows-x64-0.2.0b15.zip `
  .\staged\Twilight-0.2.0b15
```

ZIP 안에 `..` 경로, 절대 경로, Windows 예약 이름, 대소문자만 다른 중복 경로, 심볼릭
링크·특수 파일 또는 비정상 확장 크기가 있으면 destination을 완성하지 않고 중단해야 합니다.
staging 과정은 패키지 파일을 실행하거나 현재 설치본을 바꾸지 않습니다.

`INSTALL_TWILIGHT.bat`는 먼저 패키지 안 `TwilightCLI.exe`의 크기·SHA-256을 PowerShell에서
독립 확인합니다. Manifest `1.2`에서는 세 Application Identity 파일의 고유 행·크기·
SHA-256도 독립 확인하고, 이어 전체 파일을 검증한 뒤 설치합니다. 기존 설치본이 정상이면 새 버전을
별도 폴더에 복사·검증한 뒤 교체하며 `workspaces`와 `user-data`를 보존합니다. 이전 프로그램
파일은 `Twilight.previous-...` Rollback 폴더로 남습니다. 변조된 배포 파일, 낮은 버전,
같은 버전은 기본적으로 설치를 거부하며 기존 설치본을 바꾸면 안 됩니다. 설치는 관리자
권한 상승, 자동 다운로드, 분석 대상 실행 또는 설치 후 자동 실행을 수행하지 않습니다.

`PACKAGE_MANIFEST.json`은 코드 서명이 아닙니다. `PACKAGE_TRUST_POLICY.json`도
패키지 안에 함께 있다는 이유만으로 자신을 인증하지 않습니다. 파일이 Manifest와
일치한다는 사실만으로 게시자 신원, 악성 여부 또는 GitHub에서 받은 원본이라는 점을
증명하지 않습니다. GUI의 Release Authenticode 검증은 별도 선택·일회성 승인·외부
Policy Digest를 요구하며 실행 뒤 승인을 지워야 합니다. a76 내장 Adapter는 Windows가
선택한 Primary Signer와 Timestamp Authority의 Leaf Certificate DER SHA-256·크기·
X.500 Subject를 추출하고 Primary 및 bounded Secondary Signature 인덱스를 각각
검증합니다. 값이 부분적이거나 Publisher/TSA Pin, 정확히 하나의 Timestamp,
Secondary 0개 요구와 다르면 Release-ready 승격을 차단해야 합니다.
Embedded 서명이 없을 때는 최대 16개 로컬 Windows Catalog Match를 개별 확인해
Source·Member Tag·후보 Status·선택 Index를 기록합니다. 17번째 Match가 있으면
fail-closed하며, Catalog Trust는 `embedded-authenticode` Release 요구를
충족시키면 안 됩니다.
항상 ZIP 옆 GitHub Actions SHA-256도 별도로 확인하세요.

Windows Source Build에서는 다음 임시 Fixture로 실제 FFI 추출 경계를 확인할 수 있습니다.
이 스크립트는 Target 복사본만 서명하고 임시 CurrentUser My Certificate를 종료 시
제거해야 합니다. Root Store를 바꾸지 않으므로 `untrusted` Trust 결과에서 Signer
Identity만 실제 Certificate와 대조하는 것이 정상입니다.

```powershell
.\scripts\test_windows_authenticode_identity.ps1 `
  -Target .\build\bin\twilight_native.dll

.\scripts\test_windows_authenticode_catalog.ps1 `
  -Verifier python `
  -OutputDirectory .\build\catalog-fixture
```

Production Release 빌드는 저장소 Certificate와 Pin·HTTPS TSA를 모두 명시해야 합니다.
PFX 경로나 Password는 받지 않습니다.

```powershell
.\scripts\build_windows_portable.ps1 `
  -OutputDirectory .\artifacts `
  -TrustProfile authenticode-release `
  -SigningCertificateThumbprint CERT_STORE_SHA1 `
  -PublisherCertificateSha256 LOWERCASE_LEAF_DER_SHA256 `
  -PublisherSubject "CN=TWILIGHT Release Publisher, O=Example" `
  -TimestampAuthorityCertificateSha256 LOWERCASE_TSA_LEAF_DER_SHA256 `
  -TimestampAuthoritySubject "CN=Example RFC3161 TSA, O=Example" `
  -TimestampServer "https://tsa.example.test/rfc3161"
```

생성된 `.zip.trust-policy.sha256`을 ZIP 옆에 두는 것만으로 독립 인증 채널이 되지는
않습니다. 보호된 Release Metadata 등 별도 인증 채널로 같은 Policy Digest를 배포해야
합니다.

## Trusted Update 확인·검증 Stage

`b53`부터 창을 열자마자 상단 `TWILIGHT` 이름 옆에 `v0.2.0b53`이 보여야 합니다.
GitHub 토큰이 없는 환경에서도 표시되며, 라이트·다크 테마와 CTF 집중 모드로 전환해도
같은 버전이 남아 있어야 합니다. 표시를 선택해 복사하거나
`.\TwilightCLI\TwilightCLI.exe --version`으로 같은 버전을 확인할 수 있습니다.

`b50`에서 읽기 권한이 있는 인증을 제공하고 이전 버전으로 새 베타를 조회합니다.
버전이 올라간 사전 릴리스에 Windows ZIP과 `.sha256`이 있고 Trust Policy 검증용
파일이 없으면 `update check --approve-network --json`은 `status=manual-download`,
`release=null`, `boundary.package_downloaded=false`를 반환해야 합니다.
GUI에서 `공식 릴리스 열기`를 눌렀을 때 같은 태그의 GitHub 페이지가 열리고
Stage 버튼은 비활성화돼야 합니다. 저장소 토큰 없이 확인을 눌러도 앱에서 네트워크
요청을 보내지 않으며, 브라우저에서 공식 릴리스 목록을 열 수 있어야 합니다.

승인 없이 실행하면 두 명령 모두 종료 코드 `3`의 차단 Evidence를 만들고 네트워크나
Stage 폴더를 건드리지 않아야 합니다.

```powershell
START_TWILIGHT.bat update check `
  --json-report .\workspaces\exports\update-check-blocked.json
START_TWILIGHT.bat update stage .\staged\Twilight-update `
  --approve-network --approve-download `
  --json-report .\workspaces\exports\update-stage-blocked.json
```

Check 문서는 `status=blocked`, `boundary.network_requested=false`, Stage 문서는 추가로
`boundary.package_downloaded=false`여야 하며 둘 다
`approval.stored_for_replay=false`여야 합니다. `schema-check`에서 각각
`update-check`, `update-stage` 현재 계약으로 통과해야 합니다.

실제 보호된 서명 Release가 게시된 뒤에는 정확히 네 승인을 주고 새 Destination을
사용합니다. Private 저장소 Test Process에는 Secret Manager나 CI Secret으로
`TWILIGHT_GITHUB_TOKEN`을 주입하되 출력·Evidence·파일에 값이 남지 않는지 확인합니다.
같은 Release Asset이 아닌 독립된 보호 채널에서 Policy Digest를 받아 변수에 둡니다.
먼저 Update Check Evidence의 `release.release_metadata_sha256`을 별도로 검토해
`$ReviewedReleaseMetadataSha256`에 고정하고, Check와 Stage 사이에 값이 바뀌면
다운로드 전에 거부되는지 확인합니다.

```powershell
START_TWILIGHT.bat update check --approve-network
START_TWILIGHT.bat update stage .\staged\Twilight-update `
  --approve-network --approve-download --approve-package-trust `
  --approve-package-revocation-network `
  --expected-trust-policy-sha256 $TrustedPolicySha256 `
  --expected-release-metadata-sha256 $ReviewedReleaseMetadataSha256 `
  --json-report .\workspaces\exports\update-stage.json
```

성공 Evidence는 GitHub ZIP SHA-256 일치, 독립 Policy Digest, 동일 Version,
`feed.authenticated=true`, `expected_trust_policy_digest`와
`trust_policy_digest`의 일치, `package.release_ready=true`,
`trust.status=release-ready`를 보여야 합니다. GUI의
`실행 상태 → Package Health`에서도 같은 네 승인을 모두 선택해야 Stage Folder를 고를 수
있고 성공·실패 뒤 네 Check가 전부 해제돼야 합니다. 기존 Destination, 잘못된 GitHub
Digest, 누락·잘못된 외부 Policy Digest, 중복·유사 Asset 이름, 변조 ZIP/Policy,
Signer Pin·Subject·Timestamp 불일치는
새 Stage를 남기지 않아야 합니다. 어떤 경로에서도 현재 설치 교체, 관리자 권한 요청,
재시작, TWILIGHT 실행 또는 백그라운드 Update 예약이 발생하면 안 됩니다.

## 실패·취소 복구 확인

존재하지 않는 무해한 파일 경로를 분석 대상으로 입력해 실패 이력 하나를 만드세요. `분석
이력`에서 해당 행을 열었을 때 완료 결과가 없다는 오류 대신 `Recovery Center`로 이동하고,
`target_missing` 분류, 마지막 단계, 진행률, 16자 오류 지문과 안전한 다음 조치가 표시되어야
합니다.

`Recovery JSON 내보내기` 또는 다음 CLI를 실행하세요.

```powershell
START_TWILIGHT.bat recovery-report .\workspaces `
  --json-report .\workspaces\exports\twilight-recovery-report.json
```

JSON의 `document_type`은 `twilight-recovery-report`여야 합니다. 사용자 홈·임시 폴더·
작업공간 경로는 `%USERPROFILE%`, `%TEMP%`, `%WORKSPACE%`로 가리고 URL의 사용자정보,
Query와 Fragment는 포함하면 안 됩니다. 손상된 이력이나 `.tmp`를 만들어 시험했다면 개수와
위치만 보고하고 파일을 삭제·수정하지 않아야 합니다. Recovery Center는 분석을 자동 재실행,
관리자 권한 상승 또는 Network·Active Plugin·Sandbox 승인을 자동으로 켜면 안 됩니다.

## Evidence schema 호환성 확인

GUI의 `실행 상태 → Evidence Compatibility`에서 이 패키지 또는 Workspace의 TWILIGHT
JSON을 선택하세요. 현재 사건 `1.0`은 `current`, 과거 Integrated Analysis `1.0`~`1.8`은
`backward_compatible`로 표시되어야 합니다. 검사 결과에는 문서 Family, 원본 바이트
SHA-256, 오류·경고와 지원 버전이 포함되어야 합니다.

CLI에서도 같은 검사를 실행할 수 있습니다.

```powershell
START_TWILIGHT.bat schema-check .\workspaces\cases\default.twilight-case.json `
  --json-report .\workspaces\exports\evidence-compatibility.json
```

호환 문서는 종료 코드 `0`, 구조가 잘못됐거나 지원하지 않는 미래 schema는 종료 코드 `2`를
반환합니다. 원본 JSON은 검사 전후 바이트가 같아야 하며 Compatibility Report의
`source_modified`와 `automatic_migration`은 모두 `false`여야 합니다. 이 검사는 구조 호환성만
확인하며 Evidence의 진위·안전성·악성 여부·출처·보관 연속성을 증명하지 않습니다. JSON 안의
파일 경로·URL·Plugin·외부 참조를 열거나 실행하지 않습니다.

## Windows Sandbox 동적 분석 주의

첫 테스트는 직접 만든 무해한 EXE로 진행하세요. `Windows Sandbox 동적 실행`만 선택하고
`격리 대상 실행 승인`을 선택하지 않으면 실제 실행 없이 `blocked`로 표시되어야 합니다.
실제 시험에서는 두 항목을 모두 선택하되 `동적 세션 네트워크 허용`은 끈 상태를 권장합니다.
TWILIGHT는 Windows Sandbox 기능을 자동으로 켜지 않으며, Sandbox가 없는 PC에서는 정적
분석을 계속하고 `unavailable` 상태를 남깁니다.

Sysmon 첫 테스트는 Microsoft 공식 Sysinternals 배포본을 직접 내려받은 뒤 진행하세요. GUI의
`Sysmon 정밀 추적`과 `Microsoft Sysmon EULA 동의`를 모두 선택해야 하며, TWILIGHT는 실행
파일을 Host에 설치하지 않고 일회성 Sandbox 안에서만 설치·수집·제거합니다. Sysmon이 없거나
시작하지 못하면 기존 Snapshot 수집 결과가 유지되어야 합니다.

동적 결과가 생성되면 `실행 상태 → Dynamic Session`에서 `모든 프로세스` 아래 Parent/Child
Tree를 확인하세요. Process를 하나씩 선택했을 때 Timeline과 우선 조사 근거 수가 해당 Process
기준으로 바뀌고 시간순 관찰 근거 흐름도 같은 Process 단계만 남아야 합니다. Run Key·
CreateRemoteThread 같은 무해한 자체 테스트 프로그램을
사용했다면 해당 규칙과 Event가 연결되는지도 확인할 수 있습니다. 점수나 ATT&CK 후보만으로
파일을 악성으로 판단하지 마세요.

분석 후 `HTML 보고서`를 저장해 정적 사실, Process Tree, 시간순 행위 단계, 원본 Event Index와
한계가 한 파일에 포함되는지 확인하세요. 보고서의 인접 단계는 관찰 순서이지 인과관계 확정이
아닙니다.

`JSON 근거`도 저장해 `scope`, `disclaimer`, `analysis`가 포함되고 저장된 분석 원본 구조가
유지되는지 확인하세요.

## VM Agent ETW 격리 수집 확인

실제 VM 시험은 직접 관리하는 Windows Lab, 깨끗한 Snapshot, 검증된 Adapter와
Guest Agent에서만 진행하세요. Profile JSON의 Adapter·Agent SHA-256, Profile,
Snapshot 이름을 먼저 독립적으로 확인합니다. GUI에서 `VM Agent·ETW 격리 동적 실행`을
선택하면 Windows Sandbox가 자동 해제되고 Profile 선택 전에는 분석 설정 검증이
실패해야 합니다.

첫 실행은 직접 만든 무해한 EXE로 Network를 끈 채 진행하세요.

```powershell
START_TWILIGHT.bat analyze .\harmless.exe `
  --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution `
  --dynamic-duration 30 `
  --workspace .\workspaces
```

완료된 `dynamic\<session-id>`에서 다음을 확인합니다.

- `request.json`에는 원본 경로가 아니라 Session Input 복사본과 Target SHA-256만 있다.
- `attestation.json`의 Request·Target·Agent Digest, Snapshot, Network Mode,
  ETW 시작·종료, 원본 미마운트와 Snapshot 복원이 요청과 일치한다.
- `output\etw-events.jsonl`의 실제 Byte 수·행 수·SHA-256이 Attestation 및
  `result.json.etw`와 일치한다.
- GUI Dynamic Session에 원시·정규화·제외 Event 수와 File I/O·Thread·Handle
  Timeline이 표시된다.
- `schema-check`가 Profile·Session·Request·Attestation·Result JSON을 각각
  현재 Evidence 계약으로 판정한다.

Profile의 Adapter Digest를 바꾸거나 Request·Attestation·원시 JSONL을 복사본에서
변조한 음성 시험은 `invalid_profile` 또는 `invalid_result`로 닫혀야 합니다. 절대
경로·`..`·심볼릭 링크 출력도 거부돼야 합니다. 실제 VM 시험 없이 CI가 통과한 것은
Protocol과 검증 코드가 통과한 것이며 hypervisor·Snapshot·ETW 동작을 증명하지 않습니다.

## VM Agent 동적 Anti-Debug Observer 확인

앞 절의 무해한 EXE와 관리 VM을 그대로 사용하되, Guest Agent와 Adapter가
`anti-debug-observation` Capability를 명시적으로 지원할 때만 시험하세요. Observer는
Timing·Exception·Thread Scheduling을 바꿀 수 있으므로 일반 ETW 실행과 분리해 비교합니다.

먼저 `--dynamic-anti-debug`만 추가하고 별도 승인 없이 실행해 Workspace와 Adapter에
접근하기 전 `blocked`로 닫히는지 확인하세요. 그다음 두 승인을 모두 명시합니다.

```powershell
START_TWILIGHT.bat analyze .\harmless.exe `
  --dynamic-vm-agent `
  --vm-agent-profile .\vm-agent-profile.json `
  --approve-dynamic-execution `
  --dynamic-anti-debug `
  --approve-dynamic-anti-debug `
  --dynamic-duration 30 `
  --workspace .\workspaces
```

완료된 `dynamic\<session-id>`에서 다음을 확인합니다.

- `anti-debug-request.json`의 Target·Profile·Snapshot·Network Mode와 Request Digest가
  `anti-debug-attestation.json`에 정확히 연결된다.
- `output\anti-debug-observations.jsonl`의 실제 SHA-256·Byte 수·행 수가 Attestation 및
  `anti-debug-result.json`과 일치한다.
- `result.json`은 schema `1.1`이며 `dynamic_anti_debugging`을 포함하고, 기존 Result
  schema `1.0`은 Evidence Compatibility 검사에서 읽기 호환으로 남는다.
- GUI Dynamic Session에 상태·평가·관찰/제외 수·Raw SHA-256이 표시되고 Anti-Debug 표에는
  정적 지표와 동적 기법군, 명시적으로 같은 기법군의 상관 수만 함께 나타난다.
- Request·Attestation·Result 세 문서를 `schema-check`하면 각각 현재 계약으로 판정된다.

허용되지 않은 Action을 원시 JSONL에 한 줄 넣은 복사본은 원시 근거에는 남지만 정규화와
Finding에서 제외되어야 합니다. Request·Attestation·원시 파일·Staging Target 변조,
중간 심볼릭 링크, 이미 존재하는 `anti-debug-result.json`은 `invalid_result`로 닫혀야
합니다. 관찰 결과는 T1622 조사 후보일 뿐 Debugger 탐지 성공·우회 효과·악성 여부를
확정하지 않으며, 관찰 부재도 안전성을 뜻하지 않습니다.

## 동일 파일 재실행 비교

무해한 동일 파일을 같은 Workspace에서 두 번 분석하세요. 두 번째 완료 후 `사건 조사 →
재실행 비교`에서 기준선 시각과 같은 SHA-256이 표시되어야 합니다. 파일을 복사해 이름을 바꾼
뒤 분석해도 같은 Digest의 직전 결과를 선택해야 하며, 내용이 다른 파일은 비교하면 안 됩니다.

두 실행에서 Windows Sandbox·Sysmon·Plugin 선택을 다르게 했다면 비교 신뢰도가 낮아지고
수집 범위 차이가 먼저 보여야 합니다. `재관찰되지 않음` 항목은 행위 제거가 아니라 관찰되지
않았다는 뜻이므로 단독으로 안전 판정에 사용하지 마세요. HTML·JSON 보고서를 저장해 같은
비교 상태, 기준선, 영역별 Count와 한계가 포함되는지도 확인하세요.

## 사건 근거 연결

서로 다른 두 무해한 테스트 분석을 같은 사건 파일에 추가하되 공통 테스트 Domain 또는 Public
IP를 하나 포함하세요. `사건 조사 → Case Dashboard → Evidence Links`에서 두 Analysis와
연결 점수, 정확한 공통 지표, 수집 출처가 표시되어야 합니다. `Shared Indicators`에서는 같은
지표가 나타난 Analysis 목록을 확인할 수 있습니다.

같은 파일을 이름만 바꿔 추가하면 동일 SHA-256이 강한 연결로 표시되어야 합니다. 반대로
ATT&CK 후보만 같거나 localhost·사설 IP·`C:\\Windows\\System32`의 일반 파일 경로만 같은
두 분석은 연결되면 안 됩니다. 연결 강도와 점수는 동일 행위자·악성·인과관계 확정이 아니므로
항상 원본 이벤트와 수집 범위를 함께 검토하세요.

## 사건 진행 흐름과 Pivot Queue

서로 다른 무해한 분석을 같은 사건에 세 건 이상 순서대로 추가하세요. `Progression`에서 각
Analysis가 직전 Analysis와 비교되어 신규·재관찰되지 않음·반복 지표, Risk 변화와 그 단계에서
새로 생긴 Evidence Link 수를 표시해야 합니다. `Indicator Changes`에서 값, 수집 출처, 최초
관찰 Analysis와 비교 기준을 확인하세요.

`Pivot Queue`는 여러 Analysis에 나타난 SHA-256·Domain·Public IP·File·Registry를 우선순위와
다음 수동 확인 항목으로 보여야 합니다. ATT&CK 후보는 `supporting`으로만 표시되어야 합니다.
Progression의 순서는 실제 공격 발생 시각이 아니라 사건 파일에 분석을 추가한 순서이며,
재관찰되지 않은 값은 제거·해결 증거가 아닙니다. 사건 파일을 열기 전후로 JSON 내용과
타임스탬프가 바뀌지 않는지도 확인하세요.

## 사건 Handoff 보고서

기존 사건 파일을 연 뒤 `사건 HTML 내보내기`와 `사건 JSON 내보내기`를 각각 실행하세요.
HTML에 분석 인벤토리, Evidence Links, Shared Indicators, Progression, Indicator Changes와
Pivot Queue가 표시되고 외부 Script·Remote 자산이 없어야 합니다. `<`, `>`, `&`가 포함된
무해한 테스트 이름과 지표는 HTML 태그로 실행되지 않고 이스케이프되어야 합니다.

JSON Handoff의 `source_case.sha256`은 내보내기 직전 사건 JSON 원본 바이트의 SHA-256과
일치해야 하며 `case_evidence`에는 원래 스냅샷이, `dashboard`에는 읽기 전용 계산 View가
포함되어야 합니다. 내보내기 전후 사건 JSON 바이트가 바뀌면 안 됩니다. Source Digest는
사건 JSON 자체만 검증하며 원본 대상 파일·PCAP·외부 산출물의 현재 무결성을 증명하지
않는다는 안내와 악성·동일 행위자·인과관계 미확정 문구도 확인하세요.

## 사건 원본·산출물 무결성

무해한 텍스트 파일 또는 PCAP을 분석해 사건에 추가한 뒤 `사건 무결성 검증`을 실행하세요.
Case Integrity 표에서 대상 파일과 실제 실행된 플러그인의 stdout·stderr·output·run 산출물이
`정상`으로 표시되고 기록/현재 SHA-256과 크기가 일치해야 합니다. 사건 JSON의 `artifacts`
목록에는 분석 당시 기준값이 저장되지만 검증 결과 자체는 사건 JSON에 다시 쓰이지 않아야
합니다.

그다음 대상 복사본 한 개의 내용을 바꾸고, 다른 복사본 한 개를 이동한 뒤 다시 검증하세요.
각 행이 `변경`과 `누락`으로 구분되어야 합니다. 기준 SHA-256이 없는 구버전 참조, URL,
UNC·장치 경로, 디렉터리와 심볼릭 링크는 자동 접근하지 않고 `확인 불가`여야 합니다.
검증 전후 어떤 참조 파일도 실행·복사·수정되지 않아야 하며, `정상`이 안전성·진위·연속
보관 또는 악성 여부를 보증하지 않는다는 안내도 확인하세요.

## b26 정수 상수와 미확정 값 확인

Ghidra 실제 C 디컴파일을 켠 분석 결과에서 `CTF Workspace → Data Flow`를 엽니다.

- `Constant` 열은 리터럴만으로 계산 가능한 값과 비트 폭을 표시합니다. Tooltip에서 부호·무부호 십진 값을 확인합니다.
- 입력값·메모리·Phi·호출·모호한 정의는 미확정과 그 사유를 표시해야 합니다. 빈 칸을 0으로 해석하지 않습니다.
- `정적 조건`의 참·거짓은 해당 조건의 상수 계산이며 실제 분기 실행·도달 가능성을 뜻하지 않습니다.
- 상수 근거가 없는 일반 함수에서 미확정이 많은 것은 정상입니다. 방향 전환과 주소 이동도 함께 확인합니다.
- 이전 분석 JSON도 열려야 하며, 분석 대상 실행이나 Solver 승인이 자동으로 시작되면 안 됩니다.

## b27 분석 복구와 주소 표시 확인

- Data Flow에서 P-code가 없는 명령어를 선택하면 요약에 `선택 주소의 근거 없음`과
  함수 기준 보기임이 표시됩니다. P-code가 있는 주소에서는 `선택 주소 기준`으로 바뀝니다.
- 테스트 작업공간의 `history`에 내용이 `[]`인 JSON을 따로 넣고 새로 고칩니다.
  정상 이력은 계속 열리고, Recovery Center에는 잘못된 이력으로 집계됩니다.
- Ghidra 내보내기 단계가 실패해도 Quick Triage 결과가 열리고, Ghidra 실행 기록에서
  해당 단계의 상태와 로그를 확인할 수 있습니다.

## b28 문자열과 의사코드 이동 확인

- `Strings / Exports` 또는 `Symbols`에서 Ctrl·Shift로 여러 행을 선택한 뒤 `Ctrl+C`를
  누릅니다. 붙여넣으면 선택한 행의 이름·값이 한 줄씩 나옵니다.
- XREF가 없는 파일 문자열을 더블클릭하면 `Hex / Data`가 열리고 문자열이 들어 있는
  파일 위치가 선택됩니다. `file:0x...` 입력은 파일 오프셋으로 해석합니다.
- 참조 함수가 있는 문자열은 더블클릭 시 참조 명령어로 이동합니다. `Hex / Data` 탭에서는
  원본 문자열 바이트를 볼 수 있습니다.
- 의사코드에서 밑줄 친 `sub_...()`를 한 번 클릭하면 해당 함수가 열립니다.
  `뒤로`는 원래 호출 명령어로 돌아갑니다.

## b29 의사코드 중심 함수 보기 확인

- Ghidra를 연결한 뒤 `Ghidra 실제 디컴파일 사용`으로 분석합니다. `Strings / Exports`에서
  참조가 있는 문자열을 더블클릭하면 문자열 검색이 유지되고, 오른쪽에서 관련 C 줄이 강조됩니다.
- `분할 보기`로 어셈블리를 대조하거나 `XREF`·`원본 바이트` 버튼을 누릅니다.
  `F5`로 의사코드 전체 보기에 돌아갈 수 있습니다.
- 함수에 Ghidra C가 없으면 `명령어 기반 근사`로 표시됩니다. 주소에 연결된 C 줄이 없는
  경우에는 다른 줄을 대신 강조하지 않습니다.

## b30 문자열 참조와 호출 이동 확인

- `Strings / Exports`에서 여러 함수가 참조하는 문자열을 검색하고 더블클릭합니다.
  `XREF` 버튼에서 각 참조 함수와 주소를 확인한 뒤 다른 행을 더블클릭합니다.
  문자열 목록과 검색어가 유지되고 해당 함수의 참조 줄이 선택됩니다.
- 그 함수에서 밑줄 친 호출을 클릭하고 의사코드에서 `Esc`를 누릅니다. 해당 호출 줄,
  원래 문자열, 선택한 XREF가 다시 표시됩니다. `Alt+←`와 `Alt+→`로 참조 기록을 오갈 수 있습니다.
- 의사코드를 보고 있는 상태에서 참조가 없는 문자열을 엽니다. `Hex / Data`에서
  `Alt+←`를 눌렀을 때 의사코드로 돌아오는지 확인합니다.

## b31 내장 입력 테스트 확인

- 대상 파일과 Job을 선택하지 않은 상태에서 `사건 조사 → Fuzzing Workspace → 내장 입력 테스트`로
  들어가 `분석 설정 입력 테스트 실행`을 누릅니다. 예상과 실제 결과가 표에 표시됩니다.
- `require_native: false`의 결과는 `수락`, `require_native: "false"`와 잘린 JSON의 결과는
  `거부`이며, 예상 결과와 일치하면 각각 `통과`입니다. 같은 버전에서 다시 실행하면 같은 입력을 검사합니다.
- Windows ZIP에서는 `TwilightCLI\TwilightCLI.exe fuzz self-test`로도 실행할 수 있습니다.
  모든 검사가 통과하면 종료 코드가 `0`, 예상과 다른 결과가 있으면 `2`입니다.

## b32 JSON·CSV 샘플 입력 테스트 확인

- `사건 조사 → Fuzzing Workspace → 내장 입력 테스트`에서 `JSON 문서` 또는 `CSV 표`를 고릅니다.
  기본 예제로 `입력 테스트 실행`을 누르면 각각 8개 결과가 표시됩니다.
- `샘플 파일…`로 64 KiB 이하의 UTF-8 `.json` 또는 `.csv`를 골라 검사합니다. JSON은 공백과
  들여쓰기, CSV는 LF와 CRLF를 바꾼 뒤 읽힌 값이 같은지 확인합니다. 다른 형식으로 바꾸거나
  `기본 예제 사용`을 누르면 기존 샘플 선택과 검사 결과가 지워집니다.
- 쉼표와 따옴표가 들어간 CSV 셀도 내용을 유지합니다. 열 수가 다른 CSV나 잘못된 JSON을
  원본 샘플로 고르면 검사 결과 대신 샘플 오류를 표시합니다.
- Windows ZIP에서 `TwilightCLI\TwilightCLI.exe fuzz sample-test json .\example.json`으로도
  실행할 수 있습니다. 모든 검사가 통과하면 종료 코드 `0`, 샘플 오류나 검사 실패는 `2`입니다.

## b33 오픈소스 JSON·CSV 입력 검사 확인

- `JSON 문서`를 검사하면 `High-precision decimal` 결과가 추가되어 9건이 표시됩니다.
  Windows ZIP의 `TwilightCLI\TwilightCLI.exe fuzz sample-test json`도 9건을 확인합니다.
- 개발 환경에서 다음 명령으로 Hypothesis 입력 검사를 실행합니다. GUI에서 이 검사를 쓰기 위해
  Hypothesis를 별도로 설치할 필요는 없습니다.

```powershell
python -m pip install -r requirements/input-tests.lock
python -m twilight source-build lock-check . --profile input-tests --installed
python -m unittest discover -s tests/input_checks -v
```

## b34 YARA-X와 SecLists 예제 확인

- `리버싱 → YARA-X`에서 `assets/yara-example/sample.txt`를 검사 파일로,
  `assets/yara-example/sample.yar`를 규칙으로 선택합니다. `규칙 검사 실행`을 누르면
  `TwilightExample` 규칙 1개가 표시됩니다. 다른 내용의 파일에는 이 규칙이 일치하지 않습니다.
- `사건 조사 → Fuzzing Workspace → 내장 입력 테스트`에서 `JSON 문서` 또는 `CSV 표`를 고르고
  `SecLists 예제 → 입력 테스트 실행`을 누릅니다. `SecLists HTML table names (9)` 행과 함께
  JSON 9건 또는 CSV 8건이 표시됩니다.
- Windows ZIP의 CLI로도 확인할 수 있습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe yara .\assets\yara-example\sample.txt --rules .\assets\yara-example\sample.yar
.\TwilightCLI\TwilightCLI.exe fuzz sample-test json --example seclists-html-table
```

## b35 폴더 검사와 JSONL·TSV 확인

- `리버싱 → YARA-X`에서 검사 유형을 `폴더`로 바꿉니다. `assets/yara-example`을 대상으로,
  그 안의 `sample.yar`를 규칙으로 선택하면 `sample.txt`만 검사해 `TwilightExample`과
  일치합니다. 선택한 규칙 파일은 `범위 제외`로 표시됩니다.
- 샘플을 하위 폴더로 옮겨 `하위 폴더 포함`을 켰을 때만 찾는지 확인합니다. `일치 파일`로
  필터링해도 `결과 JSON 저장…`에는 전체 결과와 검사 범위가 들어갑니다.
- `내장 입력 테스트 → JSONL 레코드` 또는 `TSV 표`를 고릅니다. 기본 예제나 `SecLists 예제`를
  실행하면 형식별로 8건이 표시됩니다. 최대 64 KiB의 UTF-8 `.jsonl`·`.tsv`도 선택할 수 있습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe yara .\assets\yara-example --rules .\assets\yara-example\sample.yar --folder --recursive --json
.\TwilightCLI\TwilightCLI.exe fuzz sample-test jsonl --example seclists-html-table
.\TwilightCLI\TwilightCLI.exe fuzz sample-test tsv
```

## b36 EXE·DLL 구조 검사와 PE 입력 테스트

- `리버싱 → PE 구조 검사`에서 번들에 포함된 `TwilightCLI.exe`를 고르고
  `구조 검사 실행`을 누릅니다. 두 파서의 헤더와 섹션 값을 나란히 볼 수 있습니다.
  일반 텍스트를 선택하면 구문 분석에서 거부됐다는 결과가 표시됩니다.
- `사건 조사 → Fuzzing Workspace → 내장 입력 테스트 → PE 헤더 (내장 샘플)`에서
  `입력 테스트 실행`을 누릅니다. PE32·PE32+ 정상 예시와 잘린 입력 등 9건을 확인합니다.
  모든 예시는 메모리에서만 만들며 실제 프로그램을 실행하지 않습니다.
- 파일은 64 MiB까지 비교합니다. 구조 값이 일치하면 CLI의 종료 코드는 `0`, 그 외에는 `2`입니다.
  값의 일치 여부로 파일 안전성이나 실제 Windows 실행 가능성을 판단하지 않습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe pe-check .\TwilightCLI\TwilightCLI.exe --json
.\TwilightCLI\TwilightCLI.exe fuzz pe-self-test
```

## b37 함수 별칭과 선택 패키지 확인

- `리버싱 → CTF Workspace`에서 의사코드에 호출 링크가 보이는 함수를 엽니다.
  함수 목록에서 피호출 함수를 골라 `F2`로 이름을 바꾼 뒤 호출 위치로 돌아옵니다.
  바뀐 이름을 클릭하면 같은 피호출 함수로 이동하고, 원래 이름을 포함한 다른 식별자나
  따옴표 안 문자열은 그대로 표시됩니다.
- 의사코드의 서로 다른 명령어 줄을 선택하며 어셈블리 표가 해당 주소로 이동하는지
  확인합니다. 다른 함수로 이동한 뒤에도 그 함수의 주소에 맞아야 합니다.
- 개발 환경에서는 `python -m unittest discover -s tests -p test_optional_dependencies.py`로
  선택 패키지가 로드되지 않는 상황을 확인합니다. 패키지를 제거하지 않고 `doctor`,
  PE 구조 검사, YARA-X 및 CSV 입력 테스트의 동작을 검사합니다.

## b38 PE 트리아지 단서와 함수 별칭 확인

- Windows ZIP의 `TwilightCLI.exe`를 빠른 트리아지로 분석합니다(아래 명령). 근거 목록에
  `Import Hash (pefile 호환)`, `Exploit 완화 (Load Config)`, `우선 검토 대상 위험 API (단서)`가
  표시되는지 확인합니다. pefile과 같은 값을 낼 수 없는 Import 표에는 해시 대신
  `산출 안 함`과 이유가 표시됩니다.
- 위험 API 목록은 API·DLL·분류·추정 CWE를 위험도 순으로 보여 줍니다. 해당 API를 Import한다는
  사실만 나타내며, 실제 취약 여부는 데이터 흐름을 따라가 직접 확인해야 합니다.
- `리버싱 → CTF Workspace`에서 Ghidra 없이 분석한 파일의 함수를 엽니다. 피호출 함수를
  `F2`로 바꾼 뒤 호출 위치로 돌아오면 `sub_…` 호출이 새 이름으로 바뀌어 있고, 클릭하면
  그 함수로 이동합니다. Ghidra 결과에서 `FUN_…`으로 표시되던 함수도 같은 방식으로 확인합니다.

```powershell
.\TwilightCLI\TwilightCLI.exe analyze .\TwilightCLI\TwilightCLI.exe
```

## b39 외부 Crash 리포트 분류 확인

- `사건 조사 → Fuzzing Workspace → 리포트 분류`에서 이미 생성된 텍스트 리포트를
  선택합니다. Job 없이도 `분류 그룹`에 유형·추정 CWE·파일 수·대표 파일과
  상위 사용자 프레임이, `파일별 결과`에 각 파일의 상태가 표시됩니다.
  파일당 1 MiB, 최대 32개를 읽습니다. 한글 경로 바이트가 UTF-8로 해석되지 않아도
  그 바이트를 대체 문자로 읽어 리포트 분류를 계속합니다.
- Job을 선택한 뒤 `파일별 결과`에서 분류된 리포트를 골라 `선택 리포트를 Job에 기록…`을
  누릅니다. 기존 입력 파일을 고르면 분류에 사용한 리포트와 자동으로 채운 유형·서명이 기록됩니다.
- CLI에서도 기존 입력 파일을 지정합니다. `--report`가 인식되면 `--crash-type`과
  `--signature`는 생략할 수 있습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe fuzz report-triage .\first.log .\second.log --json
.\TwilightCLI\TwilightCLI.exe fuzz crash-record .\workspaces <job-id> .\recorded-input.bin --report .\first.log --json
```

## b40 CASR 리포트 가져오기

- `사건 조사 → Fuzzing Workspace → CASR 리포트`에서 기존 `.casrep` 또는 CASR JSON 파일을 엽니다.
  프로그램 이름, 보고된 오류 유형과 스택 프레임이 표시됩니다.
- CLI에서는 `twilight fuzz casr-import example.casrep --json`을 사용합니다. 파일당 2 MiB까지
  읽고 스택 프레임은 최대 64개를 표시합니다. CASR 설치나 Job 생성 없이 읽을 수 있습니다.

## b41 Detect It Easy 외부 연결

- [공식 4.0.0 배포 페이지](https://github.com/horsicq/DIE-engine/releases/tag/4.0.0)에서 설치한
  `diec.exe` 또는 해당 실행 파일이 있는 폴더를 Tool Manager의 Detect It Easy 항목에 연결합니다.
- CLI의 `twilight doctor`에서 연결 상태를 확인합니다. `twilight plugins run horsicq.die FILE --json`으로
  로컬 파일(64 MiB 이하)의 정적 식별 결과를 확인합니다. GUI에서는 플러그인을 선택하면 형식과 서명 단서가 표시됩니다.
- DiE와 서명 데이터베이스는 Windows ZIP에 포함하지 않습니다.

## b42 ELF·Mach-O 구조 읽기 (LIEF)

- `리버싱 → ELF·Mach-O 구조`에서 로컬 파일을 엽니다. 아키텍처마다 헤더 요약과 섹션·세그먼트가 표시됩니다.
- `twilight binary-layout SAMPLE --json`으로 같은 구조를 확인할 수 있습니다. 파일당 32 MiB까지 읽으며,
  아키텍처마다 섹션·세그먼트 각각 최대 128개를 표시합니다.
- LIEF 1.0.0을 고정하며 기능을 사용할 때 불러옵니다. 라이브러리가 없는 환경에서도 도구 진단을 열 수 있습니다.

## b43 퍼징 하네스·딕셔너리 만들기

- `사건 조사 → Fuzzing Workspace → 하네스·딕셔너리`의 `하네스` 탭에서 대상 함수, 헤더, 입력 전달
  방식, 엔진, 새니타이저를 고르고 `하네스 만들기`를 누릅니다. 하네스 코드와 빌드·실행 명령이
  표시되고, `폴더에 저장…`으로 `harness.c`(또는 `harness.cc`)와 `BUILD.txt`를 저장합니다. 같은
  이름의 파일이 있으면 덮어쓰지 않습니다.
- `딕셔너리` 탭에서 AFL++ 포맷 딕셔너리를 고르고, 문자열을 뽑을 파일(최대 16개, 파일당 32 MiB)과
  직접 넣을 토큰을 더해 `.dict` 파일로 저장합니다. libFuzzer는 `-dict=`, AFL++는 `-x`로 씁니다.
- Twilight는 하네스를 컴파일하거나 퍼저를 실행하지 않습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe fuzz harness parse_header --header parser.h --input-adapter file --output-dir .\harness
.\TwilightCLI\TwilightCLI.exe fuzz dictionary --preset png --from-file .\sample.png --output .\png.dict
```

## b44 소스 없는 EXE 퍼징 준비

- Windows EXE나 DLL을 분석한 뒤 `사건 조사 → Fuzzing Workspace → EXE 퍼징 준비`에서
  `현재 분석에서 파일 입력 함수 찾기`를 누릅니다. 파일을 열고 읽는 API를 직접 부르는 함수가 RVA와
  함께 표시되고, 행을 고르면 대상 함수 RVA가 채워집니다.
- 엔진(WinAFL/Jackalope)과 아키텍처를 고르고 `명령 만들기`를 누르면 1번 확인 명령(WinAFL `-debug`,
  TinyInst `litecov`)과 2번 퍼징 명령이 표시됩니다. `폴더에 저장…`은 `FUZZ_PLAN.txt`를 씁니다.
- `DLL export를 부르는 하네스 만들기`를 고르면 DLL과 export 이름으로 `harness.c` 로더를 함께 만듭니다.
  export의 실제 함수 형태는 리버싱으로 확인해 `target_fn`을 고친 뒤 빌드합니다.
- Twilight는 아무것도 실행하지 않습니다. 퍼징은 허가된 대상으로, 격리된 VM에서만 진행합니다.

```powershell
.\TwilightCLI\TwilightCLI.exe fuzz exe-candidates .\viewer.exe
.\TwilightCLI\TwilightCLI.exe fuzz exe-plan viewer.exe --target-offset 0x1270 --nargs 2 --output-dir .\plan
.\TwilightCLI\TwilightCLI.exe fuzz exe-plan viewer.exe --engine jackalope --dll imgcodec.dll --dll-export DecodeImage --export-input buffer
```

## b45 버그바운티 범위 가드와 JS 분석

- `웹 → 버그바운티 범위·JS`의 범위 규칙 칸에 프로그램 범위를 적습니다. `example.com`은 그 호스트,
  `*.example.com`은 하위 도메인, `api.example.com/v2/`는 경로 접두사, `!admin.example.com`은 제외
  (하위 도메인 포함)입니다. 제외 규칙이 항상 우선합니다. `https://`, 포트, 사용자 정보가 들어간
  규칙은 무시하지 않고 오류로 알립니다.
- 규칙을 적으면 `URL 분석에 이 범위를 강제`가 켜집니다. 켜진 상태에서 범위 밖 URL을 분석하면 요청을
  보내기 전에 거부되고, 범위 밖으로 가는 Redirect와 Site Map 페이지도 차단됩니다. 규칙이 비어 있으면
  분석을 시작하지 않습니다. 외부 도구(Nuclei 등 플러그인)의 요청은 범위 가드로 제한할 수 없으므로 범위
  강제 중에는 외부 도구를 실행하지 않습니다. 경로 규칙은 `%` 인코딩 여부와 관계없이 같은 경로로 비교합니다.
- 결과의 URL·소스맵·출처에 있는 쿼리 값, 토큰처럼 보이는 경로 구간, 비밀 후보 값은 가려서 표시합니다.
- `.js`나 `.har` 파일을 추가하고 `JS 분석`을 누르면 엔드포인트(범위 안/밖 표시), 비밀 후보(값은 앞
  몇 글자와 길이만), 소스맵이 표시됩니다. `HAR 범위 점검`은 HAR의 호스트별 요청 수와 범위 밖 요청을
  보여 줍니다. 이 기능들은 요청을 보내지 않습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web scope-check --scope .\scope.txt https://www.example.com/ .\session.har
.\TwilightCLI\TwilightCLI.exe web js-scan .\session.har --scope .\scope.txt
.\TwilightCLI\TwilightCLI.exe analyze https://www.example.com/ --approve-network --scope .\scope.txt
```

## b46 두 계정 HAR 권한 비교

- 같은 흐름을 계정 A와 계정 B로 각각 진행하며 Burp 등에서 HAR로 내보냅니다.
- `웹 → 버그바운티 범위·JS`에서 `계정 A HAR…`, `계정 B HAR…`을 고르고 `권한 비교`를 누릅니다. 범위
  규칙이 있으면 범위 안 요청만 비교합니다.
- 표는 같은 출처(스킴·호스트·포트)의 경로별로 A/B 상태 코드, 응답 크기, HAR 항목 번호를 나란히
  보여 줍니다. 경로의 객체 ID는 `{id}`, 토큰처럼 보이는 구간은 가려지고, ID 값은 출력되지 않습니다.
- `관찰` 열은 `A 기록에만 있음`, `A·B가 서로 다른 ID 사용`, `같은 ID에 양쪽 모두 2xx`, `B 응답 본문에
  A만 쓴 ID 등장` 같은 관찰 사실이며 권한 문제를 확정하지 않습니다. 원래 요청은 `#항목 번호`로 HAR에서
  찾습니다. 필요한 행을 골라 `선택 행 복사`로 표 형식으로 복사할 수 있습니다.
- Twilight는 요청을 보내지 않습니다. 깨진 URL이 있는 HAR은 몇 번째 항목인지 알려 주고 멈춥니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web access-compare .\account-a.har .\account-b.har --scope .\scope.txt
```

## b47 응답 JSON 구조 비교

- `웹 → 버그바운티 범위·JS`에서 권한 비교를 한 뒤, 표에서 행 하나를 고르고 `선택 행 JSON 구조 비교`를
  누릅니다. 기본은 각 계정의 첫 2xx 응답이며, `A 항목 #`·`B 항목 #`에 HAR 항목 번호를 적으면 그 응답을
  비교합니다. 2xx 응답이 없거나 그 행에 없는 번호를 적으면 고를 수 있는 번호와 함께 오류로 알려 줍니다.
- 한쪽이 JSON이 아니면 비교 행을 만들지 않습니다. 비교 한도를 넘는 JSON이나 base64가 깨진 본문은 파일과
  항목 번호를 알려 주고 멈춥니다. 오류에는 입력한 주소나 본문 값을 넣지 않습니다.
- `JSON 구조` 표는 경로별 A/B 타입과 배열 길이, 관찰(`B에만 있음`, `A에만 있음`, `타입 다름`, `배열 길이
  다름`)을 보여 줍니다. 값은 표시하지 않고, ID·토큰·이메일처럼 보이는 키는 `{key}`로 묶습니다.
- `JSON 차이 복사`로 고른 행만 복사합니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web json-diff .\account-a.har .\account-b.har --origin https://app.example.com --path "/api/profile?user_id={id}"
```

## b48 제출용 사본 누출 점검

- 제보에 첨부할 파일만 모은 폴더(사본)에 gitleaks를 직접 실행합니다.
  `gitleaks dir .\submission --report-format json --report-path .\report.json`
- `웹 → 버그바운티 범위·JS → 제출용 사본 점검 (gitleaks 리포트)…`로 `report.json`을 열면 `누출 점검` 표에
  규칙·파일·줄이 나옵니다. 파일 경로는 사본 기준 상대 경로로 보이며, 비밀 값·Match·작성자 정보는 가져오지
  않습니다. 항목이 없으면 "누출 의심 없음"으로 표시합니다.
- 깨진 리포트는 몇 번째 항목이 왜 잘못됐는지 알려 주고 멈춥니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web leak-report .\report.json
```

## b49 API 명세 변경 가져오기

- 같은 서비스의 OpenAPI 명세 두 버전을 로컬에 저장하고 oasdiff를 직접 실행합니다.
  `oasdiff changelog .\old.yaml .\new.yaml --format json > .\changes.json`
- `웹 → 버그바운티 범위·JS → API 명세 변경 (oasdiff 결과)…`로 열면 `API 변경` 표에 관찰·수준(깨짐/경고/정보)·
  변경 ID·메서드·경로·설명이 나옵니다. 보안 요구가 바뀐 항목이 맨 위에 옵니다.
- 명세 파일 위치(source)는 가져오지 않고, 설명 속 토큰처럼 보이는 문자열은 가립니다. 깨진 결과는 몇 번째
  항목이 잘못됐는지 알려 줍니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web api-changes .\changes.json
```

## b51 비식별 자산 목록 가져오기

다음 예시를 `inventory.json`으로 저장합니다. ID는 목록 안에서만 통하는 `asset#`으로 시작하는
임시 번호(1~9자리 양의 정수)입니다. 유형은 `web`, `api`, `host`, `service`, `storage`, `other` 중 하나입니다.

```json
{
  "schema_version": 1,
  "assets": [
    {"id": "asset#701", "type": "web"},
    {"id": "asset#701", "type": "web"},
    {"id": "asset#702", "type": "api"}
  ]
}
```

- `웹 → 버그바운티 범위·JS → 자산 목록 → 비식별 목록 가져오기…`에서 파일을 선택합니다.
  입력 3행, 고유 자산 2개, 중복 1행과 `web 1개`, `api 1개`가 나와야 합니다.
  표는 `asset#1`과 `asset#2`만 표시하고 첫 행의 등장 횟수는 2입니다.
- 원본 주소, URL, 추가 필드, 같은 ID의 서로 다른 유형을 입력하면 항목 번호와 함께 오류가 나야 합니다.
  오류에 원래 파일 이름이나 입력 값이 나와서는 안 됩니다. 1 MiB 또는 10,000행을 넘는 파일도 거부합니다.
- 일반 출력과 JSON에는 새 번호와 집계값만 담깁니다. 두 모드 모두 네트워크를 쓰지 않습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web asset-inventory .\inventory.json --json
```

## b52 정찰 결과 비식별 변환

다음 내용을 `recon.txt`로 저장합니다. JSON 줄은 subfinder·httpx·naabu의 `-json` 출력 형식이고,
나머지는 한 줄에 하나씩 적은 호스트·URL·`호스트:포트`입니다.

```text
{"host":"a.example.com","source":"crtsh"}
{"host":"a.example.com","source":"other"}
{"url":"https://api.example.com/v1?token=abc","status_code":200}
{"host":"db.example.com","ip":"192.0.2.10","port":5432}
https://shop.example.com/
other.example.org:8443
```

- `웹 → 버그바운티 범위·JS → 자산 목록 → 정찰 결과 변환…`에서 파일을 선택합니다. 범위를 강제하지 않으면
  6줄에서 고유 자산 5개(`host 1개`, `api 1개`, `service 2개`, `web 1개`)가 나오고 첫 행의 등장 횟수는 2입니다.
- 범위에 `*.example.com`을 적고 강제하면 `범위 밖 1행 제외`가 표시되고 `other.example.org:8443` 행이 빠집니다.
- 표, 상태 문구, `비식별 목록 저장…`으로 저장한 파일 어디에도 `example`, IP, 포트, `token` 같은 원본 값이 없어야
  합니다. 저장한 파일은 `비식별 목록 가져오기…`로 다시 열 수 있고, 같은 이름으로 다시 저장하면 덮어쓰지 않고
  오류가 나야 합니다.
- 해석할 수 없는 줄(예: `not a host`, `ftp://…`, 잘못된 포트)이 있으면 `file 1, line N`과 이유만 표시하고 멈춰야 합니다.
  오류에 파일 이름이나 입력 값이 나와서는 안 됩니다. 네트워크 요청은 하지 않습니다.

```powershell
.\TwilightCLI\TwilightCLI.exe web recon-import .\recon.txt --scope .\scope.txt --output .\inventory.json --json
```

## b54 라이선스 고지

- 압축을 푼 폴더 최상위에 `LICENSE`(Apache-2.0), `NOTICE`, `THIRD_PARTY_NOTICES.md`가 있어야 합니다.
- `requirements\licenses\`에 capstone·cffi·lief·pefile·pycparser·pyinstaller·pyside6(LGPL-3.0·GPL-3.0)·
  pyyaml·seclists·simplejson·yara-x·z3-solver 라이선스 원문이 있어야 합니다.
- 기능 변경은 없습니다. 상단 버전 표시가 `0.2.0b54`인지 확인합니다.

## b55 공개판 업데이트와 배포 고지

- Windows ZIP과 소스 ZIP의 최상위에 `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES.md`가 모두 있는지 확인합니다.
- `requirements/licenses/`에 Capstone의 LLVM 고지, Qt WebEngine의 Chromium·LGPL 2.1 원문이 있어야 합니다. Windows ZIP에는 빌드에 사용한 CPython의 `cpython.txt`도 포함되어야 합니다.
- 공개판에서 GitHub 토큰 없이 새 베타가 감지되면 수동 다운로드 안내가 표시되고, 결과 JSON을 저장한 뒤 해당 공개 릴리스 페이지를 열 수 있어야 합니다. 서명된 설치 파일을 검증하는 단계의 조건은 그대로입니다.

