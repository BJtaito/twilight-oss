# Ghidra 실제 디컴파일 연동

TWILIGHT는 Hex-Rays 코드를 포함하거나 흉내 내지 않는다. 사용자가 별도로 설치한 오픈소스
Ghidra의 공식 Headless Analyzer와 `DecompInterface`를 호출해 함수별 C 의사코드를 얻는다.
Ghidra 자체와 TWILIGHT 결과는 원래 소스 코드가 아니며 Assembly 검증이 필요하다.

## 실행 조건

- GUI: 파일을 선택하고 `Ghidra 실제 디컴파일 (설치된 경우)`을 켠다.
- CLI: `twilight analyze sample.exe --decompile --workspace workspaces`
- Ghidra의 `support/analyzeHeadless.bat`가 PATH, `GHIDRA_HOME` 또는 알려진 설치 위치에서
  발견돼야 한다.
- `twilight doctor`는 Headless 사용법 명령을 실제 실행해 Java까지 시작되는지 확인한다.

## 안전 경계

1. 분석 대상은 실행하지 않고 Ghidra 프로젝트에 정적 데이터로 가져온다.
2. 명령은 인자 배열과 `shell=False`로 시작한다.
3. Windows batch 경로에 명령 해석 위험 문자가 있으면 실행을 거부한다.
4. 프로젝트 이름은 UUID 기반이며 실행별 폴더를 분리한다.
5. 분석 프로젝트는 `-deleteProject`로 제거하고 JSON·stdout·stderr·run metadata만 남긴다.
6. 전체 분석 시간, 함수별 시간과 최대 함수 수를 제한한다.
7. 취소 시 Ghidra와 자식 프로세스를 종료한다.

## 결과 결합

Ghidra 스크립트는 각 함수의 주소, 끝 주소, 이름, signature, calling convention,
디컴파일 상태, C 코드와 오류를 JSON으로 저장한다. TWILIGHT는 64-bit 주소를 정수로
정규화하고 기존 `.pdata`, Entry Point, TLS, Direct Call Target 함수 후보와 결합한다.

- Ghidra가 추가로 찾은 함수도 Reverse Workspace에 나타난다.
- 의미 있는 Ghidra 함수명은 추천 이름보다 우선한다.
- `FUN_`, `sub_`처럼 자동 생성된 이름은 TWILIGHT 역할 추천명이 있으면 대체 표시한다.
- Ghidra C 코드가 있으면 실제 디컴파일 탭에 표시한다.
- 없으면 해당 함수만 Capstone 기반 정적 근사를 표시한다.
- 내보낸 JSON의 함수 목록·성공 상태·집계가 맞지 않으면 Ghidra 단계만 실패로 기록한다.
  1차 분석 결과와 Ghidra 실행 기록은 계속 열 수 있다.
- 저장된 분석 이력은 `decompilation` 문서를 포함해 그대로 복원한다.

## 작업공간 산출물

각 실행은 `workspace/runs/<time>-ghidra-<id>/` 아래에 다음을 남긴다.

- `decompilation.json`: Ghidra가 내보낸 원본 함수 결과
- `stdout.log`, `stderr.log`: Headless Analyzer 원본 로그
- `run.json`: 실행 파일·버전·명령·상태·시간·집계
- `scripts/TwilightExportDecompilation.java`: 그 실행에 사용한 내보내기 스크립트

대상 전체 코드가 큰 경우 JSON 크기와 함수 수 제한에 도달할 수 있다. GUI의
`Ghidra 실행 기록 열기`에서 실패 원인과 전체 로그를 확인한다.
