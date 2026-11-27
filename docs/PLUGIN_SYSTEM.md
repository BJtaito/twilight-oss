# TWILIGHT Plugin System 1.0

## 목적

TWILIGHT Plugin은 capa, FLOSS, Ghidra, Nuclei, ZAP, GDB, 퍼저 같은 외부 도구를 동일한 방식으로 발견하고 실행하기 위한 어댑터 경계다. 도구 자체를 TWILIGHT에 링크하지 않고 독립 프로세스나 격리 Worker로 다룬다.

## 구성 요소

- **Manifest** — 도구 ID, 버전, 입력 종류, 실행 환경, 인자, 제한 시간, 위험도와 권한 선언
- **Registry** — 하나 이상의 Plugin Root에서 `plugin.json`을 재귀 검색하고 엄격하게 검증
- **Runner** — 승인 정책을 확인하고 외부 도구를 독립 작업 폴더에서 실행
- **Parser** — 허용된 Parser ID로 도구별 JSON을 사용자용 요약·사실·주의점·다음 행동으로 변환

기본 검색 위치는 저장소의 `plugins/`, 사용자 홈의 `.twilight/plugins/`, 그리고 `TWILIGHT_PLUGIN_PATH`다. CLI의 `--plugin-root`로 검색 위치를 명시할 수도 있다.

## 실행 안전 규칙

1. 명령 문자열을 Shell에 넘기지 않는다. 실행 파일과 인자를 배열로 구성하고 항상 `shell=False`로 실행한다.
2. `read_only`가 아닌 위험도 또는 네트워크·대상 쓰기·대상 실행 권한은 매 실행마다 명시적 승인이 필요하다.
3. 대상과 다른 실행 전용 폴더를 만들고 그 폴더를 현재 작업 디렉터리로 사용한다.
4. 표준 입력을 닫고 제한 시간이 지나면 프로세스 그룹을 종료한다.
5. 운영체제 환경변수 전체를 상속하지 않는다. 기본 실행에 필요한 최소 목록과 Manifest가 명시한 이름만 전달한다.
6. 표준 출력과 오류를 메모리에 무제한 적재하지 않는다. 원본 파일을 보존하고 화면에는 제한된 미리보기만 표시한다.
7. 외부 도구 출력은 신뢰할 수 없는 데이터로 취급한다. JSON 구문 분석 실패도 원본을 없애지 않고 별도 오류로 기록한다.
8. JSON·JSONL 화면 미리보기와 Parser 입력 한도를 분리한다. Parser는 최대 64 MiB만 메모리에 적재하며 초과 출력은 원본 파일로만 보존한다.
9. `result_parser`는 Python Import 경로가 아니라 TWILIGHT 내부에 등록된 식별자다. Manifest가 임의 코드를 동적으로 Import할 수 없다. Built-in 식별자는 `capa`, `floss`, `nuclei`, `tshark`, `zeek`, `suricata`다.
10. URL 대상은 실행 전 DNS 결과를 검사해 사설·Loopback·Link-local·예약 주소를 기본 차단한다. 내부 대상은 소유·허가 범위를 확인한 후 `--allow-private-target`으로 별도 승인한다.

호스트 Runner는 운영체제 수준 Sandbox가 아니다. `read_only`는 플러그인 작성자의
선언이며 악의적인 Host 실행 파일의 쓰기를 기술적으로 차단하지 못한다. a62의 WSL2,
Docker, VM Runtime은 별도 `executor` 설정과 매 실행 격리 승인을 요구하고 원본 대신
Staging copy를 전달한다. 세 Backend의 정확한 강제 제어와 외부 신뢰 경계는
[WSL2, Docker, and VM plugin executors](ISOLATED_EXECUTORS.md)에 정의한다.

## 위험도

| 위험도 | 용도 | 자동 실행 |
|---|---|---|
| `read_only` | 로컬 파일을 읽기만 하는 정적 분석 | 가능 |
| `active` | 대상 서버에 요청을 보내는 웹 검사·네트워크 분석 | 승인 필요 |
| `executes_target` | 바이너리, 스크립트 또는 Harness 실행 | 승인 필요 |
| `destructive` | 상태 변경이나 삭제 가능성이 있는 작업 | 승인 필요 |

`executes_target`은 `permissions.target_execution=true`를 반드시 함께 선언한다. `read_only`는 네트워크, 대상 쓰기 또는 대상 실행 권한을 요청할 수 없다.

## Manifest 예제

실제 필드 정의는 `schemas/plugin-manifest.schema.json`에 있다.

```json
{
  "$schema": "../../schemas/plugin-manifest.schema.json",
  "schema_version": "1.0",
  "id": "mandiant.capa",
  "name": "capa",
  "version": "1.0.0",
  "description": "실행 파일의 기능을 규칙 기반으로 식별",
  "category": "reversing",
  "accepts": ["file", "pe", "elf"],
  "runtime": "host",
  "executable": "capa",
  "arguments": ["-j", "{target}"],
  "timeout_seconds": 600,
  "output_format": "json",
  "result_parser": "capa",
  "risk": "read_only",
  "permissions": {},
  "environment": [],
  "installation": {
    "kind": "github-release",
    "url": "https://github.com/mandiant/capa/releases",
    "source_repository": "https://github.com/mandiant/capa",
    "source_tag": "v9.4.0",
    "tested_tool_version": "9.4.0",
    "license": "Apache-2.0",
    "assets": {
      "windows-amd64": {
        "asset_name": "capa-v9.4.0-windows.zip",
        "executable_glob": "**/capa.exe"
      }
    }
  }
}
```

Manifest는 실행 파일의 존재 여부와 무관하게 등록할 수 있다. Registry와 `plugins list`는 설치되지 않은 실행 파일을 `unavailable`로 표시한다.

## 격리 Executor Manifest

비호스트 Runtime은 Host의 `environment` 값을 가져올 수 없고 다음 중 정확히 하나의
설정이 필요하다.

| Runtime | 필수 설정 | 준비 상태의 의미 |
|---|---|---|
| `wsl` | `distribution` | 지정 배포판에서 User·Network namespace Probe 성공 |
| `docker` | 고정 `image@sha256` | Docker daemon과 정확한 Local image 확인 |
| `vm` | `adapter`, `profile`, `snapshot` | Adapter가 Profile과 Clean Snapshot을 확인 |

Docker의 `memory_mb`, `cpu_count`, `pids_limit`, 숫자 `user`는 제한된 범위에서 선택할
수 있다. VM은 실행 후 Request Digest, Snapshot 복원, Network mode와 원본 미Mount를
Attestation으로 다시 확인한다. `external_gui`는 아직 Safe Runner 실행 대상이 아니다.

플러그인 선택, 위험 승인, 격리 실행 승인은 서로 다른 상태다. CLI에서는
`--approve-isolated-execution`, 위험 권한이 있으면 추가로 `--approve-risk`를 사용한다.
두 승인은 Analysis Policy에 저장되거나 다음 실행에 복원되지 않는다.

## Built-in Adapter

| Plugin ID | 실행 파일 | 공식 JSON 인자 | TWILIGHT 해석 |
|---|---|---|---|
| `mandiant.capa` | `capa` / `capa.exe` | `-j {target}` | capability 수, namespace, ATT&CK, 규칙 예시와 한계 |
| `mandiant.floss` | `floss` / `floss.exe` | `-j -- {target}` | 정적·언어별·Stack·Tight·복호화 문자열 수와 한계 |
| `projectdiscovery.nuclei` | `nuclei` / `nuclei.exe` | `-jsonl`, `-rl 5`, `-c 5`, `-ni`, `-lna` | Severity·Template·CVE별 Match 후보와 검증 주의점 |

TWILIGHT Tool Manager는 capa, FLOSS, Nuclei의 고정 GitHub Release Asset을 버전별 사용자 도구 폴더에 설치한다. 설치된 실행 파일은 Plugin Runner가 자동 탐지하며 기존 `PATH` 설치도 계속 지원한다. Nuclei는 설치 여부와 별개로 능동 검사 매 실행에 `--approve-risk`가 필요하다.

### 공식 GitHub 소스 사용 정책

capa와 FLOSS는 공식 GitHub 소스에서 빌드해 사용할 수 있다. TWILIGHT는 외부 저장소 전체를 내부 코드에 복사하지 않고 다음 정보를 Manifest에 고정한다.

- 공식 Source Repository와 Release/Tag
- 검증한 Tool Version과 원 라이선스
- Tool Manager가 확인할 GitHub Release Asset Digest
- TWILIGHT 코드와 분리된 `<tool-root>/<plugin-id>/<version>/<platform>/` 설치 위치

이 방식은 upstream 변경 내역과 라이선스를 추적하고, 사용자가 승인한 버전만 재현 가능하게 설치하기 위한 것이다. 현재 Tool Manager는 정확한 Asset 이름과 GitHub API의 SHA-256 Digest를 확인한 뒤 ZIP을 안전하게 해제하고 모든 설치 파일의 Hash Inventory를 `install.json`에 기록한다. Source Archive Build는 빌드 도구체인과 재현 가능한 Dependency Lock 검증을 추가한 후 별도 설치 방식으로 지원한다.

Nuclei 기본 Adapter는 Update Check와 OAST를 끄고(`-duc`, `-ni`), Headless·Code·JavaScript 유형을 제외하며, Rate limit·동시성을 5로 제한한다. 공개 URL에서는 `-lna`도 전달해 Nuclei 자체의 사설망 연결 방지 기능을 켠다. 사용자가 `--allow-private-target`을 명시한 내부 대상 실행에만 이 인자를 제거한다. Fuzz/DAST는 별도 승인형 Adapter가 구현되기 전까지 켜지 않는다. JSONL Match는 확정 취약점이 아니라 수동 검증 후보로 표시한다.

## 실행 산출물

각 실행은 `workspace/runs/<timestamp>-<plugin>-<id>/` 아래에 다음 파일을 남긴다.

- `stdout.log` — 도구의 원본 표준 출력
- `stderr.log` — 도구의 원본 표준 오류
- `run.json` — 플러그인·대상·Host/Guest 명령 배열·Runtime·승인·Executor 경계·시간·종료 코드·상태·미리보기
- `executor-input/target` — 비호스트 Runtime에만 제공되는 원본의 실행별 Staging copy
- `artifacts/` — 비호스트 플러그인이 생성한 격리 출력
- `executor-request.json`, `executor-attestation.json` — VM Adapter 요청과 검증된 실행 주장

현재 capa, FLOSS, Nuclei Parser가 원본 구조를 한국어 요약·확인 사실·주의점·다음 행동으로 변환한다. 다음 단계에서는 이 결과를 Quick Triage와 동일한 공통 Evidence/Finding Schema로 통합한다.
