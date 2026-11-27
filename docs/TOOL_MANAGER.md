# TWILIGHT Tool Manager

## 목적

`플러그인·도구 설치` 화면은 capa, FLOSS, Nuclei 같은 외부 실행 엔진을 TWILIGHT 코드에
복사하지 않고 공식 GitHub Release에서 고정 버전으로 설치한다. 설치 출처·버전·라이선스·
Asset Hash와 모든 추출 파일 Hash를 남겨 같은 분석 환경을 다시 확인할 수 있게 한다.

화면은 각 항목을 `관리 설치 가능`, `분석 엔진`, `수동 설치 안내`, `격리 Runtime 내부`로 구분한다.
관리 설치는 사용자가 행을 선택하고 다운로드 확인 대화상자에서 승인한 경우에만 시작한다.
수동 대상은 공식 HTTPS 설치 문서만 열며, WSL2·Docker·VM 대상은 Host에 설치하지 않는다.
설치가 끝나도 플러그인이나 분석 대상은 자동 실행되지 않는다.

```powershell
twilight tools list
twilight tools install mandiant.capa --approve-download
twilight tools verify mandiant.capa
```

Windows 기본 설치 위치는 `%LOCALAPPDATA%\TWILIGHT\tools`다. `TWILIGHT_TOOL_ROOT`
환경변수나 `--tool-root`로 다른 위치를 선택할 수 있다.

## 기존 설치 수동 연결

모든 Host 도구 행은 `실행 파일 수동 연결…`, `설치 폴더 수동 연결…`,
`수동 연결 해제`를 제공한다. 선택한 실행 파일은 복사하거나 실행하지 않고 절대 경로만
`%LOCALAPPDATA%\TWILIGHT\config\tool-connections.json`에 원자적으로 기록한다.
수동 연결은 사용자가 선택한 로컬 Binary를 신뢰하는 경로이며 관리 설치의 SHA-256
Inventory 검증으로 오인하지 않는다.

Ghidra의 Windows `.bat` entrypoint는 경로를 명령 문자열에 직접 결합하지 않는다. 각
인수를 전용 자식 Process 환경변수로 옮기고 Delayed Expansion을 끈 `cmd.exe`에서
큰따옴표로 한 번만 확장한다. 따라서 `Program Files (x86)`, `&`, `!`, `%`, 괄호가 포함된
정상 경로도 허용하면서 NUL·줄바꿈·큰따옴표는 거부한다. Headless Process는 별도 Console
창을 만들지 않는다.

- Ghidra는 설치 Root, `ghidraRun.bat`, `support/analyzeHeadless.bat` 중 하나를
  선택할 수 있으며 실제 연결 대상은 Headless entrypoint다.
- Wireshark는 설치 폴더, `Wireshark.exe`, `tshark.exe` 중 하나를 선택할 수 있다.
  TWILIGHT의 구조화 자동 분석은 GUI를 원격 조작하지 않고 같은 Wireshark Protocol
  Engine을 사용하는 `tshark.exe`를 연결한다.
- capa, FLOSS, Nuclei, Zeek, Suricata도 같은 파일·폴더 선택 UI를 사용한다.
- 저장된 경로가 사라지면 `수동 연결 경로 오류`로 표시하며 연결 해제로 복구할 수 있다.

실행 경로 우선순위는 사용자가 고른 수동 연결, 검증된 TWILIGHT 관리 설치, PATH·표준 설치
경로 자동 탐색 순서다. `TWILIGHT_TOOL_CONNECTIONS`로 연결 설정 파일 위치를 별도 지정할
수 있다.

## 설치 절차

1. Plugin Manifest에서 공식 `source_repository`, 고정 `source_tag`, Tool Version과 Platform Asset을 읽는다.
2. 다운로드 승인이 없으면 GitHub API 조회를 포함한 모든 네트워크 동작을 차단한다.
3. `api.github.com`의 해당 Tag Release에서 정확히 같은 이름의 Asset 하나만 선택한다.
4. Asset 크기와 GitHub가 제공하는 `sha256:` Digest를 확인한다.
5. 최대 512 MiB만 Streaming Download하고 실제 크기와 SHA-256을 대조한다.
6. ZIP을 임시 폴더에 제한적으로 해제하고 실행 파일이 정확히 하나인지 확인한다.
7. `install.json`에 출처, Tag, Asset URL·Hash, 라이선스, 실행 파일과 전체 파일 Hash Inventory를 기록한다.
8. 완성된 Payload를 `<plugin-id>/<tool-version>/<platform>/`에 원자적으로 배치한다.

Plugin Runner는 수동 연결이 없을 때 관리형 실행 파일의 Hash가 설치 기록과 일치하면
이를 `PATH`보다 먼저 사용한다. Hash가 달라지거나 기록이 손상되면 자동으로 거부한다.

## 공급망·압축 해제 안전 규칙

- Repository는 `https://github.com/<owner>/<repo>` 형식만 허용한다.
- API와 Download Redirect는 GitHub 및 GitHub Release Asset Host Allowlist 밖으로 나갈 수 없다.
- Tag는 Manifest에 고정하며 `latest`를 사용하지 않는다.
- Asset은 Glob이나 부분 일치가 아니라 정확한 파일 이름으로 선택한다.
- upstream SHA-256 Digest가 없으면 기본 설치를 중단한다.
- 절대 경로, `..`, Drive 경로, NUL, 대소문자 충돌, 중복 경로, Symbolic Link, 특수 파일, 암호화 Member를 거부한다.
- Member 수 20,000개, 전체 해제 크기 1 GiB를 넘는 ZIP을 거부한다.
- 실패한 설치는 최종 버전 폴더를 만들지 않는다.
- 손상된 기존 설치는 자동 삭제·덮어쓰기하지 않고 보존해 사용자가 확인할 수 있게 한다.

## 현재 지원

| Plugin | 고정 버전 | 설치 방식 | Platform |
|---|---:|---|---|
| `nsa.ghidra-headless` | 12.1.2 | 고정 공식 Release 안내 | Host |
| `mandiant.capa` | 9.4.0 | 관리 설치 | Windows AMD64 |
| `mandiant.floss` | 3.1.1 | 관리 설치 | Windows AMD64 |
| `projectdiscovery.nuclei` | 3.11.0 | 관리 설치 | Windows AMD64, Linux AMD64 |
| `wireshark.tshark` | 4.4.x | 공식 수동 안내 | Host |
| `zeek.zeek` | 7.x | 공식 수동 안내 | Host |
| `oisf.suricata` | 7.x | 공식 수동 안내 | Host |

PyInstaller 설치본은 `Twilight/Twilight.exe`와 같은 실행 파일 폴더의 상위 Package Root에서
`plugins`를 찾는다. 따라서 소스 저장소가 아닌 `%LOCALAPPDATA%\Programs\Twilight` 설치본도
동봉된 Manifest를 동일하게 표시한다. Ghidra는 공식 Release와 게시자가 공개한 SHA-256을
안내하고 `GHIDRA_HOME`, PATH와 표준 사용자 설치 경로에서 `analyzeHeadless`를 자동 탐색한다.
실행에는 별도 64-bit JDK 21이 필요하며 설치 직후 분석이나 대상 실행을 자동 시작하지 않는다.
TShark는 PATH, `WIRESHARK_HOME`, 64-bit·32-bit Program Files와 사용자 Programs 경로를
확인한다. Ghidra·TShark·Zeek·Suricata 같은 수동 설치형 도구를 찾지 못한 상태는
`설치 필요`로 표시하며 실제 Platform Asset이 없는 관리 설치와 혼동해
`현재 OS 미지원`으로 표시하지 않는다.

현재 관리형 Host 도구는 upstream이 제공한 Standalone ZIP을 설치한다. 임의 Plugin
Manifest나 임의 URL을 이 화면에서 받아 실행하지 않는다. TWILIGHT 자체 Source Archive와
Python Dependency Lock은 별도 Source Build 계약으로 검증하지만, 외부 도구의 Source
Build와 최종 Binary 재현성은 아직 증명하지 않는다.
