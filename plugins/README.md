# TWILIGHT Plugins

각 외부 도구는 자체 디렉터리의 `plugin.json`으로 등록한다. TWILIGHT는 인자를 문자열 명령으로 합치지 않고 배열 그대로 전달하며, 매니페스트의 위험도와 권한을 실행 전에 확인한다.

```json
{
  "$schema": "../../schemas/plugin-manifest.schema.json",
  "schema_version": "1.0",
  "id": "vendor.tool",
  "name": "Example Tool",
  "version": "1.0.0",
  "description": "읽기 전용 파일 분석기 예시",
  "category": "reversing",
  "accepts": ["file", "pe"],
  "runtime": "host",
  "executable": "example-tool",
  "arguments": ["--json", "{target}"],
  "timeout_seconds": 120,
  "output_format": "json",
  "risk": "read_only",
  "permissions": {
    "network": false,
    "target_write": false,
    "target_execution": false
  },
  "installation": {
    "kind": "manual",
    "url": "https://example.invalid/tool"
  }
}
```

지원 치환값은 `{target}`, `{workspace}`, `{run_dir}`, `{output_json}`, `{python}`, `{network_scope_guard}`다. `executable`에서는 `{python}`만 사용할 수 있다. `{network_scope_guard}`는 공개 URL 실행에서 `-lna`로 확장되고, 사용자가 내부 대상 Scope를 별도 승인하면 인자에서 제거된다.

현재 실제 실행기는 `host`만 지원한다. `wsl`, `docker`, `vm`, `external_gui` 선언은 등록할 수 있지만 해당 격리 실행기가 구현되기 전까지 실행되지 않는다.

`result_parser`는 선택 필드이며 `output_format`이 `json` 또는 `jsonl`일 때만 사용할 수 있다. 이 값은 임의 Python Module 경로가 아니라 TWILIGHT 코드에 명시적으로 등록된 Parser ID여야 한다. 현재 Built-in ID는 `capa`, `floss`, `nuclei`, `tshark`, `zeek`, `suricata`다.

외부 도구는 공식 Repository, 고정 Tag, 검증 Version, 라이선스와 Platform별 정확한 Release Asset·실행 파일 Glob을 `installation`에 기록한다. Tool Manager는 이 정보를 기반으로 GitHub Release Asset Digest를 확인하고 TWILIGHT와 분리된 버전별 도구 폴더에 설치한다.
