# 통합 분석 파이프라인

`twilight analyze`는 파일과 HTTP(S) URL을 자동 구분해 Quick Triage를 먼저 수행한다. 사용자가 심화 분석을 선택하면 같은 명령 안에서 등록된 플러그인을 실행하고 결과를 한 보고서로 정리한다.

## 선택 방식

```powershell
twilight analyze .\sample.exe --with-recommended
twilight analyze .\sample.exe --with-plugin mandiant.capa
twilight analyze .\sample.exe `
  --with-plugin mandiant.capa --with-plugin mandiant.floss --json
```

- `--with-recommended`는 Quick Triage가 추천했고 현재 Registry에 등록된 호환 플러그인만 선택한다.
- `--with-plugin`은 반복할 수 있으며 중복은 한 번만 실행한다.
- 명시한 플러그인이 없거나 대상 형식을 지원하지 않으면 외부 프로세스를 시작하기 전에 오류로 종료한다.
- 도구가 설치되지 않았거나 Hash 검증에 실패하면 결과를 `unavailable`로 기록하고 다른 플러그인 분석은 계속한다.

## 승인 경계

읽기 전용 capa와 FLOSS는 별도 위험 승인이 필요 없다. Nuclei처럼 네트워크 요청을 보내는 능동 플러그인은 `--approve-risk`가 없으면 `blocked`로 기록한다. URL Quick Triage 자체의 `--approve-network`, 사설 주소 허용용 `--allow-private-target`도 독립적으로 유지된다.

WSL2·Docker·VM 플러그인은 위험도와 관계없이 이번 실행의
`--approve-isolated-execution`이 추가로 필요하다. 위험 권한도 선언하면 두 승인을 모두
요구한다. 어떤 승인도 Analysis Policy나 이전 이력에서 복원하지 않는다.

```powershell
twilight analyze https://target.example `
  --approve-network --with-recommended --approve-risk
```

## 통합 결과

사람용 출력은 Quick Triage의 사실·해석·한계 다음에 플러그인별 상태, 요약, 확인된 사실, 주의점, 다음 행동과 원본 결과 폴더를 표시한다. JSON 출력은 다음 최상위 구조를 사용한다.

- `primary`: 기존 Quick Triage 결과
- `plugin_results`: 정규화된 플러그인 결과와 원본 로그 경로
- `plugin_results[].runtime`, `executor`: Host/Guest 실행 경계와 명시된 한계
- `execution_activity`: Active 및 격리 Executor 승인과 실제 실행·차단 수
- `summary`: 성공, 차단·미설치, 실패 수

대용량 원본 JSON은 통합 JSON에 복제하지 않고 각 실행 폴더의 `stdout.log`에 보존한다.
