# Web Surface Map

Web Surface Map은 웹 분석 도구들이 발견한 URL, HTTP Method, 연결 관계와 취약 후보를 하나의 공통 그래프로 정규화한다. CLI, 향후 HTML Dashboard와 Windows GUI가 같은 JSON을 사용한다.

## 현재 수집원

- Web Quick Triage 대상 URL
- Nuclei JSONL의 `matched-at`, `url` 또는 `host`
- Nuclei Template ID, Severity, CVSS, CWE, CVE, Matcher 증거
- 승인형 Same-origin Crawler의 Link, Redirect, iframe, Script src와 Form action

대상과 Origin이 다른 Plugin URL은 자동으로 맵에 포함하지 않는다. Fragment는 제거하고 기본 Port는 정규화하며 HTTP Method가 다르면 별도 Endpoint Node로 보존한다.

## JSON 구조

- `nodes`: Origin과 관찰된 Endpoint
- `edges`: Origin에서 관찰된 Endpoint까지의 현재 연결
- `findings`: Node에 연결된 취약 후보, 점수, 신뢰도와 증거
- `limitations`: 현재 Coverage에서 확인하지 못한 영역

```powershell
twilight analyze https://target.example `
  --approve-network --with-recommended --approve-risk --json
```

## 제한형 Crawler

```powershell
twilight analyze https://target.example --approve-network --map-site `
  --crawl-max-pages 25 --crawl-max-depth 2 --json
```

- 기본 한도는 25 Page, 깊이 2이며 최대 100 Page, 깊이 5를 넘길 수 없다.
- 요청 사이에 최소 0.2초 간격을 두며 Cookie나 인증 Header를 보내지 않는다.
- 시작 URL과 Scheme·Hostname·Port가 모두 같은 Origin만 GET으로 방문한다.
- 외부 Origin, `javascript:`, `data:`, `mailto:`, `tel:` 후보는 요청하지 않는다.
- Form action과 Script src는 Node와 연결선만 기록하고 제출하거나 요청하지 않는다.
- POST·PUT·PATCH·DELETE Form은 절대 자동 실행하지 않는다.
- JavaScript를 실행하지 않아 Runtime에서 생성되는 API 경로는 누락될 수 있다.
- DNS·사설 주소·Redirect는 매 요청에서 기존 Web Scope 정책으로 다시 검증한다.
