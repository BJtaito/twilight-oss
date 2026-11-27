# TWILIGHT Web Quick Triage

## 범위

Web Quick Triage는 사용자가 승인한 HTTP(S) URL에 인증 정보 없는 `GET` 요청을 보내는 1차 분석이다. 상태 코드, Redirect, 연결 주소, TLS, 응답 Header, Cookie 속성, 제한된 HTML 구조를 수집하고 사실과 해석을 분리한다.

```powershell
twilight analyze https://target.example --approve-network
```

이 단계는 취약점 Scanner나 Crawler가 아니다. Form을 제출하거나 JavaScript를 실행하지 않고, 인증·권한·Business Logic·API 입력·Fuzzing을 검사하지 않는다.

## 네트워크 안전 경계

1. `--approve-network`가 없으면 DNS 조회나 HTTP 연결을 시작하지 않는다.
2. URL 안의 사용자 이름과 비밀번호를 거부하고 Fragment를 제거한다.
3. DNS 결과에 사설, Loopback, Link-local, Multicast 또는 예약 주소가 하나라도 있으면 기본 차단한다.
4. 검사한 DNS 주소에 직접 연결하고 원 Hostname을 HTTP Host와 TLS SNI로 사용한다.
5. Redirect는 원래 Hostname과 같은 경우에만 최대 3회 따르며, 매 URL을 다시 DNS·주소 검증한다.
6. 응답 본문은 최대 64 KiB만 보관하고 Cookie 값은 분석 Evidence에 기록하지 않는다.

소유하거나 명시적으로 허가받은 내부 대상은 다음처럼 별도 Scope 승인을 추가할 수 있다.

```powershell
twilight analyze http://127.0.0.1:8080 `
  --approve-network --allow-private-target
```

`--allow-private-target`은 권한을 부여하지 않는다. 사용자가 이미 보유한 테스트 권한의 범위를 CLI에 명시하는 기능이다.

## 수집·해석 항목

- 정규화 URL, 연결 IP, Redirect 수와 최종 HTTP 상태
- 응답 시간, Content-Type, 수집 크기와 SHA-256
- TLS Version, Cipher, 인증서 검증 상태와 Fingerprint
- HSTS, CSP, X-Content-Type-Options, Frame 제한, Referrer-Policy
- Set-Cookie의 Secure, HttpOnly, SameSite 누락 수(값은 저장하지 않음)
- HTML Title, Form·Password 입력·외부 Script 수

Header 부재는 단독으로 취약점 확정이 아니며, 단일 응답에서 방어 정책을 확인하지 못했다는 낮은 심각도의 관찰로 표시한다. 인증서 검증 실패 후에는 자격 증명이나 Cookie를 보내지 않는 관찰용 요청만 한 번 재시도하며, 결과를 검증 실패로 명확히 표시한다.

## Nuclei 심화 검사

```powershell
twilight plugins run projectdiscovery.nuclei https://target.example `
  --workspace .\workspaces --approve-risk
```

Built-in Adapter는 초당 요청 수, 동시성, Batch 크기를 각각 5로 제한하고 Update Check와 OAST를 끈다. Headless, Code, JavaScript 유형을 제외하고 Fuzz/DAST를 켜지 않는다. 공개 대상에는 Nuclei 자체의 `-lna` 사설망 연결 차단도 적용한다. 출력은 JSONL 원본으로 보존하며 Severity, Template ID, CVE ID를 요약한다.

Nuclei의 Template Match는 취약점 확정이 아니다. 높은 Severity부터 `stdout.log`의 Match 근거, 제품 버전, 실제 응답을 확인해 재현 가능한 항목만 Finding으로 확정해야 한다.

외부 Nuclei 프로세스는 실행 전에 URL을 검사하지만 자체 DNS 조회를 다시 수행한다. 공개 대상에는 `-lna`를 추가해 재조회 뒤의 사설망 연결도 방지한다. `--allow-private-target`으로 이 제한을 해제한 실행은 Host Runner의 Scope 검사가 완전한 네트워크 Sandbox가 아니므로, 향후 Docker/VM Executor에서 Egress와 DNS를 기술적으로 고정할 예정이다.
