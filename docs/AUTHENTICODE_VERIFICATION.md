# Windows Authenticode 신뢰·Revocation 검증

TWILIGHT `0.2.0b15`은 PE Certificate Table의 구조 존재 여부와 분리된 Windows
Authenticode Trust Adapter, Timestamp Authority Identity와 bounded Nested Signature
Inventory, 로컬 Catalog Signature Fallback을 제공한다. 이 기능은
사용자가 분석 옵션과 별개의 일회성 승인을 한 경우에만 실행된다.

## 검증 계약

TWILIGHT는 원본 파일을 실행하거나 Windows Loader에 적재하지 않는다. 먼저 원본을 최대
512 MiB 범위에서 순차 읽어 SHA-256을 계산하고, 바이트가 같은 전용 임시 Snapshot을
만든다. 복사 전후 원본의 파일 식별자·크기·수정 시각을 비교하고, 검증 뒤 Snapshot의
크기와 SHA-256을 다시 확인한다. 원본이나 Snapshot이 중간에 바뀌면 결과를 만들지 않는다.
Snapshot은 검증 종료 뒤 삭제한다.

기본 오프라인 Adapter는 `WinVerifyTrust`의 Generic Verify V2 정책을 다음 Flag로
호출한다.

- UI 없음
- `WTD_REVOKE_NONE`
- `WTD_REVOCATION_CHECK_NONE`
- `WTD_CACHE_ONLY_URL_RETRIEVAL`
- `WTD_DISABLE_MD2_MD4`

따라서 새 인증서·CRL·OCSP를 외부에서 받지 않는다. 현재 Windows 사용자·Local Machine
인증서 저장소와 Generic Verify V2의 기본 시간·내장 Timestamp 정책을 사용한다.
이 정책의 Canonical JSON SHA-256을 모든 결과에 기록한다.

`현재 Authenticode Revocation 확인`과 별도 `OCSP/CRL 네트워크 승인`을 모두 선택한
온라인 Policy는 `WTD_REVOKE_WHOLECHAIN`과
`WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`를 사용하고
`WTD_CACHE_ONLY_URL_RETRIEVAL`을 설정하지 않는다. 따라서 Windows가 서명자 Chain의
루트 이외 인증서에 대해 인증서에 지정된 URL에서 Revocation 자료를 받을 수 있다.
TWILIGHT는 Windows가 어느 URL에 실제 접속했는지나 OCSP/CRL 응답 원문을 수집하지
않는다. 유효한 캐시가 재사용될 수도 있으므로 `trusted-current`는 Windows가 이
Revocation Policy를 적용해 신뢰를 승인했다는 뜻이며 매 실행의 외부 서버 접속을
증명하지 않는다. Trust Store 승인과 Network 승인은 둘 다 일회성이며 저장하지 않는다.

`WinVerifyTrust` 호출 뒤 State Handle을 닫기 전에
`WTHelperProvDataFromStateData`와 `WTHelperGetProvSignerFromChain`으로 Windows가
선택한 Primary Signer를 조회한다. Leaf `CERT_CONTEXT`의 DER은 1 MiB 상한 안에서만
메모리로 복사해 SHA-256을 계산하고, `CertGetNameStringW` X.500 형식 Subject는
2,048자까지 읽는다. Evidence에는 DER 바이트 수·SHA-256·Subject만 기록하고
Certificate·Chain 원문과 Private Key는 보존하지 않는다. Certificate Chain은 최대
32개, Timestamp Countersigner는 최대 16개만 허용한다.

Timestamp는 Provider가 `SGNR_TYPE_TIMESTAMP`로 돌려준 Countersigner만 “present”로
인정한다. 첫 Timestamp Countersigner Chain의 bounded Leaf DER SHA-256·크기·X.500
Subject를 Primary Signer와 같은 경계에서 복사하고 Payload는 폐기한다. Boolean·Signer
수·Authority Identity가 불완전하거나 불일치하면 현재 Windows Adapter 결과를 만들지
않는다.

`WINTRUST_SIGNATURE_SETTINGS`의 `WSS_GET_SECONDARY_SIG_COUNT`로 Secondary 수를
얻고, `WSS_VERIFY_SPECIFIC`과 `dwVerifiedSigIndex`로 Primary 0번 및 최대 16개
Secondary 인덱스를 각각 별도 State에서 검증한다. Evidence의 `signature_inventory`는
총수·Secondary 수·각 Status와 Signer/Timestamp Identity를 기록한다. Inventory 열거가
지원되지 않는 Custom Adapter는 `supported=false`로 명시하며 Package Release Gate를
통과할 수 없다.

Embedded 경로가 `TRUST_E_NOSIGNATURE`, `TRUST_E_SUBJECT_FORM_UNKNOWN` 또는
`TRUST_E_PROVIDER_UNKNOWN`일 때만 Catalog Fallback을 수행한다. Windows Catalog
Admin Context에서 SHA-256, 이어서 SHA-1 Member Hash를 계산하고 최대 16개 로컬 Match를
각각 `WINTRUST_CATALOG_INFO`로 선택된 오프라인 또는 온라인 Generic Verify V2 정책에 전달한다. Catalog
경로와 Payload는 Evidence에 남기지 않으며 Hash Algorithm과 lowercase Member Tag만
남긴다. Embedded 서명이 존재하지만 invalid/untrusted인 경우 Catalog로 결과를
구제하지 않는다.

## 상태 의미

| 상태 | 의미 |
|---|---|
| `trusted-current` | Windows가 루트 제외 전체 Chain Revocation 확인을 적용해 서명과 Chain을 승인함 |
| `trusted-offline` | 현재 로컬 Windows 정책이 내장 서명과 Chain을 승인함 |
| `unsigned` | 지원되는 내장 Authenticode 서명을 찾지 못함 |
| `invalid-signature` | 서명 Digest와 파일 바이트가 일치하지 않음 |
| `untrusted` | 로컬 정책이 인증서 Chain·Usage·Validity 등을 승인하지 않음 |
| `revocation-unknown` | 오프라인 상태로 폐기 정보를 결정할 수 없음 |
| `unavailable` | Windows WinVerifyTrust Adapter를 사용할 수 없음 |
| `error` | 분류되지 않은 Trust Provider 오류 |

`trusted-offline`과 `trusted-current`은 다음을 뜻하지 않는다.

- `trusted-offline`의 인증서가 현재 폐기되지 않았다.
- `trusted-current`가 반드시 외부 OCSP/CRL 서버와 새로 통신했다.
- 서명자가 실제 개발자·조직과 동일하다.
- Timestamp Authority가 현재 정상 운영 중이거나 폐기되지 않았다.
- 열거된 추가·Nested Signature가 승인된 게시자다.
- 파일이 안전하거나 악성이 아니다.
- 16개 상한을 넘는 Catalog 후보까지 모두 확인됐다. 17번째 Match는 fail-closed된다.

schema `1.6` Adapter 계약은 `embedded`·`catalog`·`none`·`unknown` Signature Source와
Catalog Lookup·Match·Hash Algorithm·Member Tag를 명시하고,
Primary/Timestamp Leaf Certificate SHA-256·DER 바이트
수·Signer Subject와 전체 Signature Inventory를 함께 전달한다. 각 Identity는 완전하거나
모두 `null`이어야 하며 Timestamp Boolean·개수·Identity도 일치해야 한다.
`1.0/1.1/1.2/1.3/1.4/1.5` 문서는 읽기 호환한다. Windows가 Signer State를 제공하지 않거나 구조·상한이
맞지 않으면 게시자 Pin 일치를 추정하지 않고 fail-closed된다.

## CLI

분석 결과·이력·HTML/JSON 보고서에 검증을 포함한다.

```powershell
twilight analyze .\sample.exe `
  --verify-authenticode-offline `
  --approve-authenticode-trust `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\sample-authenticode.json
```

독립 Evidence 문서를 생성할 수도 있다.

```powershell
twilight authenticode verify .\sample.exe `
  --approve-offline-trust `
  --json-report .\workspaces\exports\authenticode-verification.json `
  --json
```

현재 Revocation 확인은 Trust Store와 Network를 따로 승인한다.

```powershell
twilight authenticode verify .\sample.exe `
  --approve-offline-trust `
  --check-revocation-online `
  --approve-revocation-network `
  --json-report .\workspaces\exports\authenticode-current.json `
  --json
```

독립 명령은 `trusted-offline` 또는 `trusted-current`일 때 종료 코드 `0`을 반환한다. 서명 없음, 불신,
불일치, Adapter 미사용은 결과 JSON을 보존한 뒤 종료 코드 `2`다. 기존 출력 경로는 같은
현재 버전의 `twilight-authenticode-verification` 문서일 때만 원자 교체하며 다른 JSON,
Symbolic link, 비정상적으로 큰 파일은 덮어쓰지 않는다.

## GUI와 저장 경계

GUI에서 `Authenticode 신뢰 검증`과
`Windows 로컬 Trust Store 조회 승인`을 선택한다. 필요할 때만 `현재 Authenticode
Revocation 확인`과 별도 `OCSP/CRL 네트워크 승인`을 추가한다. 정책을 적용하거나 실행이
끝나면 승인 Check는 다시 해제된다. `PE Provenance → Authenticode Trust` 25열 표는 상태,
Trusted, Signature, Chain, Revocation, Signature Source, Catalog Lookup·Algorithm·
Member Tag, 후보 수·선택 Index·Inventory 완전성, Adapter, Status Code, Policy SHA-256,
Leaf Certificate SHA-256·바이트 수·Subject, Timestamp Authority와 전체/Secondary
Signature 수를 표시한다.

Evidence 문서 `twilight-authenticode-verification` schema `1.6`은 분석 결과와 이력,
사건 Snapshot, HTML/JSON 보고서에 보존된다. 임시 Snapshot, 원본 절대 경로, 인증서
Payload, Chain 원문, 실행 승인 재사용 값은 독립 문서에 보존하지 않는다.
schema `1.0/1.1/1.2/1.3/1.4/1.5`는 읽기 호환되며 `1.0`에는 `signer` 객체가 없다.

## Windows CI Fixture

`scripts/test_windows_authenticode_identity.ps1`은 Windows CI에서만 임시
Code Signing Certificate를 `CurrentUser\My`에 만든다. Root Store는 바꾸지 않고
Native DLL 또는 패키지 CLI의 전용 복사본만 서명하므로 Trust 결과는 의도적으로
`untrusted`다. 그 상태에서도 TWILIGHT 결과의 DER SHA-256·크기·Subject와
“Timestamp 없음/0개”를 Certificate와 대조하며, `finally`에서 My Certificate와
임시 파일을 제거한다. 이 Fixture는 Production Publisher·신뢰 Chain·외부 TSA를
모의하지 않고 Windows FFI 구조와 추출 경로만 검증한다.

`scripts/test_windows_authenticode_catalog.ps1`은 Windows Runner에서 PowerShell이
`SignatureType=Catalog`, `Status=Valid`로 분류한 bounded System32 후보 하나를 골라
TWILIGHT의 Catalog Source·Member Tag·Candidate Inventory·offline boundary를 실제 API
경로로 검증한다.
Catalog Store를 수정하지 않고 후보 파일이나 Catalog를 복사·보존하지 않는다.
