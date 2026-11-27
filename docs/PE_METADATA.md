# PE 출처·리소스 구조 분석

TWILIGHT `0.1.0a60`은 PE32·PE32+ 파일의 Resource Tree, Rich Header, Debug
Directory와 Attribute Certificate Table을 대상을 실행하거나 Windows Loader에
적재하지 않고 읽는다. 네트워크, 외부 파일, Trust Store 또는 Certificate URL에
접근하지 않는다.

## 수집 범위

| 영역 | 보존하는 구조 근거 | 보존하지 않는 값 |
|---|---|---|
| Resource | Path, Type, Name, Language ID, RVA, 크기, Code Page, 형식 Marker, SHA-256 | Payload 원문 |
| Rich Header | Offset, XOR Key, Product ID, Build Number, 사용 횟수 | Compiler·Toolchain 출처 확정 |
| Debug Directory | Type, Timestamp, Version, 크기, SHA-256, CodeView 형식, PDB 파일명, GUID, Age | Debug Payload 원문, PDB Directory |
| Certificate Table | File Offset, 길이, Revision, Certificate Type, Payload 크기·SHA-256 | Certificate Payload 원문, 게시자·Chain·서명 검증 결과 |

PDB 파일명은 후속 Symbol 대조를 위해 남기지만 `C:\Users\name\build\sample.pdb` 같은
전체 경로는 `sample.pdb`로 축약한다. Resource 이름은 PE Directory 메타데이터로
보존하며 Resource Data Entry가 가리키는 Payload 값은 보존하지 않는다. COFF·Debug
Timestamp는 파일 안의 미검증 값이므로 실제 Build 시각을 증명하지 않는다.

## 제한과 안전 경계

- 입력 파일은 최대 512 MiB다.
- Resource는 최대 10,000개를 허용하고 기본 5,000개를 보존한다.
- Resource Directory는 최대 20,000 Node·8단계이며 순환 참조를 건너뛴다.
- 단일 Resource Payload Hash는 64 MiB, 전체 Hash 입력은 128 MiB까지다.
- Debug Entry와 WIN_CERTIFICATE는 각각 최대 256개를 허용하고 기본 128개를 보존한다.
- Rich Entry는 최대 1,024개다.
- Offset·RVA·Length는 실제 파일 범위와 Section Raw Range 안에서 확인한다.
- 분석 대상에 쓰지 않고 실행하지 않으며 Payload를 별도 파일로 추출하지 않는다.

PE 메타데이터 분석기가 확인한 Resource·Debug·Certificate Payload 범위는 Quick
Triage 내부에서만 일반 ASCII·UTF-16LE 문자열 추출의 제외 범위로 사용한다. 이 내부
범위는 저장 JSON, 이력, 사건, GUI 또는 보고서에 포함하지 않는다. 따라서 동일한
Payload 원문이나 PDB 전체 경로가 다른 문자열 분석 경로로 다시 노출되지 않는다.

## Resource 형식 Marker

Payload Hash 한도 안에서 시작 바이트만으로 `pe`, `zip`, `cab`, `compound-file`,
`pdf`, `png`, `gif`, `jpeg`, `xml`, `opaque`를 구분한다. Marker는 내장 객체의
형식 후보일 뿐 PE가 이를 사용하거나 실행한다는 사실, 내부 객체가 정상 또는 악성이라는
사실을 증명하지 않는다.

## Rich Header 해석 경계

`Rich` Marker와 XOR Key를 사용해 `DanS` Header와 Entry를 복원한다. Product ID,
Build Number와 사용 횟수는 Build Toolchain을 조사할 단서이지만 Microsoft가 보증한
공개 출처 식별자나 진위 증명이 아니다. Packer, 변조, 비표준 Linker가 값을 만들거나
바꿀 수 있다.

## Certificate와 Authenticode 경계

PE Data Directory의 Security Entry는 RVA가 아니라 File Offset이므로 별도로 범위를
검사한다. 각 `WIN_CERTIFICATE`의 Revision·Type·크기와 Payload SHA-256을 기록하고
상태를 `unsigned`, `present-unverified`, `malformed` 중 하나로 표시한다.

`unsigned_content_sha256`은 PE Checksum Field, Security Directory Entry와 Certificate
Table 바이트를 제외해 같은 본문 구조를 비교하기 위한 SHA-256이다. 이 값은 Windows
Authenticode 규격의 서명 검증 결과나 Publisher Identity가 아니다. 이 **구조 분석 단계**는
PKCS/CMS 내용, Signer Certificate, Digest 일치, Timestamp, Trust Chain, Root Store,
EKU, Revocation·OCSP·CRL을 해석하거나 검증하지 않는다. a65의 선택형
[오프라인 Authenticode Adapter](AUTHENTICODE_VERIFICATION.md)는 별도 일회성 승인 뒤
바이트 동일 Snapshot을 Windows `WinVerifyTrust`로 검사하며, 그 결과도 Certificate
구조 상태와 독립된 Evidence로 보존한다. 따라서 다음은 모두 성립하지 않는다.

- Certificate Table이 있으면 유효하게 서명됐다.
- Certificate SHA-256이 같으면 게시자를 신뢰할 수 있다.
- 구조 경고가 없거나 검토 후보가 없으면 파일이 안전하다.

## 사용자 표면

- GUI `리버싱 → PE Provenance`: Resources, Debug Directory, Rich Header,
  Certificates, Review Candidates
- CLI `twilight analyze sample.exe`: 구조 개수, Certificate 상태와 구조 단계의 Trust
  미검증 경계. 선택형 Adapter는 `--verify-authenticode-offline
  --approve-authenticode-trust`를 함께 지정
- HTML Investigation Report: 같은 구조 표와 한계
- JSON·이력·사건: `analysis.pe_metadata` Schema `1.0`

```powershell
twilight analyze .\sample.exe --workspace .\workspaces `
  --json-report .\workspaces\exports\sample-pe-provenance.json `
  --html-report .\workspaces\reports\sample-pe-provenance.html
```

내장 PE·Archive Resource, Directory가 제거된 PDB 경로, 비-PKCS Certificate Type과
구조 경고는 수동 검토 후보로 올린다. 심각도와 후보는 조사 순서이며 실행 행위, 악성,
변조 또는 서명 우회를 확정하지 않는다.
