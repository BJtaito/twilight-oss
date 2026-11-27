# TWILIGHT C Native PE Analysis

## 범위

ABI 2의 `tw_pe_analyze_file`은 PE 파일을 실행하거나 Windows Loader에 적재하지 않고 바이트 구조만 읽는다. 모든 Result는 Opaque Pointer로 반환하며 `tw_pe_result_free`로 해제한다.

현재 수집 항목:

- PE32·PE32+ Optional Header 형식
- Machine, COFF Timestamp, Image Characteristics
- Image Base, Entry Point RVA, Image·File Alignment
- Size of Image·Headers, Subsystem
- ASLR, DEP/NX, Control Flow Guard, High Entropy VA 선언
- Section 이름, RVA·Virtual Size, Raw Offset·Size, Characteristics
- Section별 읽기·쓰기·실행 권한과 Shannon Entropy
- 유효한 Certificate Table까지 제외한 Overlay 후보 Offset·Size

## 파서 안전 규칙

- 모든 Offset과 Length는 파일 크기에서 뺄셈 방식으로 범위를 검사해 정수 덧셈 오버플로를 피한다.
- Optional Header는 최대 4 KiB, Section은 최대 512개로 제한한다.
- Section Raw Data가 잘렸더라도 유효 범위만 읽고 구조 경고로 남긴다.
- Section 이름의 비표시 문자는 `.`으로 치환하고 8바이트 뒤에 직접 NUL을 추가한다.
- Entropy는 64 KiB Streaming Buffer로 계산해 Section 전체를 메모리에 적재하지 않는다.
- C에서 할당한 Result와 Section 배열은 C API로만 해제한다.

## 구조 경고

| Flag | 의미 |
|---|---|
| `TW_PE_WARNING_TRUNCATED_SECTION` | Section Raw Data가 파일 끝을 벗어남 |
| `TW_PE_WARNING_ENTRY_POINT_OUTSIDE_SECTIONS` | Entry Point RVA가 어느 Section에도 속하지 않음 |
| `TW_PE_WARNING_OVERLAPPING_RAW_SECTIONS` | 둘 이상의 Section Raw 범위가 겹침 |
| `TW_PE_WARNING_ZERO_SECTIONS` | COFF Header의 Section 수가 0 |
| `TW_PE_WARNING_INVALID_ALIGNMENT` | Section 또는 File Alignment가 0 |
| `TW_PE_WARNING_INVALID_CERTIFICATE_TABLE` | Certificate Table이 파일 범위를 벗어남 |

경고는 파일이 악성이라는 판정이 아니다. 손상, 비표준 Linker, Packer 또는 분석 방해 가능성을 알리는 후속 확인 항목이다.

## 사용자 해석 원칙

- Writable+Executable Section은 Exploit 완화를 약화시킬 수 있지만 Packer·JIT·자체 수정 코드에서도 사용될 수 있다고 함께 설명한다.
- 높은 Section Entropy는 압축·암호화 가능성으로만 표현하고 Packing이나 악성 여부를 확정하지 않는다.
- 보호 플래그 부재는 취약점 자체가 아니라 빌드 시 선언된 완화 기법의 부재로 표현한다.
- Overlay는 별도 추출 가치가 있는 추가 데이터로 표시하되 정상 Installer에서도 흔하다는 한계를 표시한다.

Python Quick Triage 계층은 Import·Export·TLS·`.pdata` 분석에 더해 Resource Tree,
Rich Header, Debug Directory와 WIN_CERTIFICATE 구조 분석을 구현했다. 세부 데이터 경계는
[PE 출처·리소스 구조 분석](PE_METADATA.md)에 정리한다. Certificate Table 구조 분석과
실제 Authenticode 게시자·서명·Trust Chain·Revocation 검증은 서로 다른 단계이며,
후자는 아직 수행하지 않는다.
