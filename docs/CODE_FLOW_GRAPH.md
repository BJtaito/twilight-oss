# 함수별 Interactive Code Flow Graph

TWILIGHT `0.2.0b15`은 기존 함수별 CFG에 같은 분석의 정적 XREF Index를 제한적으로 결합하고,
그래프·표·CTF Workspace가 한 주소 선택을 공유하게 한다. Block 한 번 클릭은 상세와 유입·
유출 XREF를 표시하고, Block 더블클릭 또는 XREF Source/Target 버튼은 함수·의사코드·
Assembly·XREF가 동기화된 CTF Workspace로 이동한다. 반대 방향의 문자열·Assembly·Review
Queue 탐색도 해당 함수와 Instruction을 포함한 CFG Block을 선택한다.

`b9`의 Export/문자열 XREF 메타데이터도 같은 제한 View에 전달된다. 문자열 내부 주소는
원래 Symbol 주소와 `+offset`, Encoding을 표시하고 forwarded Export는 Forwarder를
표시한다. 그래프는 겹치는 문자열 범위나 정렬되지 않은 UTF-16LE 내부 주소를 새 XREF로
추측하지 않는다.

TWILIGHT `0.1.0a66`은 전체 디코딩 결과를 한 Graph에 넣는 대신 함수별 CFG 범위를
저장하고 선택한 함수의 연결된 Subgraph만 제한적으로 시각화한다. 대상은 실행하지 않으며
저장된 전체 Control Flow Evidence와 화면용 축약 View를 분리한다.

## 함수 범위 계약

`control_flow.graph_model_version`은 `2.0`이다. 각 Basic Block은
`function_address`를, CFG Edge는 `source_function`, `target_function`과 다음 `scope`를
가진다.

| Scope | 의미 |
|---|---|
| `intra-function` | Source·Target Block이 같은 함수 범위에 있음 |
| `cross-function` | 서로 다른 함수 범위를 잇는 직접 Branch 후보 |
| `unscoped` | 한쪽 이상의 함수 소속을 제한된 정적 근거로 정하지 못함 |

Windows x64 `.pdata`의 `RUNTIME_FUNCTION` Begin·End 범위를 가장 강한 경계로 사용한다.
겹치는 범위가 있으면 더 좁은 범위를 우선한다. `.pdata`가 없는 Entry Point, TLS Callback,
Direct Call Target과 실행 Region 후보는 다음 후보 시작 또는 현재 디코딩 끝까지만
임시 범위로 둔다. 어느 후보도 덮지 않는 연속 디코딩 Block은 실제 함수로 확정하지 않는
Low Confidence `decoded-gap` 범위로 분리한다.

`function_graphs`는 함수별 유효 범위, 경계 근거, Block·Instruction 수, 내부·유입·유출
Edge 수와 Entry Block을 저장한다. `default_function`은 디코딩된 Entry Point 함수를
우선하며 없으면 첫 디코딩 함수를 가리킨다.

이 경계는 PDB 원본 함수, Inlined Function, Tail Call, Jump Table, Exception Handler,
Indirect Branch나 난독화 흐름을 확정하지 않는다. `cross-function`도 호출이나 Tail Call을
확정하는 판정이 아니라 현재 직접 Branch와 후보 범위의 관계다. `decoded-gap`은
`.pdata` 간격의 Block을 이전 함수에 잘못 포함하지 않고 선택 가능하게 보존하기 위한
범위이며 실제 함수 시작을 의미하지 않는다.

## 대규모 화면 View

GUI `Code Flow → Graph`의 선택기는 디코딩된 함수만 표시한다. 선택하면 Graph, Basic
Blocks, CFG Edges와 Call XREF가 같은 함수 범위로 바뀐다. Graph는 선택 함수가 소유한
Block과 내부 Edge만 그리며, CFG Edge 표는 그 함수로 들어오거나 나가는
`cross-function` 경계 Edge도 보존한다. Review Queue Block을 누르면 해당 함수가 자동
선택되고 강조 Block을 화면 축약의 첫 Anchor로 사용한다.

화면 상한:

- Function 표: 앞 20,000개
- 함수 CFG 선택기: 디코딩된 함수 10,000개
- 선택 함수 Graph: Block 600개
- 선택 함수 Graph: Edge 2,000개
- 선택 함수 CFG Edge 표: 내부·경계 Edge 2,000개
- 선택 함수 Call XREF: 5,000개
- 선택 함수 통합 XREF: 5,000개
- Block별 XREF 상세: 64개(사이드 패널은 처음 16개 표시)

Block 상한을 넘으면 강조 Block, 함수 Entry Block, 주소순 나머지 Component를 Anchor로
삼아 무방향 연결 인접 목록을 결정적으로 순회한다. Edge는 양 끝 Block이 화면에 포함된
경우만 그린 뒤 별도 상한을 적용한다. UI와 Graph에는 전체/표시/생략 수를 함께 표시한다.
이 과정은 `analysis.control_flow`의 전체 Block·Edge 배열을 수정하거나 삭제하지 않는다.

Layout은 Edge 전체를 Block 수만큼 반복하지 않는다. 인접 목록을 한 번 만들고 각 Block을
한 번 방문한 뒤 Logical depth를 계산한다. 같은 depth의 Block을 28행 단위 물리 Column으로
나누고 18열 Band로 배치해 단일 행이나 단일 열이 무한히 커지는 것을 제한한다.

## 구버전과 보안 경계

함수 소속 필드가 없는 저장 이력은 `legacy/global decoded scope`로 읽고 같은
Block·Edge 화면 상한을 적용한다. 자동으로 함수 경계를 추측해 원본 JSON을 마이그레이션하지
않는다.

Graph HTML은 자체 SVG·JavaScript만 포함한다. CSP nonce를 사용하고 외부 CDN, Remote URL,
Local File 접근을 허용하지 않으며 모든 JSON의 `<`, `>`, `&`, Unicode line separator를
Script 문맥에서 Escape한다. Qt Page는 64-bit 범위의 `twilight://cfg/address/...` 내부
이동만 허용하고 다른 Scheme을 거부한다. Graph Layout은 정적 조사 편의를 위한 View이며 코드 실행
가능성, 도달 가능성, 취약점 또는 악성 여부를 증명하지 않는다.
