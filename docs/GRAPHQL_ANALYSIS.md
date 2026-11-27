# 오프라인 GraphQL 계약 분석

TWILIGHT는 GraphQL SDL과 실행 문서를 Endpoint에 보내지 않고 읽기 전용으로 분석한다.
`.graphql`, `.graphqls`, `.gql` 확장자를 직접 식별하며, 일반 Text 파일도 앞부분에
GraphQL Schema·Operation Marker가 있으면 `web-artifact/graphql`로 분류한다.

## 입력과 한도

- UTF-8 Text만 지원한다.
- 파일 크기 한도는 16 MiB다.
- 기본 보존 한도는 Operation 5,000개, Type 5,000개, Field 25,000개다.
- 호출자가 지정할 수 있는 최대 한도는 Operation·Type 10,000개, Field 50,000개다.
- Token 수는 250,000개, Value·Selection 중첩은 128단계로 제한한다.
- 한도를 넘는 Type·Field·Operation은 결과에 보존하지 않고 `truncated=true`로 표시한다.
- 잘못 닫힌 String·Selection·Value와 지원하지 않는 Definition은 명시적 오류로 처리한다.

## 보존하는 계약 Evidence

SDL에서는 다음 구조를 보존한다.

- 명시적 또는 기본 Query·Mutation·Subscription Root Type
- Object, Interface, Input, Enum, Union, Scalar Type 이름과 Field 수
- Interface 구현·Union Member 이름
- Field 좌표, Return Type, Argument 이름·Type·필수 여부
- Field·Type Directive 이름과 `@deprecated` 존재
- 일반적인 인증 Directive 이름에 대한 휴리스틱 Marker
- 민감 이름의 Field·Argument 존재

실행 문서에서는 다음 구조를 보존한다.

- query, mutation, subscription 종류와 Operation 이름
- 이름 없는 Operation 여부
- Variable 이름·Type·필수 여부와 Default 존재 여부
- Operation Directive 이름
- Top-level Selection Field와 Introspection Field 이름
- Literal Argument 개수와 민감 이름 Literal Argument 개수
- Fragment Definition 수

## 값 비보존 경계

다음 값은 분석 중 구조만 세고 Evidence·이력·GUI·CLI·HTML/JSON 보고서에 복사하지 않는다.

- String·Block String Literal
- 정수·실수 Literal
- Field Argument 값
- Variable Default 값
- Directive Argument 값
- Schema Field·Argument Default 값
- Description 내용

Enum Value와 Boolean·Null 같은 Name Value도 Operation Argument 값으로 사용될 때
결과에 저장하지 않는다. 이름 기반 계약 정보인 Type·Field·Argument·Variable·Directive
이름은 분석 표면을 설명하기 위해 보존한다.

## 외부 참조 경계

GraphQL 표준에는 OpenAPI `$ref`와 같은 외부 참조가 없지만 일부 도구는 `#import` 주석을
사용한다. TWILIGHT는 `#import` Marker 개수만 기록하고 URL이나 상대·절대 파일 경로를
해석하거나 열지 않는다. 원본 주석 내용도 결과에 복사하지 않는다.

## 수동 검토 후보

다음 항목은 조사 우선순위를 위한 후보이며 취약점 판정이 아니다.

- 이름 없는 Operation
- Mutation·Subscription Operation
- `__schema`, `__type` 계열 Introspection Selection
- 민감 이름 Argument에 직접 적힌 Literal 값
- Default가 있는 Operation Variable
- 인식 가능한 인증 Directive가 보이지 않는 Mutation·Subscription Root Field
- Token·Password·Secret·Role·Permission 계열 이름의 Schema Field·Argument

인증 Directive는 `auth`, `authenticated`, `authorize`, `hasRole`, `hasScope`,
`permission`, `requiresAuth` 같은 일반적인 이름만 휴리스틱으로 인식한다. 다른 이름의
Custom Directive, Resolver Code, Gateway·Middleware나 Context 기반 권한은 확인하지
못하므로 “인증 Directive가 보이지 않음”은 인증 부재를 의미하지 않는다.

## 실행과 표시

```powershell
twilight analyze .\schema-and-operations.graphql `
  --workspace .\workspaces `
  --json-report .\workspaces\exports\graphql-contract.json `
  --html-report .\workspaces\reports\graphql-contract.html
```

GUI의 `웹 → GraphQL Contract`는 Operations, Schema Fields, Types, Review Candidates
표를 제공한다. CLI, 분석 이력, Portable Investigation JSON과 독립형 HTML 보고서는
동일한 `graphql_analysis` Evidence를 사용한다.

## 확인하지 못하는 것

- Endpoint의 실제 Introspection 활성화 여부
- Resolver·DataLoader·Gateway·Middleware의 Authorization
- Custom Scalar 의미와 Runtime Coercion
- Fragment를 포함한 전체 Operation Validation·Complexity·Cost
- Persisted Query Allowlist와 Client 배포 상태
- Business Logic, Rate Limit, Subscription 연결 수명과 Event 권한
- Schema와 실제 배포 Server의 일치

따라서 후보가 없다는 사실은 GraphQL API가 안전하다는 의미가 아니다. 승인된 환경에서
실제 Server 설정과 Resolver 권한을 별도로 대조해야 한다.
