# Offline OpenAPI Contract Analysis

TWILIGHT `0.1.0a58` analyzes OpenAPI 3.x and Swagger 2.0 JSON/YAML as local
contract artifacts. It does not connect to a declared Server and does not load
an external `$ref` from either the network or the local filesystem.

## Scope

- Read at most 16 MiB and analyze at most 5,000 Operations by default.
- Support JSON and bounded YAML. YAML Aliases are rejected.
- Preserve source byte size and SHA-256.
- Extract Methods, redacted Paths, Operation IDs, Tags, deprecation state,
  Parameters, Request content types, Response status/content types, Servers,
  Security Schemes, and effective per-Operation Security requirements.
- Apply Path Item parameters and local component parameter `$ref` values.
- Distinguish required, optional, explicitly public, and unspecified Security.
- Count local and external references while leaving external content untouched.

Swagger 2.0 global `schemes`, `host`, `basePath`, `consumes`, `produces`,
`securityDefinitions`, and `security` are normalized into the same result
shape used for OpenAPI 3.x.

## Value-retention boundary

The result excludes:

- `example` and `examples`;
- `default`;
- Enum values;
- Descriptions;
- Vendor extensions;
- OAuth/OpenID endpoint values;
- external `$ref` target strings;
- Server URL userinfo, fragments, and Query values.

Query names in Server URLs remain visible with `<redacted>` values. Long
token-shaped literal Path segments become `<redacted-segment>`. Parameter and
Security Scheme names remain visible because they define the API contract.
The source file is never modified.

## Review candidates

The analyzer creates evidence-led candidates for:

- authenticated Operations with an explicit `http://` Server;
- POST, PUT, PATCH, or DELETE without a required Security contract;
- API keys declared in Query;
- sensitive Query or Cookie Parameter names;
- missing or non-required Path Template parameters;
- duplicate `operationId` values;
- absent Response contracts or no explicit 2xx response;
- references to undefined Security Schemes;
- Operations whose authentication is public, optional, or unspecified;
- external references that remain intentionally unresolved.

These candidates describe contract structure. They do not prove that an API is
vulnerable: a Gateway or Middleware can enforce controls omitted from the
contract, and an intentionally public Operation can be correct.

## Use

```powershell
twilight analyze .\openapi.yaml --workspace .\workspaces

twilight analyze .\openapi.json `
  --json-report .\workspaces\exports\openapi-contract.json `
  --html-report .\workspaces\reports\openapi-contract.html
```

No Network approval is required. In the desktop application, open
`Web → API Contract` to inspect Operations, Security Schemes, and Review
Candidates separately.
