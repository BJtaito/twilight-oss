import json
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from twilight.classifier import classify_file
from twilight.cli import main
from twilight.network_report import (
    build_investigation_document,
    render_investigation_report,
)
from twilight.serialization import restore_analysis_output
from twilight.triage import analyze_file
from twilight.web.openapi import OpenApiAnalysisError, analyze_openapi


SECRETS = (
    "server-query-secret-4101",
    "server-userinfo-secret-4102",
    "parameter-default-secret-4103",
    "request-example-secret-4104",
    "response-example-secret-4105",
    "schema-example-secret-4106",
    "enum-secret-4107",
    "external-ref-secret-4108",
    "description-secret-4109",
)


def openapi_document() -> dict:
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Test API",
            "version": "1",
            "description": "description-secret-4109",
        },
        "servers": [
            {
                "url": (
                    "http://server-userinfo-secret-4102:password@"
                    "api.example.test/v1?token=server-query-secret-4101#fragment"
                )
            }
        ],
        "security": [{"bearerAuth": []}],
        "paths": {
            "/admin/{id}": {
                "delete": {
                    "operationId": "duplicateOperation",
                    "security": [{"queryKey": []}],
                    "parameters": [
                        {
                            "name": "id",
                            "in": "path",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    ],
                    "responses": {
                        "500": {
                            "description": "response-example-secret-4105",
                            "content": {
                                "application/json": {
                                    "example": "response-example-secret-4105"
                                }
                            },
                        }
                    },
                }
            },
            "/missing/{item}": {
                "get": {
                    "operationId": "missingParameter",
                    "parameters": [
                        {
                            "$ref": (
                                "https://contracts.example.test/"
                                "external-ref-secret-4108.yaml#/Parameter"
                            )
                        }
                    ],
                    "responses": {},
                }
            },
            "/pets/{petId}": {
                "parameters": [
                    {"$ref": "#/components/parameters/PetId"}
                ],
                "get": {
                    "operationId": "duplicateOperation",
                    "tags": ["pets"],
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "$ref": "#/components/schemas/Pet"
                                    }
                                }
                            },
                        }
                    },
                },
                "post": {
                    "operationId": "createPet",
                    "security": [],
                    "parameters": [
                        {
                            "name": "apiKey",
                            "in": "query",
                            "required": False,
                            "schema": {
                                "type": "string",
                                "default": "parameter-default-secret-4103",
                            },
                        }
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "example": {
                                    "password": "request-example-secret-4104"
                                }
                            }
                        }
                    },
                    "responses": {
                        "201": {
                            "description": "created",
                            "content": {"application/json": {}},
                        }
                    },
                },
            },
        },
        "components": {
            "parameters": {
                "PetId": {
                    "name": "petId",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string", "format": "uuid"},
                }
            },
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "schema-example-secret-4106",
                },
                "queryKey": {
                    "type": "apiKey",
                    "in": "query",
                    "name": "api_key",
                },
            },
            "schemas": {
                "Pet": {
                    "type": "object",
                    "example": "schema-example-secret-4106",
                    "properties": {
                        "state": {
                            "type": "string",
                            "enum": ["enum-secret-4107"],
                        }
                    },
                }
            },
        },
    }


SWAGGER_YAML = """\
swagger: '2.0'
info:
  title: Pet API
  version: '1'
host: api.example.test
basePath: /v2
schemes: [https]
consumes: [application/json]
produces: [application/json]
securityDefinitions:
  basicAuth:
    type: basic
  queryKey:
    type: apiKey
    in: query
    name: api_key
security:
  - basicAuth: []
paths:
  /pets/{petId}:
    parameters:
      - name: petId
        in: path
        required: true
        type: string
    post:
      operationId: updatePet
      parameters:
        - name: body
          in: body
          required: true
          schema:
            type: object
            example: request-example-secret-4104
      responses:
        '200':
          description: ok
"""


class OpenApiAnalysisTests(unittest.TestCase):
    def _write_json(self, root: str, name: str = "api.json") -> Path:
        path = Path(root) / name
        path.write_text(json.dumps(openapi_document()), encoding="utf-8")
        return path

    def test_json_contract_is_offline_redacted_and_builds_operation_surface(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_json(directory)
            before = path.read_bytes()
            with patch(
                "socket.create_connection",
                side_effect=AssertionError("OpenAPI analysis attempted networking"),
            ), patch(
                "pathlib.Path.read_text",
                side_effect=AssertionError("OpenAPI analysis followed a file reference"),
            ):
                result = analyze_openapi(path)
            self.assertEqual(path.read_bytes(), before)

        self.assertEqual(result.specification, "openapi")
        self.assertEqual(result.specification_version, "3.1.0")
        self.assertEqual(result.operation_count, 4)
        self.assertEqual(result.references["external"], 1)
        self.assertIn(
            "http://api.example.test/v1?token=<redacted>",
            result.servers,
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
        self.assertNotIn("#fragment", serialized)
        self.assertFalse(result.redaction["external_references_loaded"])

        operations = {
            (item.path, item.method): item for item in result.operations
        }
        get_pet = operations[("/pets/{petId}", "GET")]
        self.assertEqual(get_pet.security_state, "required")
        self.assertEqual(get_pet.security_schemes, ("bearerAuth",))
        self.assertEqual(get_pet.parameters[0].name, "petId")
        self.assertTrue(get_pet.parameters[0].required)
        self.assertEqual(get_pet.response_codes, ("200",))
        create_pet = operations[("/pets/{petId}", "POST")]
        self.assertEqual(create_pet.security_state, "public")
        self.assertEqual(create_pet.request_content_types, ("application/json",))
        self.assertTrue(
            any(parameter.sensitive_name for parameter in create_pet.parameters)
        )

        candidate_ids = {item.id for item in result.review_candidates}
        self.assertIn("openapi.cleartext_secured_server", candidate_ids)
        self.assertIn("openapi.write_without_security", candidate_ids)
        self.assertIn("openapi.query_api_key", candidate_ids)
        self.assertIn("openapi.sensitive_url_parameter", candidate_ids)
        self.assertIn("openapi.missing_path_parameter", candidate_ids)
        self.assertIn("openapi.optional_path_parameter", candidate_ids)
        self.assertIn("openapi.duplicate_operation_id", candidate_ids)
        self.assertIn("openapi.missing_responses", candidate_ids)
        self.assertIn("openapi.missing_success_response", candidate_ids)
        self.assertIn("openapi.external_references_unresolved", candidate_ids)

    def test_swagger_yaml_uses_global_media_and_security_contracts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "swagger.yaml"
            path.write_text(SWAGGER_YAML, encoding="utf-8")
            result = analyze_openapi(path)
        self.assertEqual(result.source_format, "yaml")
        self.assertEqual(result.specification, "swagger")
        self.assertEqual(result.servers, ("https://api.example.test/v2",))
        operation = result.operations[0]
        self.assertEqual(operation.security_state, "required")
        self.assertEqual(operation.security_schemes, ("basicAuth",))
        self.assertEqual(operation.request_content_types, ("application/json",))
        self.assertEqual(operation.response_content_types, ("application/json",))

    def test_yaml_alias_and_unsupported_contract_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "alias.yaml"
            alias.write_text(
                "openapi: 3.0.0\nshared: &x {type: string}\ncopy: *x\npaths: {}\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(OpenApiAnalysisError, "Alias"):
                analyze_openapi(alias)
            unsupported = Path(directory) / "old.json"
            unsupported.write_text(
                json.dumps({"openapi": "2.0.0", "paths": {}}),
                encoding="utf-8",
            )
            with self.assertRaises(OpenApiAnalysisError):
                analyze_openapi(unsupported)

    def test_operation_limit_and_invalid_limit_are_explicit(self):
        document = openapi_document()
        document["paths"] = {
            f"/items/{index}": {
                "get": {"responses": {"200": {"description": "ok"}}}
            }
            for index in range(3)
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bounded.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            result = analyze_openapi(path, max_operations=2)
        self.assertTrue(result.truncated)
        self.assertEqual(result.source_operation_count, 3)
        self.assertEqual(result.operation_count, 2)
        with self.assertRaises(ValueError):
            analyze_openapi("missing", max_operations=0)

    def test_optional_and_undefined_security_are_not_reported_as_required(self):
        document = {
            "openapi": "3.0.3",
            "info": {"title": "x", "version": "1"},
            "components": {
                "securitySchemes": {
                    "bearerAuth": {"type": "http", "scheme": "bearer"}
                }
            },
            "paths": {
                "/optional": {
                    "get": {
                        "security": [{}, {"bearerAuth": []}],
                        "responses": {"200": {"description": "ok"}},
                    }
                },
                "/undefined": {
                    "get": {
                        "security": [{"missingAuth": []}],
                        "responses": {"200": {"description": "ok"}},
                    }
                },
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            result = analyze_openapi(path)
        operations = {item.path: item for item in result.operations}
        self.assertEqual(operations["/optional"].security_state, "optional")
        self.assertEqual(operations["/undefined"].security_state, "required")
        self.assertTrue(
            any(
                item.id == "openapi.undefined_security_scheme"
                for item in result.review_candidates
            )
        )

    def test_classifier_quick_triage_and_restore_preserve_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_json(directory)
            classification = classify_file(path)
            result = analyze_file(path)
        self.assertEqual(classification.family, "web-artifact")
        self.assertEqual(classification.kind, "openapi")
        self.assertEqual(result.openapi_analysis["operation_count"], 4)
        self.assertTrue(
            any(item.id == "openapi.write_without_security" for item in result.findings)
        )
        self.assertEqual(result.recommendations[0].plugin_id, "contract-har-compare")
        report = render_investigation_report(result)
        self.assertIn("오프라인 API 계약 분석", report)
        self.assertIn("Operation Surface", report)
        portable = build_investigation_document(result)
        self.assertEqual(portable["scope"]["openapi_operation_count"], 4)
        serialized = json.dumps(portable, ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
            self.assertNotIn(secret, report)
        restored = restore_analysis_output(result.to_dict())
        self.assertEqual(restored.openapi_analysis["operation_count"], 4)

    def test_yaml_classifier_detects_openapi_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "api.yml"
            path.write_text(
                "openapi: 3.0.3\ninfo: {title: x, version: '1'}\npaths: {}\n",
                encoding="utf-8",
            )
            classification = classify_file(path)
        self.assertEqual(classification.kind, "openapi")

    def test_windows_package_workflow_embeds_valid_openapi_here_string(self):
        workflow_path = (
            Path(__file__).resolve().parents[1]
            / ".github"
            / "workflows"
            / "windows-package.yml"
        )
        if not workflow_path.is_file():
            self.skipTest("private release workflow is excluded from the public export")
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        smoke_script = next(
            step["run"]
            for step in workflow["jobs"]["build"]["steps"]
            if step.get("name", "").startswith("Smoke-test package")
        )
        start = smoke_script.index('$ApiDocument = @"')
        end = smoke_script.index("[System.IO.File]::WriteAllText", start)
        here_string = smoke_script[start:end].splitlines()
        self.assertIn("openapi: 3.0.3", here_string)
        self.assertIn(
            '      `$ref: "https://contracts.example.test/'
            '$ApiSecret.yaml#/Schema"',
            here_string,
        )
        self.assertEqual(here_string[-1], '"@')

    def test_cli_and_history_preserve_only_redacted_contract_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write_json(directory)
            workspace = Path(directory) / "workspace"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(
                    [
                        "analyze",
                        str(path),
                        "--json",
                        "--workspace",
                        str(workspace),
                    ]
                )
            history = [
                item.read_text(encoding="utf-8")
                for item in (workspace / "history").glob("*.json")
            ]
        self.assertEqual(code, 0, stderr.getvalue())
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["classification"]["kind"], "openapi")
        self.assertEqual(document["openapi_analysis"]["operation_count"], 4)
        for secret in SECRETS:
            self.assertNotIn(secret, stdout.getvalue())
            self.assertTrue(all(secret not in item for item in history))


if __name__ == "__main__":
    unittest.main()
