import io
import json
import socket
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
from twilight.web.graphql import (
    GraphqlAnalysisError,
    analyze_graphql,
)


SECRETS = (
    "graphql-import-secret-5901",
    "graphql-description-secret-5902",
    "graphql-directive-secret-5903",
    "graphql-variable-default-secret-5904",
    "graphql-schema-default-secret-5905",
    "graphql-literal-secret-5906",
)


def mixed_graphql_document() -> str:
    return '''
# import "./graphql-import-secret-5901.graphql"
"""graphql-description-secret-5902"""
directive @auth(
  role: String = "graphql-directive-secret-5903"
) repeatable on FIELD_DEFINITION | OBJECT

schema {
  query: RootQuery
  mutation: RootMutation
  subscription: RootSubscription
}

type RootQuery @auth(role: "graphql-directive-secret-5903") {
  viewer(token: String): User
}

type RootMutation {
  login(
    password: String!
    api_key: String = "graphql-schema-default-secret-5905"
  ): String
}

type RootSubscription {
  events: User
}

type User {
  id: ID!
  password: String @deprecated(reason: "graphql-description-secret-5902")
}

input LoginInput {
  password: String!
  apiKey: String = "graphql-schema-default-secret-5905"
}

scalar DateTime
enum Role {
  ADMIN
  USER
}
union SearchResult = User | RootQuery

query GetViewer(
  $token: String = "graphql-variable-default-secret-5904"
) @client(name: "graphql-directive-secret-5903") {
  viewer(token: $token) {
    password
  }
  __schema {
    queryType {
      name
    }
  }
}

mutation Login($password: String!) {
  login(
    password: "graphql-literal-secret-5906"
    api_key: 5906
    payload: {secret: "graphql-literal-secret-5906"}
  )
}

subscription Listen {
  events {
    id
  }
}

{
  viewer {
    id
  }
}

fragment UserFields on User {
  id
}
'''.strip()


class GraphqlAnalysisTests(unittest.TestCase):
    def _write(self, directory: str, *, suffix: str = ".graphql") -> Path:
        path = Path(directory) / f"contract{suffix}"
        path.write_text(mixed_graphql_document(), encoding="utf-8")
        return path

    def test_mixed_contract_is_offline_bounded_and_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            original = path.read_bytes()
            with (
                patch.object(
                    socket,
                    "create_connection",
                    side_effect=AssertionError("network access is forbidden"),
                ),
                patch.object(
                    Path,
                    "read_text",
                    side_effect=AssertionError(
                        "external file references must not be opened"
                    ),
                ),
            ):
                result = analyze_graphql(path)
            self.assertEqual(path.read_bytes(), original)

        self.assertEqual(result.source_kind, "mixed")
        self.assertEqual(result.operation_count, 4)
        self.assertEqual(result.source_operation_count, 4)
        self.assertEqual(result.fragment_count, 1)
        self.assertEqual(result.root_types["query"], "RootQuery")
        self.assertEqual(result.root_types["mutation"], "RootMutation")
        self.assertEqual(result.root_types["subscription"], "RootSubscription")
        self.assertEqual(result.references["external_import_comments"], 1)
        self.assertEqual(result.references["external_imports_loaded"], 0)
        self.assertFalse(result.redaction["values_retained"])

        operations = {item.name or "(anonymous)": item for item in result.operations}
        self.assertEqual(operations["GetViewer"].kind, "query")
        self.assertEqual(operations["GetViewer"].top_level_fields, ("viewer", "__schema"))
        self.assertEqual(operations["GetViewer"].introspection_fields, ("__schema",))
        self.assertTrue(operations["GetViewer"].variables[0].has_default)
        self.assertEqual(operations["Login"].sensitive_literal_argument_count, 3)
        self.assertEqual(operations["Listen"].kind, "subscription")
        self.assertTrue(operations["(anonymous)"].anonymous)

        fields = {item.coordinate: item for item in result.fields}
        self.assertEqual(fields["RootQuery.viewer"].root_operation, "query")
        self.assertEqual(fields["RootMutation.login"].root_operation, "mutation")
        self.assertEqual(
            fields["RootSubscription.events"].root_operation,
            "subscription",
        )
        self.assertEqual(
            fields["RootQuery.viewer"].authentication_directives,
            ("auth",),
        )
        self.assertTrue(fields["User.password"].deprecated)
        self.assertTrue(fields["LoginInput.apiKey"].has_default)

        candidate_ids = {item.id for item in result.review_candidates}
        self.assertTrue(
            {
                "graphql.anonymous_operation",
                "graphql.mutation_operation",
                "graphql.subscription_operation",
                "graphql.introspection_operation",
                "graphql.sensitive_literal_argument",
                "graphql.variable_default",
                "graphql.mutation_without_auth_directive",
                "graphql.subscription_without_auth_directive",
                "graphql.sensitive_schema_surface",
            }.issubset(candidate_ids)
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)

    def test_schema_only_and_operation_only_documents_are_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            schema = Path(directory) / "schema.graphqls"
            schema.write_text(
                "type Query { status: String }\n",
                encoding="utf-8",
            )
            operation = Path(directory) / "operation.gql"
            operation.write_text(
                "query Status { status }\n",
                encoding="utf-8",
            )
            schema_result = analyze_graphql(schema)
            operation_result = analyze_graphql(operation)
        self.assertEqual(schema_result.source_kind, "schema")
        self.assertEqual(schema_result.counts["root_query_fields"], 1)
        self.assertEqual(operation_result.source_kind, "operations")
        self.assertEqual(operation_result.operation_count, 1)
        self.assertEqual(operation_result.type_count, 0)

    def test_explicit_schema_does_not_infer_undeclared_default_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "explicit.graphql"
            path.write_text(
                """
                schema { query: RootQuery }
                type RootQuery { status: String }
                type Mutation { deleteEverything: Boolean }
                """,
                encoding="utf-8",
            )
            result = analyze_graphql(path)
        fields = {item.coordinate: item for item in result.fields}
        self.assertEqual(result.root_types, {"query": "RootQuery"})
        self.assertEqual(fields["RootQuery.status"].root_operation, "query")
        self.assertEqual(fields["Mutation.deleteEverything"].root_operation, "")

    def test_classifier_triage_and_restore_preserve_graphql_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, suffix=".txt")
            classification = classify_file(path)
            result = analyze_file(path)
        self.assertEqual(classification.family, "web-artifact")
        self.assertEqual(classification.kind, "graphql")
        self.assertEqual(result.classification.kind, "graphql")
        self.assertEqual(result.graphql_analysis["operation_count"], 4)
        self.assertTrue(
            any(
                item.id == "graphql.sensitive_literal_argument"
                for item in result.findings
            )
        )
        self.assertEqual(
            result.recommendations[0].plugin_id,
            "graphql-contract-review",
        )
        serialized = json.dumps(result.to_dict(), ensure_ascii=False)
        for secret in SECRETS:
            self.assertNotIn(secret, serialized)
        restored = restore_analysis_output(result.to_dict())
        self.assertEqual(restored.graphql_analysis["operation_count"], 4)

    def test_cli_history_and_reports_preserve_only_redacted_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            result = analyze_file(path)
            report = render_investigation_report(result)
            portable = build_investigation_document(result)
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
        self.assertIn("오프라인 GraphQL 계약 분석", report)
        self.assertIn("Operation Surface", report)
        self.assertEqual(portable["scope"]["graphql_type_count"], 8)
        self.assertEqual(portable["scope"]["graphql_operation_count"], 4)
        self.assertEqual(
            portable["scope"]["graphql_review_candidate_count"],
            len(result.graphql_analysis["review_candidates"]),
        )
        document = json.loads(stdout.getvalue())
        self.assertEqual(document["classification"]["kind"], "graphql")
        self.assertEqual(document["graphql_analysis"]["operation_count"], 4)
        for secret in SECRETS:
            self.assertNotIn(secret, report)
            self.assertNotIn(secret, json.dumps(portable, ensure_ascii=False))
            self.assertNotIn(secret, stdout.getvalue())
            self.assertTrue(all(secret not in item for item in history))

    def test_limits_and_malformed_documents_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory)
            limited = analyze_graphql(path, max_operations=1, max_types=2, max_fields=2)
            malformed = Path(directory) / "malformed.graphql"
            malformed.write_text("query Broken { viewer(", encoding="utf-8")
            with self.assertRaises(GraphqlAnalysisError):
                analyze_graphql(malformed)
        self.assertEqual(limited.operation_count, 1)
        self.assertEqual(limited.source_operation_count, 4)
        self.assertTrue(limited.truncated)
        with self.assertRaises(ValueError):
            analyze_graphql(path, max_operations=0)
        with self.assertRaises(ValueError):
            analyze_graphql(path, max_types=0)
        with self.assertRaises(ValueError):
            analyze_graphql(path, max_fields=0)

    def test_deep_values_and_oversized_sources_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            deep = Path(directory) / "deep.graphql"
            deep.write_text(
                "query Deep { field(value: "
                + "[" * 130
                + "null"
                + "]" * 130
                + ") }",
                encoding="utf-8",
            )
            with self.assertRaises(GraphqlAnalysisError):
                analyze_graphql(deep)

            large = Path(directory) / "large.graphql"
            large.write_text("type Query { status: String }", encoding="utf-8")
            with (
                patch("twilight.web.graphql.MAX_GRAPHQL_BYTES", 8),
                self.assertRaises(GraphqlAnalysisError),
            ):
                analyze_graphql(large)

    def test_windows_package_workflow_embeds_valid_graphql_here_string(self):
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
        start = smoke_script.index('$GraphqlDocument = @"')
        end = smoke_script.index("[System.IO.File]::WriteAllText", start)
        here_string = smoke_script[start:end].splitlines()
        self.assertTrue(here_string[1].startswith("# import"))
        self.assertIn(
            'mutation Login(`$password: String = "$GraphqlSecret") {',
            here_string,
        )
        self.assertEqual(here_string[-1], '"@')
        packaged_secret = "package-graphql-secret-5921"
        packaged_source = (
            "\n".join(here_string[1:-1])
            .replace("$GraphqlSecret", packaged_secret)
            .replace("`$password", "$password")
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package-smoke-contract.graphql"
            path.write_text(packaged_source, encoding="utf-8")
            result = analyze_graphql(path)
        self.assertEqual(result.operation_count, 1)
        self.assertEqual(result.references["external_import_comments"], 1)
        self.assertEqual(result.counts["sensitive_literal_arguments"], 1)
        self.assertNotIn(
            packaged_secret,
            json.dumps(result.to_dict(), ensure_ascii=False),
        )


if __name__ == "__main__":
    unittest.main()
