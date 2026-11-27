import unittest

from twilight.ctf_model import (
    LocalCtfModelClient,
    LocalModelError,
    LocalModelProfile,
    _NoRedirectHandler,
)


class LocalModelProfileTests(unittest.TestCase):
    def test_only_loopback_endpoints_are_accepted(self):
        self.assertEqual(
            LocalModelProfile.ollama("model").base_url,
            "http://127.0.0.1:11434",
        )
        self.assertEqual(
            LocalModelProfile.llama_cpp("model").base_url,
            "http://127.0.0.1:8080",
        )
        for url in (
            "https://127.0.0.1:11434",
            "http://0.0.0.0:11434",
            "http://192.168.0.2:11434",
            "http://example.com:11434",
            "http://user:pass@127.0.0.1:11434",
            "http://127.0.0.1:11434/api/chat",
            "http://127.0.0.1:99999",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    LocalModelProfile.ollama("model", base_url=url)

    def test_ollama_native_tool_call_is_normalized(self):
        captured = {}

        def transport(method, url, payload, timeout):
            captured.update(method=method, url=url, payload=payload, timeout=timeout)
            return {
                "model": "local-model",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "function": {
                                "name": "search_strings",
                                "arguments": {"query": "correct"},
                            }
                        }
                    ],
                },
                "prompt_eval_count": 10,
                "eval_count": 3,
            }

        client = LocalCtfModelClient(
            LocalModelProfile.ollama("local-model"),
            transport=transport,
        )
        reply = client.chat(
            [{"role": "user", "content": "find it"}],
            [_tool_schema()],
        )

        self.assertEqual(captured["url"], "http://127.0.0.1:11434/api/chat")
        self.assertFalse(captured["payload"]["stream"])
        self.assertEqual(reply.tool_calls[0].arguments, {"query": "correct"})
        self.assertEqual(reply.usage["prompt_tokens"], 10)

    def test_openai_compatible_string_and_object_arguments_are_supported(self):
        responses = iter(
            [
                _openai_response('{"address":"0x1000"}'),
                _openai_response({"address": "0x2000"}),
            ]
        )
        client = LocalCtfModelClient(
            LocalModelProfile.llama_cpp("gguf-model"),
            transport=lambda *_args: next(responses),
        )

        first = client.chat([], [_tool_schema()])
        second = client.chat([], [_tool_schema()])

        self.assertEqual(first.tool_calls[0].arguments["address"], "0x1000")
        self.assertEqual(second.tool_calls[0].arguments["address"], "0x2000")

        assistant = {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call-2",
                    "type": "function",
                    "function": {
                        "name": "open_function",
                        "arguments": {"address": "0x3000"},
                    },
                }
            ],
        }
        captured = {}
        client = LocalCtfModelClient(
            LocalModelProfile.llama_cpp("gguf-model"),
            transport=lambda method, url, payload, timeout: (
                captured.update(payload=payload) or _openai_response({})
            ),
        )
        client.chat([assistant], [_tool_schema()])
        arguments = captured["payload"]["messages"][0]["tool_calls"][0]["function"]["arguments"]
        self.assertIsInstance(arguments, str)

    def test_malformed_tool_arguments_fail_closed(self):
        client = LocalCtfModelClient(
            LocalModelProfile.llama_cpp("gguf-model"),
            transport=lambda *_args: _openai_response("{"),
        )

        with self.assertRaises(LocalModelError):
            client.chat([], [_tool_schema()])

    def test_probe_does_not_pull_or_start_models(self):
        calls = []

        def transport(method, url, payload, timeout):
            calls.append((method, url, payload, timeout))
            return {"models": [{"name": "already-installed"}]}

        client = LocalCtfModelClient(
            LocalModelProfile.ollama("already-installed"),
            transport=transport,
        )
        result = client.probe()

        self.assertTrue(result["available"])
        self.assertEqual(calls[0][0], "GET")
        self.assertIsNone(calls[0][2])

    def test_http_redirects_are_rejected(self):
        with self.assertRaisesRegex(LocalModelError, "redirects are disabled"):
            _NoRedirectHandler().redirect_request(
                None,
                None,
                302,
                "Found",
                {},
                "http://example.com/v1/models",
            )


def _tool_schema():
    return {
        "name": "search_strings",
        "description": "search",
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
            "additionalProperties": False,
        },
    }


def _openai_response(arguments):
    return {
        "model": "gguf-model",
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "id": "call-1",
                            "type": "function",
                            "function": {
                                "name": "open_function",
                                "arguments": arguments,
                            },
                        }
                    ],
                }
            }
        ],
        "usage": {"prompt_tokens": 4, "completion_tokens": 2},
    }


if __name__ == "__main__":
    unittest.main()
