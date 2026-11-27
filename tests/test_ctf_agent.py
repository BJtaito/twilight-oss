import unittest

from twilight.ctf_agent import CtfCopilotAgent
from twilight.ctf_model import (
    LocalModelProfile,
    LocalModelReply,
    ModelToolCall,
)


class FakeModel:
    def __init__(self, replies):
        self.profile = LocalModelProfile.ollama("fake-model")
        self.replies = iter(replies)
        self.messages = []

    def chat(self, messages, tools):
        self.messages.append((list(messages), tuple(tools)))
        return next(self.replies)


class FakeTools:
    def __init__(self):
        self.calls = []

    @staticmethod
    def tool_catalog():
        return (
            {
                "name": "search_strings",
                "description": "search",
                "input_schema": {"type": "object", "properties": {}},
            },
        )

    def invoke(self, name, arguments):
        self.calls.append((name, arguments))
        return {
            "document_type": "twilight-ctf-tool-result",
            "schema_version": "1.0",
            "tool": name,
            "status": "ok",
            "result": {"items": [{"address": "0x140001000"}]},
            "boundary": {
                "read_only": True,
                "target_executed": False,
                "network_used": False,
                "workspace_modified": False,
                "bounded": True,
            },
        }


class CtfCopilotAgentTests(unittest.TestCase):
    def test_agent_runs_bounded_tool_loop_and_returns_citations(self):
        model = FakeModel(
            [
                _reply(
                    tool_calls=(
                        ModelToolCall(
                            "call-1",
                            "search_strings",
                            {"query": "correct"},
                        ),
                    )
                ),
                _reply(content="검증 후보는 0x140001000 함수입니다."),
            ]
        )
        tools = FakeTools()
        events = []

        result = CtfCopilotAgent(model, tools).run(
            "정답 검증 함수를 찾아줘",
            event_callback=events.append,
        )

        self.assertEqual(result.status, "completed")
        self.assertEqual(result.tool_call_count, 1)
        self.assertEqual(result.cited_addresses, ("0x140001000",))
        self.assertEqual(tools.calls, [("search_strings", {"query": "correct"})])
        self.assertEqual(len(result.tool_trace), 1)
        self.assertEqual(result.tool_trace[0].tool, "search_strings")
        self.assertEqual(len(result.tool_trace[0].request_digest), 64)
        self.assertEqual(len(result.tool_trace[0].result_digest), 64)
        self.assertTrue(result.tool_trace[0].read_only)
        self.assertFalse(result.tool_trace[0].target_executed)
        self.assertFalse(result.tool_trace[0].network_used)
        tool_message = model.messages[1][0][-1]
        self.assertEqual(tool_message["role"], "tool")
        self.assertIn('"target_executed":false', tool_message["content"])
        self.assertEqual(events[-1]["type"], "model-turn")

    def test_identical_calls_are_blocked_after_three_executions(self):
        repeated = _reply(
            tool_calls=(
                ModelToolCall("same", "search_strings", {"query": "flag"}),
            )
        )
        model = FakeModel([repeated, repeated, repeated, repeated, _reply(content="중단 근거 0x1000")])
        tools = FakeTools()

        result = CtfCopilotAgent(model, tools, max_turns=5).run("flag 찾아줘")

        self.assertEqual(result.status, "completed")
        self.assertEqual(len(tools.calls), 3)
        fourth_tool_message = model.messages[4][0][-1]
        self.assertIn("repetition_blocked", fourth_tool_message["content"])

    def test_turn_limit_stops_a_model_that_never_answers(self):
        repeated = _reply(
            tool_calls=(ModelToolCall("loop", "search_strings", {"query": "x"}),)
        )
        model = FakeModel([repeated, repeated])

        result = CtfCopilotAgent(model, FakeTools(), max_turns=2).run("계속 찾아줘")

        self.assertEqual(result.status, "turn-limit")
        self.assertEqual(result.turns, 2)

    def test_solver_tool_returns_a_draft_without_executing_or_modifying_evidence(self):
        model = FakeModel(
            [
                _reply(
                    tool_calls=(
                        ModelToolCall(
                            "solver-1",
                            "propose_solver_draft",
                            {
                                "title": "Comparison solver",
                                "code": "print('candidate')",
                                "explanation": "Uses comparison at 0x140001020.",
                                "evidence_addresses": ["0x140001020"],
                                "requires_z3": False,
                            },
                        ),
                    )
                ),
                _reply(content="Solver Draft를 만들었습니다. 근거는 0x140001020입니다."),
            ]
        )
        tools = FakeTools()

        result = CtfCopilotAgent(model, tools).run("Solver 초안을 만들어줘")

        self.assertEqual(result.status, "completed")
        self.assertIsNotNone(result.solver_draft)
        self.assertEqual(result.solver_draft.evidence_addresses, ("0x140001020",))
        self.assertEqual(tools.calls, [])
        self.assertTrue(result.tool_trace[0].read_only)
        self.assertFalse(result.tool_trace[0].target_executed)
        tool_message = model.messages[1][0][-1]
        self.assertIn('"solver_executed":false', tool_message["content"])


def _reply(content="", tool_calls=()):
    return LocalModelReply(
        provider="ollama",
        model="fake-model",
        content=content,
        tool_calls=tool_calls,
        usage={"prompt_tokens": 1, "completion_tokens": 1},
    )


if __name__ == "__main__":
    unittest.main()
