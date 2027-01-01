import pytest
from strands.types.exceptions import MaxTokensReachedException

from fakes import CutOff
from sre_agents import prime_chat
from sre_agents.output_limit import CHAT_FOLLOW_UP, partial_text, run_with_output_limit
from sre_agents.subagent import run_subagent

DELEGATE_TO_MANAGER = [[("ask_incident_manager", {"task": "why is auth throttled"})], "PRIME ANSWER"]


class StubAgent:
    """Answers or raises per call, and keeps the prompts it was given."""

    def __init__(self, outcomes, messages=()):
        self.outcomes = list(outcomes)
        self.prompts: list[str] = []
        self.messages = list(messages)

    def __call__(self, prompt):
        self.prompts.append(prompt)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def assistant(*texts):
    return {"role": "assistant", "content": [{"text": text} for text in texts]}


def test_a_cut_off_manager_is_asked_once_for_a_short_final_answer(world):
    world.scripts = {
        "Prime Agent": DELEGATE_TO_MANAGER,
        "Incident Manager": [CutOff("The container auth is thro"), "Throttled: container auth, CPU limit 250m."],
    }
    answer = prime_chat("Why is CPUThrottlingHigh firing?", scope=world.scope("chat"))
    assert answer == "Throttled: container auth, CPU limit 250m."
    assert [result["agent"] for result in world.telemetry.results].count("incident_manager") == 1


def test_a_manager_cut_off_twice_returns_what_it_wrote_with_a_note(world):
    world.scripts = {"Prime Agent": DELEGATE_TO_MANAGER, "Incident Manager": [CutOff("Throttled: container auth, CPU limit 250m")]}
    answer = prime_chat("Why is CPUThrottlingHigh firing?", scope=world.scope("chat"))
    assert answer.startswith("Throttled: container auth, CPU limit 250m")
    assert "cut off by the output length limit" in answer
    assert "PRIME ANSWER" not in answer


def test_a_cut_off_specialist_is_retried_unless_platform_code_gave_it_a_directive(world):
    world.scripts = {"Prometheus Agent": [CutOff("STATUS: ok partial"), "STATUS: ok\nthrottle 0.8"]}
    reply = run_subagent("prometheus", "throttling of auth", scope=world.scope("chat"), mode="read", caller="prime")
    assert reply == "STATUS: ok\nthrottle 0.8"
    with pytest.raises(MaxTokensReachedException):
        run_subagent("prometheus", "throttling of auth", scope=world.scope("chat"), mode="read", caller="code")


def test_the_retry_prompt_forbids_tools_and_asks_for_the_short_form():
    agent = StubAgent([MaxTokensReachedException("cut"), "short answer"])
    result, text = run_with_output_limit(agent, "question", name="incident_manager", follow_up=CHAT_FOLLOW_UP)
    assert (result, text) == ("short answer", "short answer")
    assert agent.prompts == ["question", CHAT_FOLLOW_UP]
    assert "Do not call any more tools" in CHAT_FOLLOW_UP


def test_a_reply_that_fits_is_never_retried():
    agent = StubAgent(["fine"])
    assert run_with_output_limit(agent, "q", name="x", follow_up="again")[1] == "fine"
    assert agent.prompts == ["q"]


def test_nothing_to_salvage_raises_the_original_failure():
    dropped = "The selected tool ask_prometheus_agent's tool use was incomplete due to maximum token limits being reached."
    agent = StubAgent([MaxTokensReachedException("cut"), MaxTokensReachedException("cut again")], messages=[assistant(dropped)])
    with pytest.raises(MaxTokensReachedException, match="cut again"):
        run_with_output_limit(agent, "q", name="x", follow_up="again")


def test_the_salvage_is_the_newest_message_only_and_drops_strands_notes():
    dropped = "The selected tool ask_prometheus_agent's tool use was incomplete due to maximum token limits being reached."
    agent = StubAgent([], messages=[assistant("Let me check the pods."), assistant("Root cause: limit 250m.", dropped)])
    assert partial_text(agent) == "Root cause: limit 250m."
    agent.messages = [assistant("Let me check the pods."), assistant(dropped)]
    assert partial_text(agent) == ""
