"""The Ask AI chat only reads: a request to change anything is declined before any model runs."""

from __future__ import annotations

import re

WRITE_DECLINED = (
    "I'm sorry, but I can't do that from this chat: it is read-only. I can look things up and explain what I find "
    "(pods, events, logs, metrics, alerts, dashboards, incidents, tickets, pull requests), but I can't create, change, "
    "restart, scale, delete or approve anything. Changes go through your normal process: a pull request that a person "
    "reviews, or the pipeline. Would you like me to investigate it instead?"
)

_START = r"(?:^|[.!?;:,\n])\s*"
_LEAD = r"(?:(?:please|pls|kindly|hey|hi|ok|okay|now|then|and|just|also|so)[\s,]+)*"
_MODAL = (
    r"(?:(?:can|could|would|will)\s+(?:you|we|u)\s+(?:please\s+|kindly\s+)?"
    r"|(?:i|we)\s+(?:want|need|would\s+like|'d\s+like|have|got)\s+(?:you\s+)?to\s+"
    r"|(?:you\s+)?(?:should|must)\s+|let'?s\s+|go\s+ahead\s+and\s+|try\s+to\s+)?"
)
_FRAME = _START + _LEAD + _MODAL

# Verbs that change something wherever they start a request.
_CHANGE_VERBS = (
    r"restart|reboot|redeploy|deploy|roll\s?back|rollout|scale|rescale|resize|delete|remove|kill|terminate|evict|drain|"
    r"cordon|uncordon|taint|patch|apply|edit|modify|install|uninstall|enable|disable|pause|resume|suspend|revert|"
    r"remediate|repair|trigger|approve|merge|fix|label|annotate|assign|push|commit|update|upgrade|downgrade|change|"
    r"bump|increase|decrease|raise|lower|reduce"
)
# "update me", "restart count", "fix suggestions" read as questions, not as requests.
_NOT_A_REQUEST = (
    r"(?!\s+(?:me|us|on|in|of)\b)"
    r"(?!\s+(?:counts?|rates?|deltas?|history|reasons?|events?|times?|totals?|status|suggestions?|recommendations?|"
    r"options?|ideas?|steps?|commands?|advice|plan)\b)"
)
# Verbs that file something: the thing they name is a ticket or a pull request.
_FILE_VERBS = r"open|file|raise|submit|propose|prepare|send"
_FILED = r"(?:prs?|pull[- ]?requests?|bugs?|tickets?|pbis?|work\s?items?)"
# Verbs that only change something when they name a thing to change: "create a chart" is a read.
_OBJECT_VERBS = r"create|add|set|make|write|configure"
_NOT_A_READ = r"(?!\s+(?:an?\s+|the\s+)?(?:chart|graph|plot|table|list|summary|report|overview|histogram|heatmap|diagram|query)\b)"
_OBJECT = (
    rf"(?:{_FILED}|deployments?|pods?|namespaces?|config\s?maps?|secrets?|services?|ingress(?:es)?|jobs?|cron\s?jobs?|"
    r"alerts?|silences?|dashboards?|users?|roles?|rules?|branch(?:es)?|repos?|repositor(?:y|ies)|files?|resources?|limits?|"
    r"replicas?|labels?|annotations?|polic(?:y|ies)|webhooks?|schedules?|cpu|memory|comments?)"
)
# Verbs that change the state of an incident, an alert or a ticket.
_STATE_VERBS = r"close|resolve|reopen|acknowledge|ack|dismiss|silence|mute|snooze"
_STATE_OBJECT = r"(?:incidents?|issues?|alerts?|bugs?|tickets?|pbis?|work\s?items?|inc-\d)"
# Starting the Renovate job is a change, "run history of Renovate" is a question.
_RUN_VERBS = r"run|start|launch|kick\s+off|execute|scan|trigger"
_NOT_A_RUN_READ = r"(?!\s+(?:history|status|summary|results?|logs?|times?|details?)\b)"
_COMMAND = (
    r"(?:(?:run|execute|exec|issue)\s+(?:the\s+|this\s+|a\s+)?(?:following\s+)?(?:command\s+)?:?\s*)?\$?\s*"
    r"(?:kubectl|helm|terraform)\s+(?:-\S+\s+)*"
    r"(?:apply|delete|scale|patch|edit|rollout|drain|cordon|uncordon|replace|create|annotate|label|taint|install|"
    r"upgrade|uninstall|rollback|destroy|exec|run|cp|set)\b"
)
_NO_HOW = r"(?:(?!\bhow\b)[^.?!\n])"

_WRITE_REQUEST = re.compile(
    "|".join(
        (
            rf"{_FRAME}(?:{_CHANGE_VERBS})\b(?:{_NOT_A_REQUEST})\s*\S",
            rf"{_FRAME}(?:{_OBJECT_VERBS})\b{_NOT_A_READ}[^.?!\n]{{0,40}}?\b{_OBJECT}\b",
            rf"{_FRAME}(?:{_FILE_VERBS})\b[^.?!\n]{{0,40}}?\b{_FILED}\b",
            rf"{_FRAME}(?:{_STATE_VERBS})\b[^.?!\n]{{0,40}}?\b{_STATE_OBJECT}",
            rf"{_FRAME}(?:{_RUN_VERBS})\b{_NOT_A_RUN_READ}[^.?!\n]{{0,30}}?\brenovate\b",
            rf"{_FRAME}{_COMMAND}",
            rf"\b(?:ask|tell|have|get|let|make|order)\b{_NO_HOW}{{0,40}}?\bto\s+(?:{_CHANGE_VERBS}|{_OBJECT_VERBS})\b",
        )
    ),
    re.IGNORECASE,
)


def write_request(text: str) -> bool:
    """True when the user's own message asks the agent to create, change, restart, scale, delete, approve or open anything."""
    return bool(_WRITE_REQUEST.search(text or ""))
