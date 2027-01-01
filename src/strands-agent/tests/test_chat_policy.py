import pytest

from sre_agents.chat_policy import WRITE_DECLINED, write_request


@pytest.mark.parametrize("text", [
    "Restart the auth pod in oom-test",
    "please scale api to 3 replicas",
    "Can you delete the failed pods in monitoring?",
    "I want you to restart the pod",
    "Which pods are failing? Restart them.",
    "hi, please restart the api",
    "Could you please fix the crashloop in oom-test?",
    "Set the memory limit of api to 1Gi",
    "increase the memory limit for auth",
    "kubectl delete pod x -n y",
    "Run kubectl rollout restart deploy/api",
    "create a bug for the oom in api",
    "Raise a PR for INC-20260101-aaaaaaaa",
    "Open a pull request for the new limit",
    "update ticket 43958 with the root cause",
    "reopen bug 12",
    "Add a comment to bug 99",
    "Update the terraform module example-eks-cert-manager to 4.3.0 in demo",
    "bump the aws provider in the eks repo",
    "ask the code analyser to fix INC-1",
    "Using the code analyser, raise a PR for INC-1: raise the auth cpu limit to 500m",
    "Silence the CPUThrottlingHigh alert",
    "close incident INC-20261030-aaaaaaaa",
    "Create a dashboard for CPU",
    "Merge the pull request",
    "Approve the fix",
    "Run Renovate now",
    "please start a Renovate run for the product repo",
    "can you kick off renovate",
    "scan demo with renovate",
    "please trigger renovate for the product repo",
])
def test_a_request_to_change_something_is_detected(text):
    assert write_request(text)


@pytest.mark.parametrize("text", [
    "",
    "Hello",
    "Give me a cluster health summary",
    "Which incidents are open?",
    "Which alerts are firing right now?",
    "Which pods restarted in the last hour?",
    "Show me the restart count for the auth pod",
    "Why is the api pod restarting?",
    "show cpu history of api",
    "Create a chart of memory usage for the last 6 hours",
    "Create a graph of CPU for api",
    "How do I restart a pod?",
    "Should I restart the pod?",
    "Tell me how to scale the api",
    "What does kubectl delete do?",
    "Update me on INC-20261030-aaaaaaaa",
    "Fix suggestions for INC-1",
    "list open bugs",
    "Show open pull requests of renovate",
    "list all open PRs of the product repository",
    "Open the dashboard for node capacity",
    "Who raised this bug?",
    "Which incidents were resolved yesterday?",
    "What changed in the last deploy?",
    "What is a CrashLoopBackOff?",
    "How is Renovate set up, and what are its open pull requests?",
    "Did the last Renovate run fail?",
    "Which Renovate runs failed this week?",
    "When does Renovate run next?",
    "Run history of Renovate",
    "Show the scan results of Renovate",
    "What did the renovate scan find?",
    "Is Renovate running right now?",
    "Investigate incident INC-20260101-aaaaaaaa (Pods restarting): what is the likely root cause and what should I check first?",
    "Summarise incident INC-20260101-aaaaaaaa (OOMKilled - memory limit exceeded): what happened, how it was resolved, and what would stop it recurring?",
])
def test_reads_and_how_to_questions_are_not_a_request(text):
    assert not write_request(text)


def test_the_decline_is_polite_and_offers_a_read():
    assert WRITE_DECLINED.startswith("I'm sorry") and "read-only" in WRITE_DECLINED and "investigate" in WRITE_DECLINED
