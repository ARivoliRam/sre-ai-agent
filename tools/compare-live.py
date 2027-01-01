"""Compares helm-rendered objects with the live cluster objects, in both directions.

    helm template sre-agent terraform/modules/sre-agent/chart -n sre-agent -f <values> > /tmp/render.yaml
    python3 tools/compare-live.py /tmp/render.yaml [namespace]

Needs PyYAML and a kubectl context pointing at the cluster. Reads only. Metadata is ignored except the pod template's
labels and annotations, ConfigMap whitespace is collapsed, and live-only keys are reported unless they hold the API default
(Terraform's provider writes explicit defaults such as privileged=false). Use it before handing an object over to the
chart or after an upgrade: the only differences left should be the intended ones (image tag, chart version labels).
"""
import json
import subprocess
import sys

import yaml

NS = sys.argv[2] if len(sys.argv) > 2 else "sre-agent"

DEFAULTS = {
    "timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1, "failureThreshold": 3,
    "protocol": "TCP", "defaultMode": 420, "terminationMessagePath": "/dev/termination-log",
    "terminationMessagePolicy": "File", "dnsPolicy": "ClusterFirst", "restartPolicy": "Always",
    "schedulerName": "default-scheduler", "terminationGracePeriodSeconds": 30,
    "progressDeadlineSeconds": 600, "revisionHistoryLimit": 10, "scheme": "HTTP",
    "initialDelaySeconds": 0, "optional": False, "sessionAffinity": "None",
    "internalTrafficPolicy": "Cluster", "ipFamilyPolicy": "SingleStack", "type": "ClusterIP",
    "apiVersion": "v1", "privileged": False, "runAsNonRoot": False, "mountPropagation": "None",
    "enableServiceLinks": True, "shareProcessNamespace": False, "automountServiceAccountToken": True,
    "automount": True,
}
LIVE_ONLY_OK = {"clusterIP", "clusterIPs", "ipFamilies", "status", "uid", "generation", "creationTimestamp",
                "serviceAccount", "app.kubernetes.io/managed-by"}
DEFAULT_STRATEGY = {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": "25%", "maxUnavailable": "25%"}}
NAMED_LISTS = {"containers", "initContainers", "env", "ports", "volumes", "volumeMounts"}

problems = []


def norm(value):
    return str(value) if not isinstance(value, (dict, list)) else value


def compare(rendered, live, path):
    if isinstance(rendered, dict) and isinstance(live, dict):
        for key in sorted(set(rendered) | set(live)):
            sub = f"{path}.{key}"
            if key in rendered and key in live:
                compare(rendered[key], live[key], sub)
            elif key in rendered:
                if rendered[key] not in ({}, [], None, "", False):
                    problems.append(f"{sub}: only in chart = {json.dumps(rendered[key])[:120]}")
            else:
                if key in LIVE_ONLY_OK or live[key] in ({}, [], None):
                    continue
                if key == "strategy" and live[key] == DEFAULT_STRATEGY:
                    continue
                if key in DEFAULTS and live[key] == DEFAULTS[key]:
                    continue
                problems.append(f"{sub}: only in live = {json.dumps(live[key])[:120]}")
    elif isinstance(rendered, list) and isinstance(live, list):
        leaf = path.rsplit(".", 1)[-1]
        if leaf in NAMED_LISTS and all(isinstance(x, dict) and "name" in x for x in rendered + live):
            by_chart = {x["name"]: x for x in rendered}
            by_live = {x["name"]: x for x in live}
            for name in sorted(set(by_chart) | set(by_live)):
                if name in by_chart and name in by_live:
                    chart_item, live_item = dict(by_chart[name]), dict(by_live[name])
                    if leaf == "env":
                        # The API drops empty values, so a missing value means "".
                        chart_item.setdefault("value", "")
                        if "valueFrom" not in live_item:
                            live_item.setdefault("value", "")
                    compare(chart_item, live_item, f"{path}[{name}]")
                else:
                    problems.append(f"{path}[{name}]: only in {'chart' if name in by_chart else 'live'}")
        elif len(rendered) != len(live):
            problems.append(f"{path}: list length chart={len(rendered)} live={len(live)} "
                            f"chart={json.dumps(rendered)[:100]} live={json.dumps(live)[:100]}")
        else:
            for index, (chart_item, live_item) in enumerate(zip(rendered, live)):
                compare(chart_item, live_item, f"{path}[{index}]")
    elif norm(rendered) != norm(live):
        problems.append(f"{path}: chart={json.dumps(rendered)[:120]} live={json.dumps(live)[:120]}")


def pick(kind, obj):
    """The part of the object that is compared."""
    if kind in ("Deployment", "StatefulSet"):
        template = obj["spec"]["template"]
        meta = {"labels": template["metadata"].get("labels", {})}
        if template["metadata"].get("annotations"):
            meta["annotations"] = template["metadata"]["annotations"]
        return {"replicas": obj["spec"].get("replicas"), "selector": obj["spec"]["selector"],
                "strategy": obj["spec"].get("strategy") or DEFAULT_STRATEGY, "podMeta": meta, "pod": template["spec"]}
    if kind == "ConfigMap":
        return {"data": {k: " ".join(v.split()) for k, v in obj.get("data", {}).items()}}
    if kind in ("ClusterRole", "Role"):
        return {"rules": obj.get("rules", [])}
    if kind in ("ClusterRoleBinding", "RoleBinding"):
        return {"roleRef": obj["roleRef"], "subjects": obj.get("subjects", [])}
    if kind == "ServiceAccount":
        return {"automount": obj.get("automountServiceAccountToken", True)}
    if kind in ("Service", "NetworkPolicy", "Ingress", "PodDisruptionBudget"):
        return obj.get("spec", {})
    return {}


def ingress_annotations(obj):
    if obj.get("kind") == "Ingress":
        return {"annotations": obj["metadata"].get("annotations", {})}
    return {}


with open(sys.argv[1]) as handle:
    docs = [doc for doc in yaml.safe_load_all(handle) if doc]

checked = 0
for doc in docs:
    kind, meta = doc["kind"], doc["metadata"]
    if kind == "Secret":
        continue
    command = ["kubectl", "get", kind.lower(), meta["name"], "-o", "json"]
    if kind not in ("ClusterRole", "ClusterRoleBinding"):
        command += ["-n", meta.get("namespace", NS)]
    result = subprocess.run(command, capture_output=True, text=True)
    label = f"{kind}/{meta['name']}"
    if result.returncode:
        print(f"{label}: NOT IN CLUSTER ({result.stderr.strip()[:80]})")
        continue
    live = json.loads(result.stdout)
    problems.clear()
    compare(pick(kind, doc), pick(kind, live), "")
    compare(ingress_annotations(doc), ingress_annotations(live), "meta")
    checked += 1
    if problems:
        print(f"{label}: {len(problems)} difference(s)")
        for problem in problems:
            print("   ", problem)
    else:
        print(f"{label}: matches live")
print(f"checked {checked} objects")
