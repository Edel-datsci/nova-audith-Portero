from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from nova_auth.adapters.security.preflight_proofs import sha256_file

NAMESPACE = "nova-auth"
APP_LABEL = "app.kubernetes.io/name"
COMPONENT_LABEL = "app.kubernetes.io/component"
APP_NAME = "nova-auth"
EXECUTOR_COMPONENT = "mock-executor"
ALLOWED_SOURCE_COMPONENTS = frozenset({"nova-auth-api", "nova-auth-pep"})
UNAUTHORIZED_COMPONENT = "unauthorized-client"
EXECUTOR_PORT = 8080

NETWORK_POLICY_MANIFEST_PATHS: tuple[Path, ...] = (
    Path("deploy/k8s/namespace.yaml"),
    Path("deploy/k8s/serviceaccounts.yaml"),
    Path("deploy/k8s/pep-deployment.yaml"),
    Path("deploy/k8s/api-deployment.yaml"),
    Path("deploy/k8s/executor-mock-deployment.yaml"),
    Path("deploy/k8s/unauthorized-client-pod.yaml"),
    Path("deploy/k8s/deny-all-networkpolicy.yaml"),
    Path("deploy/k8s/allow-pep-to-executor-networkpolicy.yaml"),
    Path("deploy/k8s/networkpolicy.yaml"),
)

NETWORK_POLICY_VALIDATION_PATHS: tuple[Path, ...] = (
    Path("deploy/k8s/deny-all-networkpolicy.yaml"),
    Path("deploy/k8s/allow-pep-to-executor-networkpolicy.yaml"),
    Path("deploy/k8s/networkpolicy.yaml"),
)


@dataclass(frozen=True)
class NetworkPolicyCheck:
    valid: bool
    reasons: tuple[str, ...]
    manifest_path: str


def validate_executor_network_policy(
    paths: str | Path | tuple[str | Path, ...] | list[str | Path] | None = None,
) -> NetworkPolicyCheck:
    manifest_paths = _coerce_paths(paths)
    documents, load_reasons = _load_documents(manifest_paths)
    reasons: list[str] = list(load_reasons)
    if load_reasons:
        return _result(False, reasons, manifest_paths)

    network_policies = [doc for doc in documents if doc.get("kind") == "NetworkPolicy"]
    if not network_policies:
        reasons.append("network_policy_manifest_missing")
        return _result(False, reasons, manifest_paths)

    if not _has_default_deny(network_policies):
        reasons.append("default_deny_all_policy_missing")
    allow_reasons = _validate_executor_allow_policy(network_policies)
    reasons.extend(allow_reasons)
    reasons.extend(_validate_forbidden_open_sources(network_policies))
    reasons.extend(_validate_workload_labels(documents))

    if not reasons:
        reasons.append("network_policy_manifest_validated")
    failed_reasons = [item for item in reasons if not item.endswith("validated")]
    return _result(not failed_reasons, reasons, manifest_paths)


def network_policy_subject_hashes(
    paths: tuple[str | Path, ...] | list[str | Path] | None = None,
) -> dict[str, str]:
    manifest_paths = _coerce_paths(paths or NETWORK_POLICY_MANIFEST_PATHS)
    return {path.as_posix(): sha256_file(path) for path in manifest_paths if path.exists()}


def network_policy_manifest_paths() -> tuple[Path, ...]:
    return NETWORK_POLICY_MANIFEST_PATHS


def _coerce_paths(
    paths: str | Path | tuple[str | Path, ...] | list[str | Path] | None,
) -> tuple[Path, ...]:
    if paths is None:
        return NETWORK_POLICY_VALIDATION_PATHS
    if isinstance(paths, str | Path):
        return (Path(paths),)
    return tuple(Path(path) for path in paths)


def _load_documents(paths: tuple[Path, ...]) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    documents: list[dict[str, Any]] = []
    reasons: list[str] = []
    for path in paths:
        if not path.exists():
            reasons.append(f"manifest_missing_{_slug(path.as_posix())}")
            continue
        try:
            loaded = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except yaml.YAMLError:
            reasons.append(f"manifest_yaml_invalid_{_slug(path.as_posix())}")
            continue
        for index, item in enumerate(loaded):
            if item is None:
                continue
            if not isinstance(item, dict):
                reasons.append(f"manifest_document_invalid_{_slug(path.as_posix())}_{index}")
                continue
            documents.append(item)
    return documents, tuple(reasons)


def _has_default_deny(network_policies: list[dict[str, Any]]) -> bool:
    for policy in network_policies:
        spec = _dict(policy.get("spec"))
        if _name(policy) != "nova-auth-default-deny-all":
            continue
        if _namespace(policy) != NAMESPACE:
            continue
        if spec.get("podSelector") != {}:
            continue
        policy_types = set(_strings(spec.get("policyTypes")))
        if not {"Ingress", "Egress"}.issubset(policy_types):
            continue
        if spec.get("ingress") not in (None, []):
            continue
        if spec.get("egress") not in (None, []):
            continue
        return True
    return False


def _validate_executor_allow_policy(network_policies: list[dict[str, Any]]) -> list[str]:
    candidates = [
        policy
        for policy in network_policies
        if _name(policy) == "allow-pep-api-to-executor" and _namespace(policy) == NAMESPACE
    ]
    if not candidates:
        return ["executor_allow_policy_missing"]

    reasons: list[str] = []
    for policy in candidates:
        spec = _dict(policy.get("spec"))
        selector = _dict(_dict(spec.get("podSelector")).get("matchLabels"))
        if (
            selector.get(APP_LABEL) != APP_NAME
            or selector.get(COMPONENT_LABEL) != EXECUTOR_COMPONENT
        ):
            reasons.append("executor_allow_policy_does_not_select_executor")
        policy_types = set(_strings(spec.get("policyTypes")))
        if "Ingress" not in policy_types:
            reasons.append("executor_allow_policy_missing_ingress_type")
        ingress = _list(spec.get("ingress"))
        if not ingress:
            reasons.append("executor_allow_policy_missing_ingress_rules")
        sources = _source_components(ingress)
        if not ALLOWED_SOURCE_COMPONENTS.issubset(sources):
            reasons.append("executor_allow_policy_missing_api_or_pep_source")
        forbidden_sources = sorted(sources - ALLOWED_SOURCE_COMPONENTS)
        if forbidden_sources:
            reasons.append("executor_allow_policy_has_unapproved_source")
        if UNAUTHORIZED_COMPONENT in sources:
            reasons.append("executor_allow_policy_allows_unauthorized_client")
        if not _allows_executor_port(ingress):
            reasons.append("executor_allow_policy_missing_executor_port")
    return reasons


def _validate_forbidden_open_sources(network_policies: list[dict[str, Any]]) -> list[str]:
    reasons: list[str] = []
    for policy in network_policies:
        ingress = _list(_dict(policy.get("spec")).get("ingress"))
        for rule in ingress:
            rule_dict = _dict(rule)
            from_items = rule_dict.get("from")
            if from_items is None:
                reasons.append("network_policy_unrestricted_ingress_source")
                continue
            for source in _list(from_items):
                source_dict = _dict(source)
                ip_block = _dict(source_dict.get("ipBlock"))
                if ip_block.get("cidr") == "0.0.0.0/0":
                    reasons.append("network_policy_world_open_ipblock")
                selector_keys = ("podSelector", "namespaceSelector", "ipBlock")
                if not any(key in source_dict for key in selector_keys):
                    reasons.append("network_policy_empty_ingress_source")
    return reasons


def _validate_workload_labels(documents: list[dict[str, Any]]) -> list[str]:
    reasons: list[str] = []
    workload_kinds = {"Deployment", "StatefulSet", "DaemonSet", "Pod"}
    if not any(doc.get("kind") in workload_kinds for doc in documents):
        return reasons
    components = _declared_pod_components(documents)
    required = {EXECUTOR_COMPONENT, *ALLOWED_SOURCE_COMPONENTS, UNAUTHORIZED_COMPONENT}
    missing = sorted(required - components)
    for component in missing:
        reasons.append(f"workload_component_missing_{_slug(component)}")
    return reasons


def _declared_pod_components(documents: list[dict[str, Any]]) -> set[str]:
    components: set[str] = set()
    for doc in documents:
        kind = doc.get("kind")
        labels: dict[str, Any]
        if kind in {"Deployment", "StatefulSet", "DaemonSet"}:
            labels = _dict(
                _dict(_dict(_dict(doc.get("spec")).get("template")).get("metadata")).get("labels")
            )
        elif kind in {"Pod", "ServiceAccount"}:
            labels = _dict(_dict(doc.get("metadata")).get("labels"))
        else:
            continue
        if labels.get(APP_LABEL) == APP_NAME and isinstance(labels.get(COMPONENT_LABEL), str):
            components.add(str(labels[COMPONENT_LABEL]))
    return components


def _source_components(ingress: list[Any]) -> set[str]:
    components: set[str] = set()
    for rule in ingress:
        for source in _list(_dict(rule).get("from")):
            pod_selector = _dict(_dict(source).get("podSelector"))
            match_labels = _dict(pod_selector.get("matchLabels"))
            component = match_labels.get(COMPONENT_LABEL)
            if isinstance(component, str):
                components.add(component)
    return components


def _allows_executor_port(ingress: list[Any]) -> bool:
    for rule in ingress:
        for port in _list(_dict(rule).get("ports")):
            if _dict(port).get("port") == EXECUTOR_PORT:
                return True
    return False


def _result(valid: bool, reasons: list[str], paths: tuple[Path, ...]) -> NetworkPolicyCheck:
    return NetworkPolicyCheck(
        valid=valid,
        reasons=tuple(dict.fromkeys(reasons)),
        manifest_path=",".join(path.as_posix() for path in paths),
    )


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _strings(value: Any) -> list[str]:
    return [item for item in _list(value) if isinstance(item, str)]


def _metadata(document: dict[str, Any]) -> dict[str, Any]:
    return _dict(document.get("metadata"))


def _name(document: dict[str, Any]) -> str:
    value = _metadata(document).get("name")
    return value if isinstance(value, str) else ""


def _namespace(document: dict[str, Any]) -> str:
    value = _metadata(document).get("namespace")
    return value if isinstance(value, str) else ""


def _slug(value: str) -> str:
    return "".join(char.lower() if char.isalnum() else "_" for char in value).strip("_")[:64]
