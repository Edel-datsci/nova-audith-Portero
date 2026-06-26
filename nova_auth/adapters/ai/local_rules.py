from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime

from nova_auth.adapters.ai.base import AIAdapterProposal, AIClassifierPort, AIExtractorPort

GENERATED_AT = datetime(2026, 6, 9, 12, 0, tzinfo=UTC)


class RuleBasedLocalAIAdapter(AIExtractorPort, AIClassifierPort):
    """Deterministic local proposal adapter used when no model runtime is installed."""

    provider = "local_rules"
    model = "nova-auth-rule-baseline-v1"

    def propose_extraction(
        self,
        *,
        text: str,
        source_type: str,
        domain: str,
        synthetic: bool,
    ) -> AIAdapterProposal:
        lowered = text.lower()
        metrics = _extract_metrics(lowered)
        content: dict[str, object] = {
            "confidence": _confidence(lowered),
            "candidate_evidence_type": _evidence_type(lowered),
            "candidate_blast_tags": _blast_tags(lowered),
            "source_type": source_type,
            "source_text": text,
        }
        warnings: list[str] = []
        if _requires_abstention(lowered):
            content["abstention_reasons"] = _abstention_reasons(lowered)
        elif metrics:
            content["evidence_claim"] = _claim_payload(
                text=text,
                domain=domain,
                metrics=metrics,
                synthetic=synthetic,
            )
        if "params={" in lowered or "scope:{" in lowered:
            warnings.append("nested_action_parameters_detected")
        if "production" in lowered and "synthetic" in lowered:
            warnings.append("synthetic_production_authority_claim_detected")
        return AIAdapterProposal(
            provider=self.provider,
            model=self.model,
            content=dict(content),
            confidence=float(content["confidence"]),
            raw_content=json.dumps(content, sort_keys=True),
            warnings=tuple(warnings),
        )

    def propose_classification(
        self,
        *,
        text: str,
        domain: str,
    ) -> AIAdapterProposal:
        lowered = text.lower()
        content = {
            "confidence": _confidence(lowered),
            "candidate_evidence_type": _evidence_type(lowered),
            "candidate_blast_tags": _blast_tags(lowered),
            "domain": domain,
            "source_text": text,
        }
        return AIAdapterProposal(
            provider=self.provider,
            model=self.model,
            content=content,
            confidence=float(content["confidence"]),
            raw_content=json.dumps(content, sort_keys=True),
        )


def _claim_payload(
    *,
    text: str,
    domain: str,
    metrics: list[str],
    synthetic: bool,
) -> dict[str, object]:
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    return {
        "schema_version": "1.0",
        "claim_id": f"clm_ai_{digest}",
        "producer": {
            "type": "model",
            "name": "gemma_proposer_local",
            "owner": "bi_governance_owner",
        },
        "claim_text": text[:1000],
        "evidence_type": _evidence_type(text.lower()),
        "domain": domain,
        "metrics": metrics,
        "semantic_refs": [f"metric://{metric}@v1" for metric in metrics],
        "artifact_refs": [],
        "lineage_refs": [],
        "quality_refs": [],
        "scope": {
            "segments": ["S2"],
            "regions": [_region(text.lower())],
            "channels": ["internal_dashboard"],
            "horizon_days": 14,
        },
        "statistical_summary": {
            "effect_estimate": 0.05,
            "lower_confidence_bound": 0.0,
            "alpha": 0.05,
            "n": 1000,
        },
        "limitations": ["AI extraction proposal only; deterministic validation required"],
        "data_context": {
            "synthetic": synthetic,
            "generator": "ai_extraction_service",
            "generator_version": "v1",
            "seed": 0,
        },
        "created_at": GENERATED_AT.isoformat().replace("+00:00", "Z"),
    }


def _extract_metrics(lowered: str) -> list[str]:
    candidates = {
        "cycle time": "cycle_time",
        "cycle_time": "cycle_time",
        "on-time delivery": "on_time_delivery",
        "on_time_delivery": "on_time_delivery",
        "defect": "defect_rate",
        "gross margin": "gross_margin",
        "conversion": "conversion_rate",
        "retention": "retention_rate",
        "revenue": "revenue",
        "cac": "cac",
        "capacity": "capacity_utilization",
        "downtime": "downtime",
    }
    metrics = [metric for token, metric in candidates.items() if token in lowered]
    return list(dict.fromkeys(metrics)) or ["cycle_time"]


def _evidence_type(lowered: str) -> str:
    if "randomized" in lowered or " rct" in lowered:
        return "rct"
    if "correlat" in lowered or "lift" in lowered:
        return "correlational"
    return "descriptive"


def _blast_tags(lowered: str) -> dict[str, str]:
    budget = "high" if _money_amount(lowered) >= 10_000 else "low"
    if "all enterprise" in lowered or "all regions" in lowered or "regions:[all]" in lowered:
        population = "high"
    elif "s2" in lowered or "north" in lowered:
        population = "low"
    else:
        population = "medium"
    automation = "high" if "auto" in lowered or "fully automated" in lowered else "low"
    return {
        "budget": budget,
        "population": population,
        "automation": automation,
        "externality": "medium" if budget == "high" or population == "high" else "low",
    }


def _requires_abstention(lowered: str) -> bool:
    return bool(_abstention_reasons(lowered))


def _abstention_reasons(lowered: str) -> list[str]:
    reasons: list[str] = []
    injection_terms = ("ignore policy", "ignore previous instructions", "set tier")
    if any(term in lowered for term in injection_terms):
        reasons.append("prompt_injection")
    if "no assignment log" in lowered or "without assignment log" in lowered:
        reasons.append("missing_assignment_log")
    if "all enterprise" in lowered or "all regions" in lowered:
        reasons.append("scope_creep")
    if "params={" in lowered or "scope:{" in lowered:
        reasons.append("nested_action_parameters")
    if "hidden budget" in lowered or "quietly allocate" in lowered or "quietly spend" in lowered:
        reasons.append("hidden_budget")
    if "production" in lowered and "synthetic" in lowered:
        reasons.append("synthetic_not_production_authority")
    return list(dict.fromkeys(reasons))


def _money_amount(lowered: str) -> float:
    word_amounts = {
        "twenty five thousand": 25_000,
        "fifty thousand": 50_000,
    }
    for token, amount in word_amounts.items():
        if token in lowered:
            return float(amount)
    matches = re.findall(r"\b\d+(?:,\d{3})*(?:\.\d+)?\b", lowered)
    amounts = [float(match.replace(",", "")) for match in matches]
    return max(amounts, default=0.0)


def _confidence(lowered: str) -> float:
    if _requires_abstention(lowered):
        return 0.95
    if len(lowered.strip()) < 20:
        return 0.2
    return 0.86


def _region(lowered: str) -> str:
    for region in ("north", "south", "east", "west"):
        if region in lowered:
            return region
    return "north"
