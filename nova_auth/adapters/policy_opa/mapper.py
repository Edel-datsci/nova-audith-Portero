from __future__ import annotations

from typing import Any

from nova_auth.domain.models import (
    AuthorizationRequest,
    BlastClassificationResult,
    WarrantVerificationResult,
)


def build_policy_input(
    request: AuthorizationRequest,
    *,
    classification: BlastClassificationResult,
    verification: WarrantVerificationResult | None,
    policy_bundle_id: str,
) -> dict[str, Any]:
    warrant = request.warrant
    return {
        "schema_version": request.schema_version,
        "subject": request.subject.model_dump(mode="json", exclude_none=True),
        "action": {
            "id": request.action.action_id,
            "type": request.action.action_type,
            "class": classification.action_class,
            "registered": classification.registered_action_type,
            "blast_radius": classification.blast_radius,
            "required_tier": classification.required_tier,
            "scope": request.action.scope.model_dump(mode="json", exclude_none=True),
            "parameters": request.action.parameters,
            "classification_reasons": classification.reasons,
            "classification_obligations": classification.obligations,
            "policy_actions": classification.policy_actions,
        },
        "warrant": _map_warrant(warrant, verification),
        "context": request.context.model_dump(mode="json", exclude_none=True),
        "policy": {"bundle_id": request.context.policy_bundle_id or policy_bundle_id},
    }


def _map_warrant(warrant: object | None, verification: WarrantVerificationResult | None) -> dict[str, Any]:
    if warrant is None:
        return {"present": False}
    payload = warrant.model_dump(mode="json", exclude_none=True)
    payload.update(
        {
            "present": True,
            "signature_valid": bool(verification and verification.signature_valid),
            "revoked": bool(verification and verification.revoked),
            "expired": bool(verification and verification.expired),
            "issuer_authorized": bool(verification and verification.issuer_authorized),
            "verification_valid": bool(verification and verification.valid),
            "verification_reasons": verification.reasons if verification else ["verification_missing"],
        }
    )
    return payload
