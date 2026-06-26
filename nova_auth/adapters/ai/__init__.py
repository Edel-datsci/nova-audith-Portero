"""Proposal-only AI runtime adapters.

These adapters are infrastructure code. Domain models must not import this package.
"""

from nova_auth.adapters.ai.base import (
    AIAdapterProposal,
    AIClassifierPort,
    AIExtractorPort,
    AIModelProposalRequest,
    AIModelProposalResponse,
    AIModelResponseError,
)
from nova_auth.adapters.ai.local_rules import RuleBasedLocalAIAdapter
from nova_auth.adapters.ai.model_registry import build_extractor_from_config

__all__ = [
    "AIAdapterProposal",
    "AIClassifierPort",
    "AIExtractorPort",
    "AIModelProposalRequest",
    "AIModelProposalResponse",
    "AIModelResponseError",
    "RuleBasedLocalAIAdapter",
    "build_extractor_from_config",
]
