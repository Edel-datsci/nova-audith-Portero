from __future__ import annotations

import json
from importlib.util import find_spec

from nova_auth.adapters.ai.base import AIAdapterProposal, AIExtractorPort


class TransformersExtractor(AIExtractorPort):
    """Optional transformers-backed extractor.

    The core install does not depend on transformers or torch. Construction succeeds so config can
    be parsed, but extraction fails with a clear message if optional dependencies/model path are
    unavailable.
    """

    provider = "transformers"

    def __init__(self, *, model_path: str) -> None:
        self.model_path = model_path

    def propose_extraction(
        self,
        *,
        text: str,
        source_type: str,
        domain: str,
        synthetic: bool,
    ) -> AIAdapterProposal:
        if find_spec("transformers") is None:
            raise RuntimeError(
                "transformers extra is not installed; run pip install -e .[ai] "
                "and provide a local model_path"
            )
        if not self.model_path.strip():
            raise RuntimeError("transformers model_path is required for proposal extraction")
        content = {
            "confidence": 0.0,
            "candidate_evidence_type": None,
            "candidate_blast_tags": {},
            "abstention_reasons": ["transformers_runtime_not_loaded_in_core_tests"],
            "source_type": source_type,
            "domain": domain,
            "synthetic": synthetic,
        }
        return AIAdapterProposal(
            provider=self.provider,
            model=self.model_path,
            content=content,
            confidence=0.0,
            raw_content=json.dumps(content, sort_keys=True),
            warnings=("transformers_adapter_placeholder_requires_trained_local_model",),
        )
