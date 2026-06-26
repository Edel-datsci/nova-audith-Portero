from __future__ import annotations

import json
from importlib.util import find_spec
from pathlib import Path

from nova_auth.adapters.ai.base import AIAdapterProposal, AIClassifierPort


class EncoderClassifier(AIClassifierPort):
    """Optional local encoder classifier wrapper."""

    provider = "encoder_classifier"

    def __init__(self, *, model_dir: str | Path) -> None:
        self.model_dir = Path(model_dir)

    def propose_classification(
        self,
        *,
        text: str,
        domain: str,
    ) -> AIAdapterProposal:
        if not self.model_dir.exists():
            raise RuntimeError(f"encoder classifier model_dir missing:{self.model_dir}")
        if find_spec("sklearn") is None:
            raise RuntimeError(
                "scikit-learn extra is not installed; run pip install -e .[ai]"
            )
        content = {
            "confidence": 0.0,
            "candidate_evidence_type": None,
            "candidate_blast_tags": {},
            "domain": domain,
            "source_text": text,
            "abstention_reasons": ["encoder_classifier_training_not_loaded"],
        }
        return AIAdapterProposal(
            provider=self.provider,
            model=str(self.model_dir),
            content=content,
            confidence=0.0,
            raw_content=json.dumps(content, sort_keys=True),
            warnings=("encoder_classifier_placeholder_requires_training_artifact",),
        )
