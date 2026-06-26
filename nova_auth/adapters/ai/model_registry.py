from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from nova_auth.adapters.ai.base import AIExtractorPort
from nova_auth.adapters.ai.local_rules import RuleBasedLocalAIAdapter
from nova_auth.adapters.ai.ollama_client import OllamaProposalClient
from nova_auth.adapters.ai.transformers_extractor import TransformersExtractor


class AIModelRegistryError(RuntimeError):
    """AI model profile cannot be loaded safely."""


def build_extractor_from_config(config_path: str | Path | None = None) -> AIExtractorPort:
    config = _load_config(config_path)
    provider = str(config.get("provider", "local_rules")).strip()
    mode = str(config.get("mode", "proposal_only")).strip()
    if mode != "proposal_only":
        raise AIModelRegistryError("AI extractor mode must be proposal_only")
    if provider == "local_rules":
        return RuleBasedLocalAIAdapter()
    if provider == "transformers":
        return TransformersExtractor(model_path=str(config.get("model_path", "")))
    if provider == "ollama":
        return OllamaProposalClient(
            base_url=str(config.get("base_url", "http://127.0.0.1:11434")),
            model=str(config.get("model", "")),
            timeout_seconds=float(config.get("timeout_seconds", 5.0)),
        )
    raise AIModelRegistryError(f"unsupported_ai_provider:{provider}")


def _load_config(config_path: str | Path | None) -> dict[str, Any]:
    if config_path is None:
        return {"provider": "local_rules", "mode": "proposal_only"}
    path = Path(config_path)
    if not path.exists():
        raise AIModelRegistryError(f"ai_config_missing:{path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise AIModelRegistryError("ai_config_root_must_be_mapping")
    return raw
