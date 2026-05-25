"""nuclei-autotriage: LLM triage for raw Nuclei findings (verdict + confidence + reason)."""

from .llm import LLMClient, LLMError
from .triage import Prompts, triage_finding

__version__ = "0.1.0"
__all__ = ["LLMClient", "LLMError", "Prompts", "triage_finding", "__version__"]
