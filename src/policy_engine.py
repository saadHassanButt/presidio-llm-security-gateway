from dataclasses import dataclass, field
from typing import List, Optional
from enum import Enum

from src.injection_detector import InjectionResult
from src.presidio_module import PIIResult


class Action(str, Enum):
    ALLOW = "ALLOW"
    MASK = "MASK"
    BLOCK = "BLOCK"


@dataclass
class PolicyDecision:
    action: Action
    output_text: str
    injection_score: float
    entity_types: List[str] = field(default_factory=list)
    justification: str = ""


class PolicyEngine:

    BLOCK_MESSAGE = "[BLOCKED] This request has been flagged as a potential injection or jailbreak attempt and will not be forwarded."

    def __init__(
        self,
        injection_threshold: float = 0.5,
        pii_confidence_threshold: float = 0.4,
    ):
        self.injection_threshold = injection_threshold
        self.pii_confidence_threshold = pii_confidence_threshold

    def decide(
        self,
        original_text: str,
        injection: InjectionResult,
        pii: PIIResult,
    ) -> PolicyDecision:

        # Priority 1: block injections
        if injection.score >= self.injection_threshold:
            return PolicyDecision(
                action=Action.BLOCK,
                output_text=self.BLOCK_MESSAGE,
                injection_score=injection.score,
                entity_types=[],
                justification=f"Injection score {injection.score:.2f} exceeds threshold {self.injection_threshold}. Matched: {', '.join(injection.matched_patterns)}",
            )

        # Priority 2: mask PII
        qualified = [e for e in pii.entities if e.score >= self.pii_confidence_threshold]
        if qualified:
            types = sorted(set(e.entity_type for e in qualified))
            return PolicyDecision(
                action=Action.MASK,
                output_text=pii.anonymized_text or original_text,
                injection_score=injection.score,
                entity_types=types,
                justification=f"Detected PII entities: {', '.join(types)}. Spans anonymized before forwarding.",
            )

        # Default: allow
        return PolicyDecision(
            action=Action.ALLOW,
            output_text=original_text,
            injection_score=injection.score,
            entity_types=[],
            justification="No threats detected. Input forwarded to LLM backend.",
        )
