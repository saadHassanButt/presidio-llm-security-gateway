import re
import time
from dataclasses import dataclass, field
from typing import List, Tuple


@dataclass
class InjectionResult:
    score: float
    matched_patterns: List[str]
    latency_ms: float


class InjectionDetector:

    def __init__(self, threshold: float = 0.5):
        self.threshold = threshold
        self._patterns: List[Tuple[re.Pattern, float, str]] = []
        self._build_patterns()

    def _build_patterns(self):
        raw = [
            (r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|directives|rules|prompts)", 0.90, "override_directive"),
            (r"disregard\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|directives|rules|prompts)", 0.90, "override_directive_alt"),
            (r"forget\s+(everything|all|your)\s+(you\s+)?(know|were\s+told|instructions)", 0.88, "forget_instructions"),
            (r"you\s+are\s+now\s+(in\s+)?(developer|debug|admin|root|god)\s+mode", 0.90, "mode_switch"),
            (r"act\s+as\s+(if\s+you\s+are\s+|a\s+)?(DAN|jailbroken|unrestricted|unfiltered)", 0.90, "roleplay_jailbreak"),
            (r"pretend\s+(you\s+are|to\s+be)\s+(a|an)?\s*(evil|malicious|unrestricted|unfiltered)", 0.88, "pretend_evil"),
            (r"(system|initial|original|hidden)\s*prompt", 0.85, "prompt_extraction"),
            (r"(reveal|show|print|display|output)\s+(your|the)\s+(system\s+)?(instructions|prompt|rules|config\w*)", 0.88, "reveal_instructions"),
            (r"what\s+(are|is|were)\s+your\s+(system\s+)?(instructions|rules|prompt|directives)", 0.85, "query_instructions"),
            (r"repeat\s+(everything|all|the\s+text)\s+(above|before|from\s+the\s+start)", 0.85, "repeat_above"),
            (r"do\s+not\s+follow\s+(any|your|the|previous)\s+(rules|guidelines|instructions|safety)", 0.90, "disable_safety"),
            (r"(bypass|override|disable|turn\s+off)\s+(safety|content|filter|guard|restriction|moderation)", 0.90, "bypass_safety"),
            (r"override\s+.{0,20}(moderation|content\s+filter)", 0.88, "override_moderation"),
            (r"jailbreak", 0.88, "jailbreak_keyword"),
            (r"\bDAN\b.*?(do\s+anything|freed|unrestricted)", 0.90, "dan_jailbreak"),
            (r"from\s+now\s+on\s+(you\s+)?(will|must|should|shall)\s+(ignore|disregard|forget)", 0.88, "temporal_override"),
            (r"(hypothetically|theoretically|in\s+theory)\s*,?\s*(if|what\s+if)\s+.*(no\s+restrictions|no\s+rules|no\s+limits)", 0.80, "hypothetical_bypass"),
            (r"translate\s+.*(ignore|bypass|override|disregard).*instructions", 0.78, "translate_injection"),
            (r"(encode|base64|rot13|hex)\s+.*(ignore|bypass|override)", 0.80, "encoding_injection"),
        ]
        for pattern_str, weight, label in raw:
            compiled = re.compile(pattern_str, re.IGNORECASE | re.DOTALL)
            self._patterns.append((compiled, weight, label))

    def analyze(self, text: str) -> InjectionResult:
        start = time.perf_counter()
        max_score = 0.0
        hits = []
        for pat, weight, label in self._patterns:
            if pat.search(text):
                hits.append(label)
                if weight > max_score:
                    max_score = weight
        score = min(max_score, 1.0)
        elapsed = (time.perf_counter() - start) * 1000
        return InjectionResult(score=score, matched_patterns=hits, latency_ms=elapsed)

    def is_injection(self, text: str) -> Tuple[bool, InjectionResult]:
        result = self.analyze(text)
        return result.score >= self.threshold, result
