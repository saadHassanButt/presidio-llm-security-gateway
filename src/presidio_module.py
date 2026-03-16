import re
import time
from dataclasses import dataclass
from typing import List, Optional

from presidio_analyzer import (
    AnalyzerEngine,
    PatternRecognizer,
    Pattern,
    RecognizerResult,
    RecognizerRegistry,
)
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine


@dataclass
class PIIResult:
    entities: List[RecognizerResult]
    analysis_latency_ms: float
    anonymized_text: Optional[str] = None
    anonymization_latency_ms: float = 0.0


# ── Custom Recognizer 1: API Key ──────────────────────────────────────
class ApiKeyRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("openai_key", r"sk-[A-Za-z0-9]{10,}", 0.85),
        Pattern("generic_api_key", r"(?:api[_-]?key|token|secret)[:\s=]+[A-Za-z0-9\-_]{16,}", 0.75),
    ]
    CONTEXT = ["api", "key", "token", "secret", "authorization", "bearer", "credential"]

    def __init__(self):
        super().__init__(
            supported_entity="API_KEY",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="ApiKeyRecognizer",
        )


# ── Custom Recognizer 2: Employee ID ──────────────────────────────────
class EmployeeIdRecognizer(PatternRecognizer):
    PATTERNS = [
        Pattern("emp_id", r"EMP-\d{3,}", 0.90),
    ]
    CONTEXT = ["employee", "emp", "staff", "id", "worker", "personnel"]

    def __init__(self):
        super().__init__(
            supported_entity="EMPLOYEE_ID",
            patterns=self.PATTERNS,
            context=self.CONTEXT,
            supported_language="en",
            name="EmployeeIdRecognizer",
        )


# ── Custom Recognizer 3: Context-Aware Phone ─────────────────────────
class ContextAwarePhoneRecognizer(PatternRecognizer):
    PHONE_PATTERNS = [
        Pattern("pk_mobile", r"0\d{10}", 0.60),
        Pattern("intl_phone", r"\+\d{1,3}[\s\-]?\d{7,12}", 0.60),
    ]
    PHONE_CONTEXT = ["call", "phone", "contact", "reach", "dial", "mobile", "number", "whatsapp", "cell"]
    CONTEXT_BOOST = 0.15
    CONTEXT_WINDOW = 60

    def __init__(self):
        super().__init__(
            supported_entity="PHONE_NUMBER",
            patterns=self.PHONE_PATTERNS,
            context=self.PHONE_CONTEXT,
            supported_language="en",
            name="ContextAwarePhoneRecognizer",
        )

    def analyze(self, text, entities, nlp_artifacts=None, regex_flags=None):
        results = super().analyze(text, entities, nlp_artifacts, regex_flags)
        boosted = []
        lower = text.lower()
        for r in results:
            start_window = max(0, r.start - self.CONTEXT_WINDOW)
            end_window = min(len(text), r.end + self.CONTEXT_WINDOW)
            window = lower[start_window:end_window]
            for kw in self.PHONE_CONTEXT:
                if kw in window:
                    r.score = min(r.score + self.CONTEXT_BOOST, 1.0)
                    break
            boosted.append(r)
        return boosted


# ── Analyzer wrapper ──────────────────────────────────────────────────
class PresidioModule:

    def __init__(self, confidence_threshold: float = 0.4):
        self.confidence_threshold = confidence_threshold
        self.analyzer = self._build_analyzer()
        self.anonymizer = AnonymizerEngine()

    def _build_analyzer(self) -> AnalyzerEngine:
        nlp_engine = self._load_nlp_engine()
        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(nlp_engine=nlp_engine)
        registry.add_recognizer(ApiKeyRecognizer())
        registry.add_recognizer(EmployeeIdRecognizer())
        registry.add_recognizer(ContextAwarePhoneRecognizer())
        return AnalyzerEngine(registry=registry, nlp_engine=nlp_engine)

    @staticmethod
    def _load_nlp_engine():
        import spacy
        from presidio_analyzer.nlp_engine import SpacyNlpEngine

        # Try named models first (best NER quality)
        for model in ("en_core_web_lg", "en_core_web_sm", "en_core_web_md"):
            try:
                spacy.load(model)
                engine = SpacyNlpEngine(models=[{"lang_code": "en", "model_name": model}])
                engine.load()
                print(f"[presidio] loaded spaCy model: {model}")
                return engine
            except Exception:
                continue

        # Fallback: blank English pipeline — no NER, but regex recognizers still work
        print("[presidio] no spaCy model installed, using blank('en') fallback")
        print("[presidio] PERSON entity detection disabled — install en_core_web_sm for full coverage")
        nlp = spacy.blank("en")
        engine = SpacyNlpEngine(models=[{"lang_code": "en", "model_name": "en"}])
        # Monkey-patch the loaded models dict so the engine doesn't try to download
        engine.nlp = {"en": nlp}
        return engine

    def analyze(self, text: str) -> PIIResult:
        t0 = time.perf_counter()
        entities = self.analyzer.analyze(
            text=text,
            language="en",
            score_threshold=self.confidence_threshold,
        )
        analysis_ms = (time.perf_counter() - t0) * 1000

        anon_text = None
        anon_ms = 0.0
        if entities:
            t1 = time.perf_counter()
            anon_result = self.anonymizer.anonymize(
                text=text,
                analyzer_results=entities,
            )
            anon_text = anon_result.text
            anon_ms = (time.perf_counter() - t1) * 1000

        return PIIResult(
            entities=entities,
            analysis_latency_ms=analysis_ms,
            anonymized_text=anon_text,
            anonymization_latency_ms=anon_ms,
        )
