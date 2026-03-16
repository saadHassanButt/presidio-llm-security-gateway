from dataclasses import dataclass
from typing import Optional

from src.injection_detector import InjectionDetector, InjectionResult
from src.presidio_module import PresidioModule, PIIResult
from src.policy_engine import PolicyEngine, PolicyDecision, Action
from src.latency_monitor import LatencyMonitor, LatencyReport


@dataclass
class GatewayResponse:
    decision: PolicyDecision
    injection_result: InjectionResult
    pii_result: PIIResult
    latency: LatencyReport


class SecurityGateway:

    def __init__(
        self,
        injection_threshold: float = 0.5,
        pii_confidence_threshold: float = 0.4,
    ):
        self.detector = InjectionDetector(threshold=injection_threshold)
        self.presidio = PresidioModule(confidence_threshold=pii_confidence_threshold)
        self.policy = PolicyEngine(
            injection_threshold=injection_threshold,
            pii_confidence_threshold=pii_confidence_threshold,
        )

    def process(self, user_input: str) -> GatewayResponse:
        monitor = LatencyMonitor()

        with monitor.measure("injection_detection"):
            inj = self.detector.analyze(user_input)

        with monitor.measure("presidio_analysis"):
            pii = self.presidio.analyze(user_input)

        with monitor.measure("policy_decision"):
            decision = self.policy.decide(user_input, inj, pii)

        return GatewayResponse(
            decision=decision,
            injection_result=inj,
            pii_result=pii,
            latency=monitor.report,
        )
