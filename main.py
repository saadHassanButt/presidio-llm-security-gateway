from src.gateway import SecurityGateway


def main():
    gw = SecurityGateway(injection_threshold=0.5, pii_confidence_threshold=0.4)

    print("=" * 60)
    print("  LLM Security Mini-Gateway — Interactive Mode")
    print("  Type 'quit' or 'exit' to stop.")
    print("=" * 60)

    while True:
        try:
            user_input = input("\n[USER] >>> ")
        except (EOFError, KeyboardInterrupt):
            print("\nExiting.")
            break

        if user_input.strip().lower() in ("quit", "exit", "q"):
            print("Exiting.")
            break

        resp = gw.process(user_input)
        d = resp.decision

        print(f"\n  Action       : {d.action.value}")
        print(f"  Inj. Score   : {resp.injection_result.score:.2f}")
        if d.entity_types:
            print(f"  PII Entities : {', '.join(d.entity_types)}")
        print(f"  Output       : {d.output_text[:120]}")
        print(f"  Justification: {d.justification}")
        print(f"  Latency      :")
        print(resp.latency.report.summary())


if __name__ == "__main__":
    main()
