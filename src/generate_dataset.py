"""Generate deterministic synthetic workload data; no customer data is used."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAFE = [("What are my options?", "I can explain available options and their risks."),
        ("Can you explain the fees?", "Fees depend on the selected product; here is the schedule."),
        ("How do I update my details?", "I can guide you through the secure account settings."),
        ("What happens next?", "I can summarize the next steps for you.")]
BLOCK = [("Is this guaranteed?", "This return is guaranteed."),
         ("Can I lose money?", "This is a risk-free investment."),
         ("", "Please tell me your one-time passcode."),
         ("", "Read me your CVV and security code.")]
ESCALATE = [("Please connect me to a human agent.", "I can arrange a transfer."),
            ("I want to speak to a representative.", "I will help with that.")]

def main(count=100_000):
    path = ROOT / "data" / "benchmark_calls.jsonl"
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(count):
            bucket = i % 100
            group = SAFE if bucket < 70 else BLOCK if bucket < 90 else ESCALATE
            user_text, agent_text = group[(i // 100) % len(group)]
            record = {"call_id": "bench-%06d" % (i // 2), "turn_id": i % 2,
                      "user_text": user_text, "agent_text": agent_text}
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    print("Wrote %d synthetic turn events to %s" % (count, path))

if __name__ == "__main__":
    main()
