"""Independent exact-oracle control for the trusted signer baseline."""
import json
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from exact_oracle import exact_safe_box_subtract
from models import Box5D, Policy, Rule

verdicts = []
for record in json.load(sys.stdin):
    rules = [Rule(row["prio"], row["action"], Box5D(*row["box"])) for row in record["rules"]]
    policy = Policy("Batch V trusted signer", tuple(Box5D(*box) for box in record["boxes"]))
    verdicts.append(exact_safe_box_subtract(rules, policy)[0])
print(json.dumps(verdicts))
