import csv
import json
from pathlib import Path

INPUT_PATH = Path("data/processed/exposures_window.json")
OUTPUT_PATH = Path("data/processed/exposures.csv")

with INPUT_PATH.open() as f:
    exposures = json.load(f)

with OUTPUT_PATH.open("w", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=exposures[0].keys())
    writer.writeheader()
    writer.writerows(exposures)

print("rows written:", len(exposures))
print("saved:", OUTPUT_PATH)
