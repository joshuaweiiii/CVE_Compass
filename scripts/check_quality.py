import json
import sys
from collections import Counter
from pathlib import Path

ASSETS_PATH = "data/raw/synthetic/generated/assets500.json"
SOFTWARE_PATH = "data/raw/synthetic/generated/installed_software1396.json"
PATCHES_PATH = "data/raw/synthetic/generated/patches_records9773.json"
EXPOSURES_PATH = Path("data/processed/exposures_window.json")

DEVICE_TYPES = {"laptop", "workstation", "server", "virtual_machine"}
CRITICALITIES = {"low", "medium", "high"}
PATCH_STATUSES = {"open", "patched", "in_progress", "accepted_risk"}
PRIORITIES = {"done", "patch_now", "review"}

failures = []


def check(name, passed, detail=""):
    """Print PASS/FAIL for one rule and remember failures so every rule still runs."""
    print(("PASS" if passed else "FAIL"), name, detail if not passed else "")
    if not passed:
        failures.append(name)


def load(path):
    with open(path) as f:
        return json.load(f)


# ---------- synthetic company data (committed) ----------
assets = load(ASSETS_PATH)
software = load(SOFTWARE_PATH)
patches = load(PATCHES_PATH)

asset_ids = [a["asset_id"] for a in assets]
asset_id_set = set(asset_ids)

print("\n-- assets --")
check("500 assets", len(assets) == 500, f"got {len(assets)}")
check("asset_id is unique", len(asset_ids) == len(asset_id_set))
check("hostname is unique", len({a["hostname"] for a in assets}) == len(assets))
check("device_type is valid", {a["device_type"] for a in assets} <= DEVICE_TYPES)
check("business_criticality is valid", {a["business_criticality"] for a in assets} <= CRITICALITIES)
check("internet_exposed is true/false", all(isinstance(a["internet_exposed"], bool) for a in assets))

print("\n-- installed software --")
check("1,396 software rows", len(software) == 1396, f"got {len(software)}")
check("every software asset_id exists in assets", all(s["asset_id"] in asset_id_set for s in software))
check("no empty vendor/product/version", all(s["software_vendor"] and s["software_name"] and s["installed_version"] for s in software))
check(
    "installed_version is numeric dotted (e.g. 8.22.0)",
    all(part.isdigit() for s in software for part in s["installed_version"].split(".")),
)
software_keys = [(s["asset_id"], s["software_vendor"], s["software_name"]) for s in software]
check("one version per product per asset", len(software_keys) == len(set(software_keys)))

print("\n-- patch tickets --")
check("9,773 patch tickets", len(patches) == 9773, f"got {len(patches)}")
check("every patch asset_id exists in assets", all(p["asset_id"] in asset_id_set for p in patches))
check("patch_status is valid", {p["patch_status"] for p in patches} <= PATCH_STATUSES)
patch_keys = [(p["asset_id"], p["cve_id"]) for p in patches]
check("one ticket per asset + CVE", len(patch_keys) == len(set(patch_keys)))
check(
    "patched tickets have patched_timestamp, others don't",
    all((p["patch_status"] == "patched") == (p["patched_timestamp"] is not None) for p in patches),
)
check(
    "accepted_risk tickets have exception_reason, others don't",
    all((p["patch_status"] == "accepted_risk") == (p["exception_reason"] is not None) for p in patches),
)

# ---------- exposures output (local only, not committed) ----------
if EXPOSURES_PATH.exists():
    exposures = load(EXPOSURES_PATH)
    print("\n-- exposures --")
    check("18,056 exposures", len(exposures) == 18056, f"got {len(exposures)}")
    check("no empty asset_id or cve_id", all(e["asset_id"] and e["cve_id"] for e in exposures))
    check("every exposure asset_id exists in assets", all(e["asset_id"] in asset_id_set for e in exposures))
    exposure_keys = [(e["asset_id"], e["cve_id"], e["software_vendor"], e["software_name"]) for e in exposures]
    check("no duplicate asset + CVE + product", len(exposure_keys) == len(set(exposure_keys)))
    check("priority is valid", {e["priority"] for e in exposures} <= PRIORITIES)
    check("patch_status is valid", {e["patch_status"] for e in exposures} <= PATCH_STATUSES)
    check(
        "base_score is 0-10 when present",
        all(e["base_score"] is None or 0 <= e["base_score"] <= 10 for e in exposures),
    )
    check(
        "done if and only if patched",
        all((e["priority"] == "done") == (e["patch_status"] == "patched") for e in exposures),
    )
    check(
        "every patch_now is open, CRITICAL, internet-exposed, high criticality",
        all(
            e["patch_status"] == "open"
            and e["base_severity"] == "CRITICAL"
            and e["internet_exposed"] is True
            and e["business_criticality"] == "high"
            for e in exposures
            if e["priority"] == "patch_now"
        ),
    )
    print("\npriority counts:", dict(Counter(e["priority"] for e in exposures)))
else:
    print(f"\n-- exposures -- skipped ({EXPOSURES_PATH} not found; run match_window.py first)")

# ---------- result ----------
print()
if failures:
    print(f"{len(failures)} check(s) failed")
    sys.exit(1)
print("all checks passed")
