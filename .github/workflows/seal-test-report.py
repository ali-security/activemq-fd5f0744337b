"""Print a surefire summary (totals per module, failures, every skipped test with its reason)."""
import glob
import xml.etree.ElementTree as ET
from collections import defaultdict

totals = defaultdict(lambda: [0, 0, 0, 0])  # module -> tests, failures, errors, skipped
skipped = []
failed = []
for path in sorted(glob.glob("**/target/surefire-reports/TEST-*.xml", recursive=True)):
    module = path.split("/target/")[0]
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        print(f"unparsable report {path}: {exc}")
        continue
    for case in root.iter("testcase"):
        name = f"{case.get('classname')}.{case.get('name')}"
        t = totals[module]
        t[0] += 1
        if case.find("skipped") is not None:
            t[3] += 1
            msg = case.find("skipped").get("message") or "@Ignore / assumption (no message)"
            if msg.startswith("got:"):
                msg = "JUnit Assume precondition false for this parameterization (" + msg + ")"
            skipped.append((name, msg))
        elif case.find("failure") is not None:
            t[1] += 1
            failed.append(name)
        elif case.find("error") is not None:
            t[2] += 1
            failed.append(name)

print("=" * 72)
print("SEAL TEST REPORT")
grand = [0, 0, 0, 0]
for module, (n, f, e, s) in sorted(totals.items()):
    print(f"{module}: tests={n} passed={n - f - e - s} failures={f} errors={e} skipped={s}")
    grand = [a + b for a, b in zip(grand, (n, f, e, s))]
n, f, e, s = grand
print(f"TOTAL: tests={n} passed={n - f - e - s} failures={f} errors={e} skipped={s}")
for name in failed:
    print(f"FAILED: {name}")
for name, msg in skipped:
    print(f"SKIPPED: {name} -- reason: {msg.strip().splitlines()[0][:160]}")
print("=" * 72)
