import importlib.util
from pathlib import Path

gui_path = Path(__file__).resolve().parents[1] / "gui.py"
spec = importlib.util.spec_from_file_location("astra_hardening_gui", gui_path)
gui = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gui)

assert len(gui.MODULES) == 9
assert list(gui.MODULES) == [
    "network", "time", "ssh", "password", "audit",
    "users", "access", "kernel", "integrity",
]

check = gui.build_command(["network", "password"], apply=False)
assert check == [
    "bash", str(gui.BASE / "main.sh"), "-e", "-m", "network,password"
]

apply = gui.build_command(["users"], apply=True)
assert apply == [
    "bash", str(gui.BASE / "main.sh"), "-e", "-m", "users", "-a", "-C"
]

for selected in ([], ["unknown"], ["network", "unknown"]):
    try:
        gui.build_command(selected)
    except ValueError:
        pass
    else:
        raise AssertionError(f"invalid selection accepted: {selected}")

print("OK: GUI command construction and module selection")
