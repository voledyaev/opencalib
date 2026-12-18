import subprocess
import sys
from pathlib import Path

import pytest

from opencalib.core import Firmware

ROOT = Path(__file__).resolve().parents[1]


def tool(name, *arguments):
    return subprocess.run([sys.executable, str(ROOT / "tools" / (name + "_usability_trial.py")),
                           *map(str, arguments)], capture_output=True, text=True, check=False)


@pytest.fixture
def trial(tmp_path):
    required = ("stock_public/I414DA01.bin", "stock_public/I444GI04.bin",
                "stock_public/I464SG03.bin", "stock_public_c166/I303CE05.bin")
    if not all((ROOT / "images" / name).is_file() for name in required):
        pytest.skip("нет заводского корпуса")
    folder = tmp_path / "trial"
    prepared = tool("prepare", folder)
    assert prepared.returncode == 0, prepared.stderr
    return folder


def test_check_results_and_preserve_inputs(trial):
    originals = {p: p.read_bytes() for p in trial.iterdir()}
    source = trial / "I444GI04.bin"
    manual, scenario = trial / "manual.bin", trial / "scenario.bin"
    for path in (manual, scenario):
        firmware = Firmware.load(source)
        firmware.set_param("Ind_Vent", [None, 103])
        firmware.save(path)
    result = tool("check", trial, "--manual", manual, "--scenario", scenario)
    assert result.returncode == 0, result.stderr
    assert "Пороги 98 и 103" in result.stdout
    assert all(path.read_bytes() == data for path, data in originals.items())
    # Independent paths may point to the same inode, even with different names.
    alias = trial / "linked.bin"
    alias.hardlink_to(manual)
    assert tool("check", trial, "--manual", manual, "--scenario", alias).returncode == 1
    scenario.write_bytes(source.read_bytes())
    result = tool("check", trial, "--manual", manual, "--scenario", scenario)
    assert result.returncode == 1 and "Сценарий: SHA-256" in result.stderr


def test_inputs_only_and_bad_source(trial):
    result = tool("check", trial)
    assert result.returncode == 0 and "не указаны" in result.stdout
    assert tool("check", trial, "--manual", trial / "A.bin").returncode == 1
    (trial / "B.bin").write_bytes((trial / "A.bin").read_bytes())
    result = tool("check", trial)
    assert result.returncode == 1 and "B.bin" in result.stderr
    assert (trial / "B.bin").read_bytes() == bytes(512)
