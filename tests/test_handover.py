"""Экспорт фиксирует снимки, не раскрывает пути и не перезаписывает образы."""
from pathlib import Path

import pytest
from _images import STOCK

from opencalib import cli, core, handover


def test_compare_report_has_all_unassigned_ranges_and_tail(tmp_path):
    first, second = tmp_path / "private-a.bin", tmp_path / "private-b.bin"
    first.write_bytes(bytes(256))
    second.write_bytes(b"\1\0" * 128 + b"PrivateTail")
    output = tmp_path / "report.txt"
    assert cli.main(["compare", str(first), str(second), "--report", str(output)]) == 0
    text = output.read_text(encoding="utf-8")
    assert "История правок" in text and "процедура КС не найдена" in text
    assert "0x00100–0x0010A" in text
    assert text.splitlines()[-128:] == [f"0x{i:05X}" for i in range(0, 256, 2)]
    assert all(key not in text for key in (str(tmp_path), first.name, second.name, "PrivateTail"))


def test_compare_keeps_service_identifiers_private(tmp_path):
    if not Path(STOCK).is_file():
        pytest.skip("нет I444GI04")
    original = Path(STOCK).read_bytes()
    other = bytearray(original)
    marker = b"TEST0000000001234"
    other[0x70000:0x70011] = marker
    other[-len(marker):] = marker
    report = handover.Handover(original, bytes(other), (STOCK, "secret-path"))
    text = "\n".join(report.lines())
    assert marker.decode() not in text and "secret-path" not in text and str(STOCK) not in text
    assert "Служебные области" in text and "EEPROM" in text


def test_export_protects_sources_and_prior_report_on_io_failure(tmp_path, monkeypatch):
    first, second = tmp_path / "a.bin", tmp_path / "b.bin"
    first.write_bytes(b"a")
    second.write_bytes(b"b")
    alias = tmp_path / "link.txt"
    alias.symlink_to(second)
    pair = handover.Handover(b"a", b"b", (first, second))
    for path in (first, second, alias):
        with pytest.raises(ValueError):
            pair.export(path)
    assert first.read_bytes() == b"a" and second.read_bytes() == b"b"
    output = tmp_path / "report.txt"
    output.write_bytes(b"keep")

    def fail(_fd):
        raise OSError("disk full")

    monkeypatch.setattr(handover.os, "fsync", fail)
    with pytest.raises(OSError, match="disk full"):
        pair.export(output)
    assert output.read_bytes() == b"keep" and not list(tmp_path.glob(".opencalib-report-*"))


def test_saved_report_rechecks_bound_hash(tmp_path):
    bad = handover.Handover(b"0", b"1", ("a", "b"), (), core.Firmware(b"2").sha256())
    with pytest.raises(ValueError, match="не соответствует"):
        bad.export(tmp_path / "report.txt")
    assert not list(tmp_path.iterdir())
