"""A negative scalar address must not silently address the image tail."""
import pytest

from opencalib import cli, params


@pytest.mark.parametrize(("address", "width"), [(-1, 1), (-2, 2), (8, 1), (7, 2)])
def test_scalar_bounds_reject_read_and_write_without_mutation(address, width):
    slot = params.Slot(address, width, "raw")
    data = bytearray(range(8))
    with pytest.raises(ValueError, match="вне образа"):
        slot.read(data)
    with pytest.raises(ValueError, match="вне образа"):
        slot.write(data, 1)
    assert data == bytearray(range(8))


def test_info_reports_each_unavailable_scalar_on_truncated_identified_image(tmp_path, capsys):
    path = tmp_path / "truncated.bin"
    path.write_bytes(b"I303CE05" + bytes(24))
    assert cli.main(["info", str(path)]) == 2
    output = capsys.readouterr().out
    assert "Ind_FuelOff: НЕДОСТУПНО" in output
    assert "Ind_Vent: НЕДОСТУПНО" in output
    assert "Traceback" not in output
