"""Prepare local copies for docs/USABILITY.md while keeping the database and originals in
place.
"""

import argparse
import csv
import hashlib
from pathlib import Path

IMAGES = Path(__file__).resolve().parents[1] / "images"


def sample_files():
    samples = {}
    for folder, names in (
        ("stock_public", ("I414DA01.bin", "I444GI04.bin", "I464SG03.bin")),
        ("stock_public_c166", ("I303CE05.bin",)),
    ):
        directory = IMAGES / folder
        with (directory / "inventory.csv").open(encoding="utf-8") as stream:
            expected = {row["file"]: row["sha256"] for row in csv.DictReader(stream)}
        for name in names:
            data = (directory / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != expected.get(name):
                raise ValueError(f"{name} не совпадает с описью")
            samples[name] = data
    samples["A.bin"] = bytes(512)
    samples["B.bin"] = bytes(271) + b"\x01\x03" + bytes(239)
    return samples


def prepare(target: Path):
    samples = sample_files()
    target.mkdir(mode=0o700)
    for name, data in samples.items():
        with (target / name).open("xb") as stream:
            stream.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="новая папка для одного участника")
    args = parser.parse_args()
    try:
        prepare(args.folder)
    except FileExistsError:
        parser.error("Папка или файл уже существуют. Выберите новую папку.")
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(f"Учебные файлы для проверки интерфейса без ЭБУ готовы в {args.folder}")
