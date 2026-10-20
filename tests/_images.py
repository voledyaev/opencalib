"""Где тесты берут образы прошивок.

Образы лежат в images/ репозитория (в git не попадают, опись -- в
images/README.md). Переменная OPENCALIB_IMAGES переносит их в другое место.
Абсолютный путь в чужой рабочий каталог здесь уже был и не годится: стоит
каталогу переехать, и тест боевой сборки молча превращается в пропуск.
"""

from __future__ import annotations

import os

DIR = os.environ.get("OPENCALIB_IMAGES") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "images")

STOCK = os.path.join(DIR, "I444GI04_stock.bin")
PROD = os.path.join(DIR, "I444GI04_EVRO2_track.bin")
DONOR = os.path.join(DIR, "I444GI04_donor_tune.bin")

# Родственные C166-семейства (М74к, М73 итэлмовской линии) -- в git не входят.
C166_DIR = os.path.join(DIR, "stock_public_c166")
