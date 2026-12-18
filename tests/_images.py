"""Firmware image locations for tests.

Images live under images/ and stay outside Git. See images/README.md for the inventory.
Set OPENCALIB_IMAGES to use another directory. A hard-coded absolute path silently
skips the production build test when the directory moves.
"""

from __future__ import annotations

import os

DIR = os.environ.get("OPENCALIB_IMAGES") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "images")

STOCK = os.path.join(DIR, "I444GI04_stock.bin")
PROD = os.path.join(DIR, "I444GI04_EVRO2_track.bin")
DONOR = os.path.join(DIR, "I444GI04_donor_tune.bin")

# Related C166 families (M74K and Itelma M73). Images stay outside Git.
C166_DIR = os.path.join(DIR, "stock_public_c166")
