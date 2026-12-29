"""Which EMBER feature version 3 columns the file model uses."""

import numpy as np

FEATURE_COUNT = 2472
"""Columns that 403 computes. EMBER adds signature and parser warning columns after these."""

KEPT = np.r_[0:2276, 2405:2437, 2439:2472]
"""Left out: export names (2276-2404) and two relocation flags (2437-2438)."""

DLL_FLAG = 739
"""1 for libraries. 403 only scores programs, so libraries are not used in training."""
