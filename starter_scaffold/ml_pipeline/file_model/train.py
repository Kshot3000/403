"""Train the file model. Usage: python train.py MODEL.txt FOLDER...

FOLDERs come from prepare.py. The six newest weeks are held back to choose the
alert threshold, so the model is judged on programs newer than those it learned from.
"""

import sys
from pathlib import Path

import lightgbm as lgb
import numpy as np

from columns import DLL_FLAG, KEPT

HELD_BACK_WEEKS = 6
TREES = 500
PARAMETERS = {
    "objective": "binary",
    "learning_rate": 0.08,
    "num_leaves": 255,
    "feature_fraction": 0.2,
    "bagging_fraction": 0.7,
    "bagging_freq": 1,
    "min_data_in_leaf": 40,
    "lambda_l2": 5,
    "bin_construct_sample_cnt": 100_000,
    "seed": 403,
    "verbose": -1,
}


class Week(lgb.Sequence):
    """The programs (not libraries) of one week, read from disk as needed."""

    batch_size = 8192

    def __init__(self, path: Path):
        self.features = np.load(path, mmap_mode="r")
        self.rows = np.flatnonzero(self.features[:, DLL_FLAG] == 0)
        labels = np.load(str(path).replace(".features.npy", ".labels.npy"))
        self.harmful, self.signatures = labels[self.rows].T

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, index):
        return np.asarray(self.features[self.rows[index]], np.float64)[..., KEPT]


def report(name: str, scores: np.ndarray, harmful: np.ndarray) -> None:
    safe = np.sort(scores[harmful == 0])[::-1]
    print(f"{name}: {len(safe)} safe, {(harmful == 1).sum()} harmful programs")
    for rate in (0.01, 0.001, 0.0002):
        threshold = safe[int(len(safe) * rate)]
        caught = (scores[harmful == 1] > threshold).mean()
        print(f"  {rate:.2%} false alarms: {caught:.1%} caught at threshold {threshold:.5f}")


def predict(model: lgb.Booster, weeks: list[Week]) -> tuple[np.ndarray, ...]:
    scores = np.concatenate([model.predict(week[np.arange(len(week))]) for week in weeks])
    return scores, *(np.concatenate(x) for x in zip(*((w.harmful, w.signatures) for w in weeks)))


def main() -> None:
    target, folders = sys.argv[1], sys.argv[2:]
    paths = [path for folder in folders for path in sorted(Path(folder).glob("*.features.npy"))]
    newest = sorted({path.name[:10] for path in paths})[-HELD_BACK_WEEKS:]
    training = [Week(path) for path in paths if path.name[:10] not in newest]
    held_back = [Week(path) for path in paths if path.name[:10] in newest]
    labels = np.concatenate([week.harmful for week in training])
    print(f"Training on {len(labels)} programs, {labels.mean():.0%} harmful")
    model = lgb.train(PARAMETERS, lgb.Dataset(training, labels, params=PARAMETERS), TREES)
    model.save_model(target)
    scores, harmful, signatures = predict(model, held_back)
    report("Newest weeks", scores, harmful)
    report("Newest weeks, unsigned", scores[signatures == 0], harmful[signatures == 0])


if __name__ == "__main__":
    main()
