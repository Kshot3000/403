"""Pack a LightGBM model into the format that 403 reads (inference/src/file_model/trees.rs).

Usage: python pack.py model.txt THRESHOLD file_model.bin
"""

import struct
import sys

import lightgbm as lgb
import numpy as np

from columns import FEATURE_COUNT, KEPT

LEAF = 0x8000


def limit(value: float) -> float:
    """The largest f32 at or below `value`, so f32 inputs take the same branch."""
    rounded = np.float32(value)
    return float(rounded if rounded <= value else np.nextafter(rounded, np.float32(-np.inf)))


def pack_tree(root: dict) -> bytes:
    nodes, leaves = [], []

    def visit(node: dict) -> int:
        if "leaf_value" in node:
            leaves.append(node["leaf_value"])
            return LEAF | (len(leaves) - 1)
        if node["decision_type"] != "<=" or node["missing_type"] not in ("None", "NaN"):
            raise ValueError("only plain numeric splits are supported")
        at = len(nodes)
        nodes.append(None)
        children = visit(node["left_child"]), visit(node["right_child"])
        nodes[at] = (int(KEPT[node["split_feature"]]), limit(node["threshold"]), *children)
        return at

    visit(root)
    body = b"".join(struct.pack("<HfHH", *node) for node in nodes)
    return struct.pack("<H", len(nodes)) + body + struct.pack(f"<{len(leaves)}f", *leaves)


def main() -> None:
    source, threshold, target = sys.argv[1:]
    sys.setrecursionlimit(10_000)
    trees = lgb.Booster(model_file=source).dump_model()["tree_info"]
    with open(target, "wb") as out:
        out.write(b"403TREE1" + struct.pack("<fII", float(threshold), FEATURE_COUNT, len(trees)))
        for tree in trees:
            out.write(pack_tree(tree["tree_structure"]))


if __name__ == "__main__":
    main()
