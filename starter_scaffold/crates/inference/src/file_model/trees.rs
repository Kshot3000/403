//! Scores feature vectors with a gradient boosted tree model.
//!
//! The model is trained with LightGBM and packed by
//! `ml_pipeline/file_model/pack.py`. Layout, little endian: `403TREE1`, alert
//! threshold (f32), feature count (u32), tree count (u32), then for each tree the
//! node count (u16), its nodes and its leaf values (f32, one more than the
//! nodes). A node is a feature (u16), a limit (f32) and two children (u16),
//! where the high bit marks a leaf.

const MAGIC: &[u8] = b"403TREE1";
const LEAF: u16 = 0x8000;

struct Node {
    feature: u16,
    limit: f32,
    children: [u16; 2],
}

struct Tree {
    nodes: Vec<Node>,
    leaves: Vec<f32>,
}

pub struct TreeModel {
    trees: Vec<Tree>,
    feature_count: usize,
    alert_threshold: f32,
}

impl TreeModel {
    /// Reads a packed model. `None` when it is damaged.
    pub fn parse(mut data: &[u8]) -> Option<Self> {
        let input = &mut data;
        if take(input, MAGIC.len())? != MAGIC {
            return None;
        }
        let alert_threshold = float(input)?;
        let feature_count = usize::try_from(u32::from_le_bytes(array(input)?)).ok()?;
        let tree_count = u32::from_le_bytes(array(input)?);
        let mut trees = Vec::new();
        for _ in 0..tree_count {
            trees.push(Tree::parse(input, feature_count)?);
        }
        input.is_empty().then_some(Self {
            trees,
            feature_count,
            alert_threshold,
        })
    }

    /// Risk from 0 (safe) to 1 (harmful).
    pub fn score(&self, features: &[f32]) -> Option<f32> {
        if features.len() != self.feature_count {
            return None;
        }
        let total: f64 = self
            .trees
            .iter()
            .map(|tree| f64::from(tree.value(features)))
            .sum();
        Some((1.0 / (1.0 + (-total).exp())) as f32)
    }

    pub fn alert_threshold(&self) -> f32 {
        self.alert_threshold
    }
}

impl Tree {
    fn parse(input: &mut &[u8], feature_count: usize) -> Option<Self> {
        let count = u16::from_le_bytes(array(input)?);
        let mut nodes = Vec::with_capacity(count.into());
        for index in 0..count {
            let feature = u16::from_le_bytes(array(input)?);
            let limit = float(input)?;
            let children = [
                u16::from_le_bytes(array(input)?),
                u16::from_le_bytes(array(input)?),
            ];
            // Children come after their parent, so a walk always ends.
            let valid = |child: u16| match child & LEAF {
                0 => child > index && child < count,
                _ => child & !LEAF <= count,
            };
            if usize::from(feature) >= feature_count || !children.into_iter().all(valid) {
                return None;
            }
            nodes.push(Node {
                feature,
                limit,
                children,
            });
        }
        let leaves = (0..=count).map(|_| float(input)).collect::<Option<_>>()?;
        Some(Self { nodes, leaves })
    }

    fn value(&self, features: &[f32]) -> f32 {
        let mut at = if self.nodes.is_empty() { LEAF } else { 0 };
        while at & LEAF == 0 {
            let node = &self.nodes[usize::from(at)];
            let right = features[usize::from(node.feature)] > node.limit;
            at = node.children[usize::from(right)];
        }
        self.leaves[usize::from(at & !LEAF)]
    }
}

fn take<'a>(input: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(length)?;
    *input = tail;
    Some(head)
}

fn array<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    take(input, N)?.try_into().ok()
}

fn float(input: &mut &[u8]) -> Option<f32> {
    Some(f32::from_le_bytes(array(input)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed(children: [u16; 2]) -> Vec<u8> {
        let mut data = MAGIC.to_vec();
        data.extend(0.9f32.to_le_bytes());
        data.extend(2u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(1u16.to_le_bytes());
        data.extend(5.0f32.to_le_bytes());
        data.extend(children.iter().flat_map(|child| child.to_le_bytes()));
        data.extend([-3.0f32, 3.0].iter().flat_map(|leaf| leaf.to_le_bytes()));
        data
    }

    #[test]
    fn follows_the_limit_and_applies_the_sigmoid() {
        let model = TreeModel::parse(&packed([LEAF, LEAF | 1])).unwrap();
        assert_eq!(model.alert_threshold(), 0.9);
        assert!((model.score(&[9.0, 5.0]).unwrap() - 0.047_425_87).abs() < 1e-6);
        assert!((model.score(&[0.0, 5.1]).unwrap() - 0.952_574_1).abs() < 1e-6);
        assert!(model.score(&[0.0]).is_none());
    }

    #[test]
    fn rejects_damaged_models() {
        let good = packed([LEAF, LEAF | 1]);
        assert!((0..good.len()).all(|end| TreeModel::parse(&good[..end]).is_none()));
        assert!(TreeModel::parse(&packed([0, LEAF])).is_none(), "loop");
        assert!(
            TreeModel::parse(&packed([LEAF, LEAF | 2])).is_none(),
            "missing leaf"
        );
    }
}
