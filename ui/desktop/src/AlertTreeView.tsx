import { useEffect, useState } from "react";
import { getAlertTree } from "./ipc/bridge";
import type { AlertRecord, AlertTree } from "./ipc/types";

function branches(tree: AlertTree, root: string | null) {
  const { nodes } = tree;
  if (!nodes.length || nodes.length > 64 || nodes[0].image_name !== root || nodes[0].parent !== null) {
    return null;
  }
  const children = nodes.map(() => [] as number[]);
  for (let i = 1; i < nodes.length; i++) {
    const parent = nodes[i].parent;
    if (parent === null || !Number.isInteger(parent) || parent < 0 || parent >= i) return null;
    children[parent].push(i);
  }
  function node(index: number): React.ReactNode {
    return (
      <li key={index}>
        <bdi>{nodes[index].image_name}</bdi>
        {children[index].length > 0 && <ul>{children[index].map(node)}</ul>}
      </li>
    );
  }
  return <ul aria-label="This program and what it started">{node(0)}</ul>;
}

export function AlertTreeView({ alert }: { alert: AlertRecord }) {
  const [open, setOpen] = useState(false);
  const [revision, refresh] = useState(0);
  const [tree, setTree] = useState<AlertTree | null>();
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setTree(undefined);
    getAlertTree(alert.id, alert.event_id)
      .then((result) => { if (!cancelled) setTree(result); })
      .catch(() => { if (!cancelled) setTree(null); });
    return () => { cancelled = true; };
  }, [open, alert.id, alert.event_id, revision]);

  const view = tree && branches(tree, alert.image_name);
  return (
    <section className="alert-tree" aria-label="Programs it started">
      <button className="btn small" type="button" aria-expanded={open} onClick={() => {
        setTree(undefined);
        setOpen(!open);
      }}>
        {open ? "Hide them" : "See what it started"}
      </button>
      {open && (
        <>
          <button className="btn small" type="button" disabled={tree === undefined}
            onClick={() => refresh(revision + 1)}>Refresh</button>
          <p role="status" className="meta">
            {tree === undefined ? "Looking…"
              : !view ? "403 no longer has this for the alert."
              : tree.partial ? "Some programs are missing from this list."
              : tree.nodes.length === 1 ? "It started nothing that is still running."
              : "These were running at the last check."}
          </p>
          {view}
        </>
      )}
    </section>
  );
}
