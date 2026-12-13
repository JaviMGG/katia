import type { EntityKind, EntityRef, Relation } from '../../types/incidents';

export interface GraphNode {
  id: string;
  kind: EntityKind;
  value: string;
  x: number;
  y: number;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
}

export interface RelationGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

/** Stable key of an entity, used to deduplicate nodes. */
export function entityKey(ref: EntityRef): string {
  return `${ref.kind}:${ref.value}`;
}

/**
 * Lays out the active relations on a circle. Deterministic: the same relations always produce
 * the same positions. Removed relations are not drawn.
 */
export function buildRelationGraph(
  relations: Relation[],
  width: number,
  height: number,
): RelationGraph {
  const active = relations.filter((relation) => relation.removed === null);
  const keys: EntityRef[] = [];
  const seen = new Set<string>();
  for (const relation of active) {
    for (const ref of [relation.from, relation.to]) {
      const key = entityKey(ref);
      if (!seen.has(key)) {
        seen.add(key);
        keys.push(ref);
      }
    }
  }

  const centerX = width / 2;
  const centerY = height / 2;
  const radius = Math.max(0, Math.min(width, height) / 2 - 70);
  const nodes: GraphNode[] = keys.map((ref, index) => {
    const angle = keys.length === 1 ? 0 : (2 * Math.PI * index) / keys.length - Math.PI / 2;
    const isSingle = keys.length === 1;
    return {
      id: entityKey(ref),
      kind: ref.kind,
      value: ref.value,
      x: isSingle ? centerX : centerX + radius * Math.cos(angle),
      y: isSingle ? centerY : centerY + radius * Math.sin(angle),
    };
  });

  const edges: GraphEdge[] = active.map((relation) => ({
    id: relation.id,
    source: entityKey(relation.from),
    target: entityKey(relation.to),
    relation: relation.relation,
  }));

  return { nodes, edges };
}
