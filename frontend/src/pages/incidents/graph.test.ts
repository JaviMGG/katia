import { describe, expect, it } from 'vitest';

import type { Relation } from '../../types/incidents';
import { buildRelationGraph } from './graph';

function relation(
  id: string,
  from: [Relation['from']['kind'], string],
  to: [Relation['to']['kind'], string],
  removed = false,
): Relation {
  return {
    id,
    case_id: 'case',
    from: { kind: from[0], value: from[1] },
    to: { kind: to[0], value: to[1] },
    relation: 'resolves_to',
    note: '',
    created_at: '2026-12-01T10:00:00.000Z',
    removed: removed ? { at: '2026-12-02T10:00:00.000Z', reason: 'error' } : null,
  };
}

describe('buildRelationGraph', () => {
  it('deduplicates nodes and skips removed relations', () => {
    const graph = buildRelationGraph(
      [
        relation('a', ['domain', 'evil.example.com'], ['ip', '203.0.113.7']),
        relation('b', ['domain', 'evil.example.com'], ['ip', '198.51.100.2']),
        relation('c', ['domain', 'old.example.com'], ['ip', '192.0.2.1'], true),
      ],
      600,
      400,
    );
    expect(graph.nodes).toHaveLength(3);
    expect(graph.edges.map((edge) => edge.id)).toEqual(['a', 'b']);
  });

  it('keeps every node inside the drawing area', () => {
    const relations = Array.from({ length: 8 }, (_, index) =>
      relation(`r${index}`, ['ip', `10.0.0.${index}`], ['domain', `host${index}.example.com`]),
    );
    const width = 600;
    const height = 400;
    const graph = buildRelationGraph(relations, width, height);
    for (const node of graph.nodes) {
      expect(node.x).toBeGreaterThanOrEqual(0);
      expect(node.x).toBeLessThanOrEqual(width);
      expect(node.y).toBeGreaterThanOrEqual(0);
      expect(node.y).toBeLessThanOrEqual(height);
    }
  });

  it('centers a self-relation and is deterministic', () => {
    const self = buildRelationGraph(
      [relation('self', ['domain', 'loop.example.com'], ['domain', 'loop.example.com'])],
      300,
      200,
    );
    expect(self.nodes.map((node) => [node.x, node.y])).toEqual([[150, 100]]);
    expect(self.edges).toHaveLength(1);

    const first = buildRelationGraph(
      [relation('x', ['ip', '10.0.0.1'], ['ip', '10.0.0.2'])],
      300,
      200,
    );
    const second = buildRelationGraph(
      [relation('x', ['ip', '10.0.0.1'], ['ip', '10.0.0.2'])],
      300,
      200,
    );
    expect(first).toEqual(second);
  });
});
