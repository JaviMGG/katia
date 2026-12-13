import { buildRelationGraph } from './graph';
import type { Relation } from '../../types/incidents';
import { ENTITY_KIND_LABELS, RELATION_LABELS } from './labels';

const WIDTH = 720;
const HEIGHT = 420;
const LABEL_MAX = 28;

const NODE_FILL: Record<string, string> = {
  domain: '#38bdf8',
  ip: '#a78bfa',
  url: '#f0abfc',
  hash: '#fbbf24',
  file: '#34d399',
  event: '#f97316',
  case: '#e2e8f0',
};

function shorten(text: string): string {
  return text.length > LABEL_MAX ? `${text.slice(0, LABEL_MAX - 1)}…` : text;
}

/**
 * Relationship view: nodes on a circle, labelled edges. Plain SVG, no external resources.
 * Labels are rendered as text nodes, so user content is never interpreted as markup.
 */
export function RelationGraph({ relations }: { relations: Relation[] }) {
  const graph = buildRelationGraph(relations, WIDTH, HEIGHT);
  if (graph.nodes.length === 0) {
    return <p className="text-sm text-muted">Sin relaciones activas que dibujar.</p>;
  }
  const positions = new Map(graph.nodes.map((node) => [node.id, node]));
  const summary = `Grafo con ${graph.nodes.length} entidades y ${graph.edges.length} relaciones activas.`;

  return (
    <div className="flex flex-col gap-3">
      <svg
        role="img"
        aria-label={summary}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        className="w-full rounded-lg border border-line bg-surface"
      >
        <defs>
          <marker
            id="incident-arrow"
            viewBox="0 0 10 10"
            refX="10"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor" className="text-muted" />
          </marker>
        </defs>
        {graph.edges.map((edge) => {
          const from = positions.get(edge.source);
          const to = positions.get(edge.target);
          if (!from || !to) {
            return null;
          }
          const midX = (from.x + to.x) / 2;
          const midY = (from.y + to.y) / 2;
          return (
            <g key={edge.id}>
              <line
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke="currentColor"
                className="text-line-strong"
                strokeWidth={1.5}
                markerEnd="url(#incident-arrow)"
              />
              <text
                x={midX}
                y={midY - 4}
                textAnchor="middle"
                fontSize={11}
                fill="currentColor"
                className="text-muted"
              >
                {RELATION_LABELS[edge.relation as keyof typeof RELATION_LABELS] ?? edge.relation}
              </text>
            </g>
          );
        })}
        {graph.nodes.map((node) => (
          <g key={node.id}>
            <circle cx={node.x} cy={node.y} r={9} fill={NODE_FILL[node.kind] ?? '#cbd5e1'} />
            <text
              x={node.x}
              y={node.y + 24}
              textAnchor="middle"
              fontSize={11}
              fill="currentColor"
              className="text-ink"
            >
              <title>{`${ENTITY_KIND_LABELS[node.kind]}: ${node.value}`}</title>
              {shorten(node.value)}
            </text>
          </g>
        ))}
      </svg>
      <ul className="flex flex-wrap gap-3 text-xs text-muted" aria-label="Leyenda">
        {Object.entries(ENTITY_KIND_LABELS).map(([kind, label]) => (
          <li key={kind} className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className="inline-block h-2.5 w-2.5 rounded-full"
              style={{ backgroundColor: NODE_FILL[kind] }}
            />
            {label}
          </li>
        ))}
      </ul>
    </div>
  );
}
