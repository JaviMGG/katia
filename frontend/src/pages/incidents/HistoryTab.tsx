import { History } from 'lucide-react';

import { EmptyState } from '../../components/ui/EmptyState';
import type { ChangeRecord } from '../../types/incidents';
import { formatDateTime } from '../../utils/format';
import { CHANGE_ACTION_LABELS, CHANGE_ENTITY_LABELS } from './labels';
import { Table, cellClass } from './shared';

/** Append-only modification history. Values are shown as stored; nothing is overwritten. */
export function HistoryTab({ history }: { history: ChangeRecord[] }) {
  return (
    <div className="flex min-w-0 flex-col gap-3">
      <p className="text-xs text-muted">
        Registro de solo anexado: cada cambio conserva el valor anterior y el nuevo.
      </p>
      {history.length === 0 ? (
        <EmptyState icon={History} title="Sin cambios registrados" />
      ) : (
        <Table
          headers={['Fecha (local)', 'Entidad', 'Acción', 'Campo', 'Anterior', 'Nuevo', 'Actor']}
        >
          {history.map((change) => (
            <tr key={change.id}>
              <td className={cellClass}>{formatDateTime(change.changed_at)}</td>
              <td className={cellClass}>
                {CHANGE_ENTITY_LABELS[change.entity_kind] ?? change.entity_kind}
              </td>
              <td className={cellClass}>{CHANGE_ACTION_LABELS[change.action] ?? change.action}</td>
              <td className={cellClass}>{change.field ?? '—'}</td>
              <td className={`${cellClass} max-w-xs break-words whitespace-pre-wrap`}>
                {change.old_value ?? '—'}
              </td>
              <td className={`${cellClass} max-w-xs break-words whitespace-pre-wrap`}>
                {change.new_value ?? '—'}
              </td>
              <td className={cellClass}>{change.actor}</td>
            </tr>
          ))}
        </Table>
      )}
    </div>
  );
}
