import { useState } from 'react';

import { PageHeader } from '../../components/ui/PageHeader';
import { ResultLayout } from '../../components/result/ResultLayout';
import type { LinkRecord } from '../../types/link';
import { HistoryPanel } from './HistoryPanel';
import { QrPanel } from './QrPanel';
import { RecordDetailsView } from './RecordDetailsView';
import { UrlPanel } from './UrlPanel';

export default function LinkInspectorPage() {
  const [selected, setSelected] = useState<LinkRecord | null>(null);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title="Enlaces y QR"
        description="Comprueba un enlace o un código QR antes de usarlo. Un resultado sin señales no significa que sea seguro."
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <UrlPanel onAnalyzed={setSelected} />
        <QrPanel onAnalyzed={setSelected} />
      </div>

      {selected && (
        <section aria-label="Resultado seleccionado" className="flex flex-col gap-5">
          <ResultLayout
            result={selected.result}
            afterSummary={<RecordDetailsView record={selected} />}
          />
        </section>
      )}

      <HistoryPanel selectedId={selected?.id ?? null} onSelect={setSelected} />
    </div>
  );
}
