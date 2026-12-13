import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ImagePlus, ScanLine } from 'lucide-react';
import { useState } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { command } from '../../services/tauri';
import { readQrCode } from '../../services/link';
import type { GrantedFile } from '../../types/app';
import type { LinkRecord } from '../../types/link';
import { ErrorNotice } from './ErrorNotice';
import { linkHistoryQueryKey } from './queries';

export function QrPanel({ onAnalyzed }: { onAnalyzed: (record: LinkRecord) => void }) {
  const [file, setFile] = useState<GrantedFile | null>(null);
  const [pickError, setPickError] = useState<unknown>(null);
  const queryClient = useQueryClient();

  const pick = useMutation({
    mutationFn: () => command('pick_file'),
    onSuccess: (granted) => {
      setPickError(null);
      if (granted) {
        setFile(granted);
      }
    },
    onError: (error: unknown) => setPickError(error),
  });

  const read = useMutation({
    mutationFn: (token: string) => readQrCode(token),
    onSuccess: (record) => {
      onAnalyzed(record);
      void queryClient.invalidateQueries({ queryKey: linkHistoryQueryKey });
    },
  });

  return (
    <Card
      title="Leer un código QR"
      headingId="link-qr-title"
      description="La imagen se lee en este equipo. Las URLs del código no se abren."
    >
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => pick.mutate()} disabled={pick.isPending}>
            <ImagePlus size={16} aria-hidden="true" />
            Seleccionar imagen
          </Button>
          {file && (
            <p className="text-sm text-ink-soft">
              Archivo: <span className="font-mono text-ink">{file.file_name}</span>
            </p>
          )}
        </div>
        {pickError !== null && <ErrorNotice error={pickError} />}
        <div>
          <Button
            variant="primary"
            disabled={!file || read.isPending}
            onClick={() => file && read.mutate(file.token)}
          >
            <ScanLine size={16} aria-hidden="true" />
            {read.isPending ? 'Leyendo…' : 'Leer código QR'}
          </Button>
        </div>
        {read.error && <ErrorNotice error={read.error} />}
      </div>
    </Card>
  );
}
