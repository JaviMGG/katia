import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Input } from '../../components/ui/Input';
import { Section } from '../../components/ui/Section';
import { inspectLink } from '../../services/link';
import type { LinkRecord } from '../../types/link';
import { ErrorNotice } from './ErrorNotice';
import { linkHistoryQueryKey } from './queries';

export function UrlPanel({ onAnalyzed }: { onAnalyzed: (record: LinkRecord) => void }) {
  const [url, setUrl] = useState('');
  const [remote, setRemote] = useState(false);
  const queryClient = useQueryClient();

  const mutation = useMutation({
    mutationFn: (input: { url: string; remote: boolean }) => inspectLink(input.url, input.remote),
    onSuccess: (record) => {
      onAnalyzed(record);
      void queryClient.invalidateQueries({ queryKey: linkHistoryQueryKey });
    },
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = url.trim();
    if (trimmed) {
      mutation.mutate({ url: trimmed, remote });
    }
  };

  return (
    <Card
      title="Analizar una URL"
      headingId="link-url-title"
      description="KATIA no abre el enlace por su cuenta."
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Input
          label="Enlace"
          name="url"
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          placeholder="https://ejemplo.com/ruta"
          autoComplete="off"
          spellCheck={false}
          hint="Si falta https://, se usa http:// solo en este análisis."
        />
        <Section title="Opciones avanzadas" defaultOpen={false}>
          <label className="flex items-start gap-3 text-sm text-ink-soft">
            <input
              type="checkbox"
              checked={remote}
              onChange={(event) => setRemote(event.target.checked)}
              className="mt-1 accent-electric"
            />
            <span>
              Seguir redirecciones. Tu equipo consulta el servidor del enlace para leer solo sus
              cabeceras. Las direcciones internas están bloqueadas.
            </span>
          </label>
        </Section>
        {mutation.error && <ErrorNotice error={mutation.error} />}
        <div>
          <Button type="submit" variant="primary" disabled={mutation.isPending || !url.trim()}>
            <Search size={16} aria-hidden="true" />
            {mutation.isPending ? 'Analizando…' : 'Analizar'}
          </Button>
        </div>
      </form>
    </Card>
  );
}
