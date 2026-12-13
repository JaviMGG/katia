import { useState, type FormEvent } from 'react';

import { Button } from '../../components/ui/Button';
import { Card } from '../../components/ui/Card';
import { Section } from '../../components/ui/Section';
import { TextArea } from '../../components/ui/Input';
import { MAX_PASTED_BYTES } from '../../services/phishing';
import { KatiaCommandError, command } from '../../services/tauri';
import type { PhishingTextKind } from '../../types/phishing';
import { INPUT_KIND_LABELS } from './labels';

const TEXT_KINDS: PhishingTextKind[] = ['text', 'sms', 'conversation', 'url', 'headers'];

const KIND_HINTS: Record<PhishingTextKind, string> = {
  text: 'Pega el texto del mensaje tal cual lo recibiste.',
  sms: 'Pega el texto del SMS. No se comprueba el número remitente.',
  conversation: 'Pega un fragmento de la conversación. Cuanto más contexto, mejor.',
  url: 'Pega una o varias URLs, una por línea. Solo se comprueban los dominios y la forma; no se visita ningún enlace.',
  headers: 'Pega las cabeceras completas del correo (From, Received, Authentication-Results...).',
};

export interface InputPanelProps {
  pending: boolean;
  error: string | null;
  onAnalyzeText: (kind: PhishingTextKind, content: string) => void;
  onAnalyzeFile: (token: string) => void;
}

/** Input form: pasted content, or an EML file selected through the native dialog (backend side). */
export function InputPanel({ pending, error, onAnalyzeText, onAnalyzeFile }: InputPanelProps) {
  const [kind, setKind] = useState<PhishingTextKind>('text');
  const [content, setContent] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (content.trim().length === 0) {
      setLocalError('Pega algún contenido para analizar.');
      return;
    }
    if (new Blob([content]).size > MAX_PASTED_BYTES) {
      setLocalError('El texto supera el tamaño máximo de 512 KiB.');
      return;
    }
    setLocalError(null);
    onAnalyzeText(kind, content);
  }

  async function pickEml() {
    setLocalError(null);
    try {
      const granted = await command('pick_file');
      if (granted) {
        onAnalyzeFile(granted.token);
      }
    } catch (caught: unknown) {
      setLocalError(
        caught instanceof KatiaCommandError ? caught.message : 'No se pudo abrir el archivo.',
      );
    }
  }

  const shownError = localError ?? error;

  return (
    <Card title="Nuevo análisis" headingId="phishing-input">
      <form className="flex flex-col gap-4" onSubmit={submit}>
        <TextArea
          label="Mensaje o contenido"
          value={content}
          onChange={(event) => setContent(event.target.value)}
          placeholder="Pega aquí el mensaje…"
          rows={8}
          spellCheck={false}
          hint="Pega el texto tal como lo recibiste."
          error={shownError ?? undefined}
        />

        <Section
          title="Opciones avanzadas"
          defaultOpen={false}
          meta={`Tipo: ${INPUT_KIND_LABELS[kind]}`}
        >
          <div className="flex flex-col gap-1.5">
            <label htmlFor="phishing-kind" className="text-xs font-medium text-ink-soft">
              Tipo de contenido
            </label>
            <select
              id="phishing-kind"
              value={kind}
              onChange={(event) => setKind(event.target.value as PhishingTextKind)}
              className="w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink focus:border-electric-soft focus:outline-none"
            >
              {TEXT_KINDS.map((item) => (
                <option key={item} value={item}>
                  {INPUT_KIND_LABELS[item]}
                </option>
              ))}
            </select>
            <p className="text-xs text-muted">{KIND_HINTS[kind]}</p>
          </div>
        </Section>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <Button type="button" variant="secondary" onClick={pickEml} disabled={pending}>
            Abrir correo EML…
          </Button>
          <Button type="submit" variant="primary" disabled={pending}>
            {pending ? 'Analizando…' : 'Analizar'}
          </Button>
        </div>
        <p className="text-xs text-muted">
          El análisis es local. Los adjuntos de un EML no se abren ni se ejecutan.
        </p>
      </form>
    </Card>
  );
}
