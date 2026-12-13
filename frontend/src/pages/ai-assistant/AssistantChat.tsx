import { useMutation } from '@tanstack/react-query';
import { useState, type ChangeEvent, type FormEvent } from 'react';

import { ConfidenceBadge } from '../../components/result/VerdictBadge';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { DetailsDisclosure } from '../../components/ui/DetailsDisclosure';
import { Section } from '../../components/ui/Section';
import { TextArea } from '../../components/ui/Input';
import { aiApi } from '../../services/ai';
import { KatiaCommandError } from '../../services/tauri';
import type { AiRequestInput, ProviderView, TransmissionPreview } from '../../types/ai';
import type { AnalysisResult } from '../../types/result';
import { parseAnalysisResult, MAX_ATTACHMENTS } from './attachments';
import { INTERPRETATION_NOTICE } from './labels';

interface Attached {
  key: number;
  name: string;
  result: AnalysisResult;
}

interface Turn {
  key: number;
  role: 'user' | 'assistant';
  text: string;
  tokens: number | null;
}

/**
 * Chat with the default provider. Nothing leaves the machine until the user has seen the exact
 * transmission preview and, for remote providers, confirmed it. Conversation text lives only in
 * this component: the backend stores usage and metadata, never the content.
 */
export function AssistantChat({ provider }: { provider: ProviderView }) {
  const [conversationId] = useState(() => crypto.randomUUID());
  const [nextKey, setNextKey] = useState(1);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [question, setQuestion] = useState('');
  const [attachments, setAttachments] = useState<Attached[]>([]);
  const [attachError, setAttachError] = useState<string | null>(null);
  const [preview, setPreview] = useState<{
    input: AiRequestInput;
    data: TransmissionPreview;
  } | null>(null);
  const [acknowledged, setAcknowledged] = useState(false);
  const [requestId, setRequestId] = useState<string | null>(null);
  const [streamText, setStreamText] = useState('');
  const [error, setError] = useState<string | null>(null);

  const buildInput = (): AiRequestInput => ({
    provider_id: provider.id,
    conversation_id: conversationId,
    question: question.trim(),
    attachments: attachments.map((item) => item.result),
  });

  const previewMutation = useMutation({
    mutationFn: (input: AiRequestInput) => aiApi.previewRequest(input),
    onSuccess: (data, input) => {
      setError(null);
      setAcknowledged(false);
      setPreview({ input, data });
    },
    onError: (err) => setError(messageOf(err)),
  });

  const sendMutation = useMutation({
    mutationFn: ({ input, confirmed }: { input: AiRequestInput; confirmed: boolean }) =>
      aiApi.sendMessage(input, confirmed, {
        onStarted: (id) => setRequestId(id),
        onDelta: (text) => setStreamText((current) => current + text),
      }),
    onSuccess: (answer, { input }) => {
      setTurns((current) => [
        ...current,
        { key: nextKey, role: 'user', text: input.question, tokens: null },
        { key: nextKey + 1, role: 'assistant', text: answer.content, tokens: answer.total_tokens },
      ]);
      setNextKey((key) => key + 2);
      setQuestion('');
      setPreview(null);
      setError(null);
    },
    onError: (err) => setError(messageOf(err)),
    onSettled: () => {
      setStreamText('');
      setRequestId(null);
    },
  });

  const sending = sendMutation.isPending;
  const previewIsCurrent = preview !== null && preview.input.question === question.trim();
  const budgetExceeded =
    previewIsCurrent &&
    preview !== null &&
    preview.data.session_tokens_used + preview.data.estimated_input_tokens >
      preview.data.session_token_budget;
  const canSend =
    previewIsCurrent &&
    !budgetExceeded &&
    !sending &&
    (!preview.data.requires_confirmation || acknowledged);

  async function attachFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (attachments.length >= MAX_ATTACHMENTS) {
      setAttachError(`Puedes adjuntar hasta ${MAX_ATTACHMENTS} resultados.`);
      return;
    }
    const parsed = parseAnalysisResult(await file.text());
    if (!parsed.ok) {
      setAttachError(parsed.error);
      return;
    }
    setAttachError(null);
    setAttachments((current) => [
      ...current,
      { key: nextKey, name: file.name, result: parsed.result },
    ]);
    setNextKey((key) => key + 1);
    setPreview(null);
  }

  function removeAttachment(key: number) {
    setAttachments((current) => current.filter((item) => item.key !== key));
    setPreview(null);
  }

  function reviewSend(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (question.trim() === '') {
      setError('Escribe una pregunta antes de revisar el envío.');
      return;
    }
    setError(null);
    previewMutation.mutate(buildInput());
  }

  function send() {
    if (!preview || !canSend) return;
    setError(null);
    sendMutation.mutate({
      input: preview.input,
      confirmed: acknowledged || !preview.data.requires_confirmation,
    });
  }

  function cancel() {
    if (requestId) {
      void aiApi.cancelRequest(requestId);
    }
  }

  function newConversation() {
    setTurns([]);
    setQuestion('');
    setPreview(null);
    setError(null);
  }

  const totalTokens = turns.reduce((sum, turn) => sum + (turn.tokens ?? 0), 0);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-panel/80 px-4 py-3">
        <p className="text-sm font-medium text-ink">Proveedor: {provider.label}</p>
        <Badge tone={provider.capabilities.local ? 'safe' : 'warning'}>
          {provider.capabilities.local
            ? 'Local: no sale de este equipo'
            : 'Externo: se envía a un servicio remoto'}
        </Badge>
        <div className="ml-auto">
          <DetailsDisclosure label="Ver detalles" hideLabel="Ocultar detalles">
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
              <dt className="text-muted">Modelo</dt>
              <dd className="text-ink">{provider.model}</dd>
              <dt className="text-muted">Tokens en esta conversación</dt>
              <dd className="text-ink">{totalTokens}</dd>
            </dl>
            <p className="mt-2 text-muted">{INTERPRETATION_NOTICE}</p>
            <p className="mt-1 text-muted">
              La conversación se muestra solo en esta pantalla. KATIA guarda el uso (tokens,
              proveedor, fecha), no el texto.
            </p>
          </DetailsDisclosure>
        </div>
      </div>

      <Section collapsible={false} title="Conversación" headingId="ai-conversation">
        <div className="flex flex-col gap-3" aria-live="polite">
          {turns.length === 0 && !sending && (
            <p className="text-sm text-muted">
              Haz una pregunta sobre un resultado de KATIA. Puedes adjuntar resultados guardados en
              formato JSON.
            </p>
          )}
          {turns.map((turn) => (
            <article
              key={turn.key}
              className={
                turn.role === 'user'
                  ? 'ml-auto max-w-[85%] rounded-lg border border-line bg-surface px-4 py-3 text-sm text-ink'
                  : 'max-w-[90%] rounded-lg border border-fuchsia/40 bg-fuchsia/5 px-4 py-3 text-sm text-ink'
              }
            >
              {turn.role === 'assistant' && (
                <div className="mb-2">
                  <ConfidenceBadge confidence="ai_interpretation" />
                </div>
              )}
              <p className="whitespace-pre-wrap">{turn.text}</p>
            </article>
          ))}
          {sending && (
            <article className="max-w-[90%] rounded-lg border border-fuchsia/40 bg-fuchsia/5 px-4 py-3 text-sm text-ink">
              <div className="mb-2">
                <ConfidenceBadge confidence="ai_interpretation" />
              </div>
              <p className="whitespace-pre-wrap">{streamText || 'Generando interpretación…'}</p>
            </article>
          )}
        </div>
      </Section>

      <Section collapsible={false} title="Tu pregunta" headingId="ai-question">
        <form
          className="flex flex-col gap-4"
          onSubmit={reviewSend}
          noValidate
          aria-label="Pregunta a la IA"
        >
          <TextArea
            label="Pregunta"
            value={question}
            maxLength={4000}
            disabled={sending}
            onChange={(event) => {
              setQuestion(event.target.value);
              setPreview(null);
            }}
            hint="No pegues contraseñas ni datos personales. Revisarás el texto exacto antes de enviarlo."
          />

          <Section
            title="Adjuntar resultados (opcional)"
            headingId="ai-attachments"
            defaultOpen={false}
            meta={attachments.length > 0 ? `${attachments.length} adjuntos` : undefined}
          >
            <div className="flex flex-col gap-2">
              <label htmlFor="ai-attachment" className="text-xs font-medium text-ink-soft">
                Resultados en JSON (máximo {MAX_ATTACHMENTS})
              </label>
              <input
                id="ai-attachment"
                type="file"
                accept="application/json,.json"
                disabled={sending || attachments.length >= MAX_ATTACHMENTS}
                onChange={(event) => void attachFile(event)}
                className="text-xs text-muted file:mr-3 file:rounded-lg file:border file:border-line-strong file:bg-panel-raised file:px-3 file:py-1.5 file:text-ink-soft"
              />
              {attachError && (
                <p role="alert" className="text-xs text-danger">
                  {attachError}
                </p>
              )}
              {attachments.length > 0 && (
                <ul className="flex flex-col gap-2">
                  {attachments.map((item) => (
                    <li
                      key={item.key}
                      className="flex items-center justify-between gap-3 rounded-lg border border-line bg-surface/60 px-3 py-2 text-xs"
                    >
                      <span className="min-w-0 truncate text-ink">
                        {item.name} · {item.result.tool} · {item.result.summary}
                      </span>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => removeAttachment(item.key)}
                        disabled={sending}
                      >
                        Quitar
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
              <p className="text-xs text-muted">
                Los resultados adjuntos se envían al proveedor. Antes de enviarlos verás su
                contenido exacto.
              </p>
            </div>
          </Section>

          <div className="flex flex-wrap items-center gap-3">
            <Button type="submit" variant="secondary" disabled={sending || question.trim() === ''}>
              Revisar envío
            </Button>
            {sending && (
              <Button variant="danger" onClick={cancel} disabled={!requestId}>
                Cancelar
              </Button>
            )}
            <Button variant="ghost" onClick={newConversation} disabled={sending}>
              Nueva conversación
            </Button>
          </div>
          {error && (
            <p role="alert" className="text-sm text-danger">
              {error}
            </p>
          )}
        </form>
      </Section>

      {preview && previewIsCurrent && (
        <Section
          collapsible={false}
          title={
            preview.data.requires_confirmation
              ? 'Revisa lo que se enviará a un servicio externo'
              : 'Revisa el envío'
          }
          headingId="ai-preview"
          description={preview.data.notice}
        >
          <div className="flex flex-col gap-4 text-sm">
            <p className="text-ink-soft">
              <span className="text-muted">Destino: </span>
              {preview.data.remote ? preview.data.endpoint_host : 'Este equipo'}
              <span className="text-muted"> · Resultados adjuntos: </span>
              {preview.data.attachment_count}
            </p>

            {budgetExceeded && (
              <p role="alert" className="text-xs text-danger">
                Esta petición superaría el presupuesto de tokens de la sesión. Inicia una nueva
                conversación o aumenta el presupuesto en Ajustes.
              </p>
            )}

            {preview.data.requires_confirmation && (
              <div>
                <p className="mb-2 text-xs font-medium text-ink-soft">
                  Contenido exacto que se enviará
                </p>
                <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg border border-line bg-surface p-3 font-mono text-xs text-ink">
                  {preview.data.payload}
                </pre>
              </div>
            )}

            <DetailsDisclosure label="Ver detalles del envío" hideLabel="Ocultar detalles">
              <dl className="grid gap-2 md:grid-cols-2">
                <div>
                  <dt className="text-muted">Proveedor</dt>
                  <dd className="text-ink">{preview.data.provider_label}</dd>
                </div>
                <div>
                  <dt className="text-muted">Modelo</dt>
                  <dd className="text-ink">{preview.data.model}</dd>
                </div>
                <div>
                  <dt className="text-muted">Redacción</dt>
                  <dd className="text-ink">
                    {preview.data.redaction_enabled
                      ? `Activa · ${preview.data.redaction.emails + preview.data.redaction.ip_addresses + preview.data.redaction.file_paths + preview.data.redaction.hashes + preview.data.redaction.api_keys} sustituciones`
                      : 'Desactivada'}
                  </dd>
                </div>
                <div>
                  <dt className="text-muted">Tokens de la sesión</dt>
                  <dd className="text-ink">
                    {preview.data.session_tokens_used} usados de {preview.data.session_token_budget}{' '}
                    · esta petición ≈ {preview.data.estimated_input_tokens}
                  </dd>
                </div>
              </dl>
              {!preview.data.requires_confirmation && (
                <pre className="mt-3 max-h-72 overflow-auto whitespace-pre-wrap rounded-lg border border-line bg-surface p-3 font-mono text-xs text-ink">
                  {preview.data.payload}
                </pre>
              )}
            </DetailsDisclosure>

            {preview.data.requires_confirmation && (
              <label className="flex items-start gap-3 text-xs text-ink">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={acknowledged}
                  onChange={(event) => setAcknowledged(event.target.checked)}
                />
                <span>
                  Confirmo que puedo enviar este contenido a {preview.data.endpoint_host} y que no
                  contiene datos que no deba compartir.
                </span>
              </label>
            )}

            <div>
              <Button variant="primary" onClick={send} disabled={!canSend}>
                {sending ? 'Enviando…' : 'Enviar al proveedor'}
              </Button>
            </div>
          </div>
        </Section>
      )}
    </div>
  );
}

function messageOf(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'No se pudo completar la operación de IA.';
}
