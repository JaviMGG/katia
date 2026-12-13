import type { ConnectionState, ProviderKind, UsageOperation, UsageOutcome } from '../../types/ai';

export const PROVIDER_KIND_LABELS: Record<ProviderKind, string> = {
  qwen: 'Qwen (DashScope, API compatible con OpenAI)',
  openai: 'OpenAI (Chat Completions)',
  ollama: 'Ollama (local)',
  openai_compatible: 'Compatible con OpenAI (URL propia)',
};

/** Hint shown under the base URL field. Qwen keys are bound to a region: the endpoint must match. */
export const PROVIDER_BASE_URL_HINTS: Record<ProviderKind, string> = {
  qwen: 'Por defecto, endpoint internacional de DashScope. La clave debe pertenecer a la misma región que el endpoint.',
  openai: 'Por defecto, https://api.openai.com/v1.',
  ollama: 'Por defecto, http://localhost:11434. Ollama corre en este equipo y no necesita clave.',
  openai_compatible:
    'Cualquier servidor compatible con Chat Completions. HTTPS obligatorio, salvo localhost.',
};

export const CONNECTION_LABELS: Record<ConnectionState, string> = {
  disabled: 'IA desactivada',
  no_provider: 'Sin proveedor',
  disconnected: 'Desconectado',
  invalid_response: 'Respuesta no válida',
  timeout: 'Tiempo de espera agotado',
  error: 'Error del proveedor',
  connected: 'Conectado',
};

export const OPERATION_LABELS: Record<UsageOperation, string> = {
  chat: 'Consulta',
  stream: 'Consulta en streaming',
  test: 'Prueba de conexión',
};

export const OUTCOME_LABELS: Record<UsageOutcome, string> = {
  success: 'Correcto',
  failed: 'Fallido',
  cancelled: 'Cancelado',
  timeout: 'Tiempo agotado',
};

export const INTERPRETATION_NOTICE =
  'Interpretación de IA. No es una detección verificada y no sustituye las comprobaciones técnicas.';
