import type { RunStatus, StepKind, StepStatus } from '../../types/agents';

export const RUN_STATUS_LABELS: Record<RunStatus, string> = {
  running: 'En curso',
  completed: 'Completada',
  cancelled: 'Cancelada',
  failed: 'Fallida',
  iteration_limit: 'Límite de iteraciones',
  timeout: 'Tiempo de espera agotado',
  budget_exceeded: 'Presupuesto de tokens agotado',
};

export const STEP_KIND_LABELS: Record<StepKind, string> = {
  decision: 'Decisión',
  tool_call: 'Herramienta',
  delegation: 'Delegación',
  finish: 'Conclusión',
  error: 'Error de salida',
};

export const STEP_STATUS_LABELS: Record<StepStatus, string> = {
  ok: 'Correcto',
  refused: 'Rechazado por KATIA',
  failed: 'Fallido',
  cancelled: 'Cancelado',
  timeout: 'Tiempo agotado',
};

/** Error codes produced by the agents module, in Spanish. Unknown codes are shown as they are. */
export const ERROR_CODE_LABELS: Record<string, string> = {
  not_found: 'Herramienta desconocida',
  permission_denied: 'Permiso no concedido',
  confirmation_required: 'Requiere confirmación',
  invalid_input: 'Argumentos no válidos',
  loop_detected: 'Llamada repetida',
  invalid_model_output: 'Respuesta del modelo no válida',
  too_many_refusals: 'Demasiados rechazos',
  self_delegation: 'Delegación a sí mismo',
  unknown_role: 'Rol desconocido',
  delegation_depth: 'Profundidad de delegación excedida',
  unavailable: 'Herramienta o proveedor no disponible',
  timeout: 'Tiempo de espera agotado',
  cancelled: 'Cancelado',
  budget_exceeded: 'Presupuesto de tokens agotado',
  iteration_limit: 'Límite de iteraciones',
  output_too_large: 'Salida demasiado grande',
};

export function errorLabel(code: string | null): string | null {
  if (!code) {
    return null;
  }
  return ERROR_CODE_LABELS[code] ?? code;
}
