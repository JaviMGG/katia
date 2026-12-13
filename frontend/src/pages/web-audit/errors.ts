import { KatiaCommandError } from '../../services/tauri';

/** Spanish message for a failed command. Backend messages never contain paths or secrets. */
export function errorMessage(error: unknown): string {
  if (error instanceof KatiaCommandError) {
    return error.message;
  }
  return 'No se pudo completar la operación.';
}
