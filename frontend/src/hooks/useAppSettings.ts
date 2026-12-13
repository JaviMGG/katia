import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { command } from '../services/tauri';
import type { AppSettings } from '../types/app';

export const settingsQueryKey = ['settings'] as const;

export function useAppSettings() {
  return useQuery({
    queryKey: settingsQueryKey,
    queryFn: () => command('get_settings'),
  });
}

export function useSaveSettings() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (settings: AppSettings) => command('update_settings', { settings }),
    onSuccess: (saved) => {
      queryClient.setQueryData(settingsQueryKey, saved);
    },
  });
}
