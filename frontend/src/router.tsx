import { createHashRouter } from 'react-router-dom';

import { AppShell } from './components/layout/AppShell';
import { APP_ROUTES } from './routes';

/**
 * Hash router: the app is served from the Tauri custom protocol, where history-based
 * paths would 404 on reload. Each route in APP_ROUTES maps to one page.
 */
export const router = createHashRouter([
  {
    path: '/',
    element: <AppShell />,
    children: APP_ROUTES.map((route) => {
      const Page = route.component;
      return route.path === '/'
        ? { index: true, element: <Page /> }
        : { path: route.path.slice(1), element: <Page /> };
    }),
  },
]);
