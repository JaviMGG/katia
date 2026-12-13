import { Construction } from 'lucide-react';

import { Badge } from '../ui/Badge';
import { Card } from '../ui/Card';
import { EmptyState } from '../ui/EmptyState';
import { PageHeader } from '../ui/PageHeader';

/** Placeholder body for modules whose implementation is owned by another agent. */
export function PendingModule({ title, slug }: { title: string; slug: string }) {
  return (
    <div className="flex flex-col gap-4">
      <PageTitle title={title} />
      <Card>
        <EmptyState
          icon={Construction}
          title={title}
          description="Módulo pendiente de implementación"
          action={<Badge tone="neutral">Ruta: {slug}</Badge>}
        />
      </Card>
    </div>
  );
}

/** Kept for existing pages. Prefer PageHeader from components/ui for new code. */
export function PageTitle({ title, subtitle }: { title: string; subtitle?: string }) {
  return <PageHeader title={title} description={subtitle} />;
}
