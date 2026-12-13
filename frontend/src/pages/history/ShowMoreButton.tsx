import { Button } from '../../components/ui/Button';

/** Number of rows shown before the "Ver más" control. */
export const LIST_PREVIEW_SIZE = 5;

/** Toggle under a list. Renders nothing when the list fits in the preview. */
export function ShowMoreButton({
  total,
  expanded,
  onToggle,
}: {
  total: number;
  expanded: boolean;
  onToggle: () => void;
}) {
  if (total <= LIST_PREVIEW_SIZE) {
    return null;
  }
  return (
    <div className="mt-3 flex justify-center">
      <Button size="sm" variant="ghost" aria-expanded={expanded} onClick={onToggle}>
        {expanded ? 'Ver menos' : `Ver más (${total - LIST_PREVIEW_SIZE} más)`}
      </Button>
    </div>
  );
}
