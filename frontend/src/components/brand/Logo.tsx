import logoUrl from '../../assets/logo.png';
import { cn } from '../../utils/cn';

export interface LogoProps {
  /** Height and width of the logo image, in pixels. */
  size?: number;
  /** Renders the "KATIA" wordmark next to the image. */
  withWordmark?: boolean;
  className?: string;
}

export function Logo({ size = 32, withWordmark = false, className }: LogoProps) {
  return (
    <span className={cn('inline-flex items-center gap-2.5', className)}>
      <img
        src={logoUrl}
        alt="KATIA"
        width={size}
        height={size}
        decoding="async"
        className="shrink-0 rounded-lg object-cover"
        style={{
          width: size,
          height: size,
          boxShadow: '0 0 24px color-mix(in srgb, var(--color-electric) 25%, transparent)',
        }}
      />
      {withWordmark && <span className="text-sm font-semibold tracking-wider text-ink">KATIA</span>}
    </span>
  );
}
