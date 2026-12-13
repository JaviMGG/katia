import {
  BadgeCheck,
  Brain,
  Gauge,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
} from 'lucide-react';

import { Badge, type BadgeTone } from '../ui/Badge';
import {
  CONFIDENCE_LABELS,
  RISK_LABELS,
  VERDICT_LABELS,
  VERDICT_SHORT_LABELS,
} from '../../utils/labels';
import type { Confidence, RiskLevel, Verdict } from '../../types/result';

const VERDICT_TONE: Record<Verdict, BadgeTone> = {
  malicious_confirmed: 'danger',
  suspicious_heuristic: 'warning',
  no_known_detections: 'safe',
  not_analyzed: 'neutral',
  unknown: 'violet',
};

const VERDICT_ICON = {
  malicious_confirmed: ShieldAlert,
  suspicious_heuristic: ShieldQuestion,
  no_known_detections: ShieldCheck,
  not_analyzed: HelpCircle,
  unknown: HelpCircle,
} satisfies Record<Verdict, typeof ShieldAlert>;

export interface VerdictBadgeProps {
  verdict: Verdict;
  /** Show the full label instead of the short one. The full label is always in the tooltip. */
  full?: boolean;
}

/** Short verdict label (five distinct states). Full text is in the tooltip. */
export function VerdictBadge({ verdict, full = false }: VerdictBadgeProps) {
  const Icon = VERDICT_ICON[verdict];
  return (
    <Badge tone={VERDICT_TONE[verdict]} title={full ? undefined : VERDICT_LABELS[verdict]}>
      <Icon size={12} aria-hidden="true" />
      {full ? VERDICT_LABELS[verdict] : VERDICT_SHORT_LABELS[verdict]}
    </Badge>
  );
}

const CONFIDENCE_TONE: Record<Confidence, BadgeTone> = {
  confirmed: 'blue',
  heuristic: 'violet',
  ai_interpretation: 'fuchsia',
};

const CONFIDENCE_ICON = {
  confirmed: BadgeCheck,
  heuristic: Gauge,
  ai_interpretation: Brain,
} satisfies Record<Confidence, typeof BadgeCheck>;

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const Icon = CONFIDENCE_ICON[confidence];
  return (
    <Badge
      tone={CONFIDENCE_TONE[confidence]}
      title={
        confidence === 'ai_interpretation'
          ? 'Interpretación generada por IA. No es una detección verificada.'
          : undefined
      }
    >
      <Icon size={12} aria-hidden="true" />
      {CONFIDENCE_LABELS[confidence]}
    </Badge>
  );
}

const RISK_TONE: Record<RiskLevel, BadgeTone> = {
  unknown: 'neutral',
  low: 'safe',
  medium: 'warning',
  high: 'danger',
  critical: 'danger',
};

export function RiskBadge({ risk }: { risk: RiskLevel }) {
  return <Badge tone={RISK_TONE[risk]}>Riesgo {RISK_LABELS[risk].toLowerCase()}</Badge>;
}
