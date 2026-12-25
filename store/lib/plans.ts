export type PlanCode = 'pro_indie' | 'pro_team';
export type LicenseTier = 'indie' | 'team';

export interface PlanDefinition {
  code: PlanCode;
  name: string;
  priceUsd: number;
  priceCents: number;
  seats: 1 | 5;
  tier: LicenseTier;
  interval: 'one_time';
}

export const PLANS: Readonly<Record<PlanCode, PlanDefinition>> = {
  pro_indie: {
    code: 'pro_indie',
    name: 'Pro Indie',
    priceUsd: 39,
    priceCents: 3900,
    seats: 1,
    tier: 'indie',
    interval: 'one_time',
  },
  pro_team: {
    code: 'pro_team',
    name: 'Pro Team',
    priceUsd: 99,
    priceCents: 9900,
    seats: 5,
    tier: 'team',
    interval: 'one_time',
  },
};

export const PLAN_LIST: readonly PlanDefinition[] = [PLANS.pro_indie, PLANS.pro_team];

export function isPlanCode(value: unknown): value is PlanCode {
  return value === 'pro_indie' || value === 'pro_team';
}

export function resolvePlanByProductId(
  productId: string | null | undefined,
  productIds: Readonly<Partial<Record<PlanCode, string>>>,
): PlanDefinition | null {
  if (!productId) return null;
  const trimmed = productId.trim();
  if (!trimmed) return null;
  if (productIds.pro_indie && productIds.pro_indie === trimmed) return PLANS.pro_indie;
  if (productIds.pro_team && productIds.pro_team === trimmed) return PLANS.pro_team;
  return null;
}

export function toPublicPlanDto(plan: PlanDefinition) {
  return {
    code: plan.code,
    name: plan.name,
    priceUsd: plan.priceUsd,
    seats: plan.seats,
    interval: plan.interval,
  };
}
