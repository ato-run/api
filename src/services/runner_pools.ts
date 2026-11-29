export const MANAGED_CPU_BASELINE_RUNNERS = 6;
export const MANAGED_CPU_BASELINE_POOL = "hetzner-cpu";
export const MANAGED_CPU_OVERFLOW_POOL = "hetzner-cpu-overflow";

export function isManagedCpuPool(poolId: string | null | undefined): boolean {
  return (
    poolId === MANAGED_CPU_BASELINE_POOL || poolId === MANAGED_CPU_OVERFLOW_POOL
  );
}
