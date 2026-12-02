import { Skeleton } from '@/components/ui/skeleton'

interface StatCardProps {
  label: string
  description?: string
  value?: number
  loading?: boolean
  error?: boolean
}

export function StatCard({ label, description, value = 0, loading = false, error = false }: StatCardProps) {
  return (
    <section className="min-w-0 px-3 py-2 xl:px-4 xl:py-3" aria-label={label}>
      <div className="flex items-start justify-between gap-2 xl:block">
        <p className="text-xs text-text-secondary xl:text-sm">{label}</p>
        {loading ? (
          <Skeleton className="h-7 w-12 shrink-0 xl:my-2" />
        ) : error ? (
          <p
            className="shrink-0 font-mono text-xl xl:my-1 xl:text-2xl font-semibold text-text-secondary"
            aria-label="Unavailable"
          >
            —
          </p>
        ) : (
          <p className="shrink-0 font-mono text-xl xl:my-1 xl:text-2xl font-semibold tabular-nums">
            {value.toLocaleString()}
          </p>
        )}
      </div>
      {description && <p className="text-xs leading-relaxed text-text-secondary">{description}</p>}
    </section>
  )
}
