import { Link } from 'react-router-dom'
import type { Event as SecurityEvent } from '@/types/database'
import { formatRelativeTime } from '@/lib/format-time'

const severityClass: Record<SecurityEvent['severity'], string> = {
  critical: 'border-l-severity-critical',
  high: 'border-l-severity-high',
  medium: 'border-l-severity-medium',
  low: 'border-l-severity-low',
  info: 'border-l-severity-info',
}

export function RecentEventsList({ events }: { events: SecurityEvent[] }) {
  return (
    <section className="min-w-0" aria-labelledby="recent-events-title">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-border-panel pb-3">
        <h2 id="recent-events-title" className="text-sm font-semibold">
          Recent events
        </h2>
        <Link
          className="inline-flex min-h-6 items-center text-xs text-accent-primary hover:underline"
          to="/events"
        >
          View all events →
        </Link>
      </header>
      {events.length === 0 ? (
        <div className="py-6">
          <p className="text-sm font-medium">No events recorded yet</p>
          <p className="mt-2 text-sm text-text-secondary">Import telemetry to start reviewing activity.</p>
          <Link
            className="mt-3 inline-flex min-h-11 items-center text-sm text-accent-primary hover:underline"
            to="/events"
          >
            Open event feed →
          </Link>
        </div>
      ) : (
        <ul>
          {events.map((event) => (
            <li key={event.id} className="border-b border-border-subtle">
              <Link
                to={`/events?event=${encodeURIComponent(event.id)}`}
                className={`flex min-w-0 items-start gap-3 border-l-2 px-3 py-3 transition-colors hover:bg-bg-tertiary ${severityClass[event.severity]}`}
              >
                <span className="min-w-0 flex-1">
                  <span className="block break-words text-sm font-medium text-text-primary">
                    {event.title}
                  </span>
                  <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-secondary">
                    <span className="capitalize">{event.severity}</span>
                    {event.hostname && <span className="break-all font-mono">{event.hostname}</span>}
                    {event.is_sample && <span>Sample</span>}
                  </span>
                </span>
                <time
                  className="shrink-0 pt-0.5 font-mono text-xs text-text-secondary"
                  dateTime={event.event_time}
                  title={new Date(event.event_time).toLocaleString()}
                >
                  {formatRelativeTime(event.event_time)}
                </time>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
