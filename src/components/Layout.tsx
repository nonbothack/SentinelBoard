import { Outlet } from 'react-router-dom'
import { Sidebar } from '@/components/Sidebar'

export function Layout() {
  return (
    <div className="flex h-dvh overflow-hidden bg-bg-primary text-text-primary">
      <a
        href="#main-content"
        className="sr-only fixed left-16 top-2 z-50 bg-bg-secondary px-4 py-3 text-sm text-accent-primary focus:not-sr-only"
      >
        Skip to content
      </a>
      <Sidebar />
      <main id="main-content" tabIndex={-1} className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        <Outlet />
      </main>
    </div>
  )
}
