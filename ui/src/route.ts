import type { Selection } from './api'

export type View = 'secrets' | 'shares' | 'transfer' | 'activity' | 'generate' | 'vault'

const VIEWS: View[] = ['secrets', 'shares', 'transfer', 'activity', 'generate', 'vault']

export type Route = Selection & { view: View }

// The context lives in the address, like #/payments-api/prod/secrets, so a page survives a reload and
// switching project or environment keeps the page. Names can't hold "/", so segments never collide.
export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean).map((part) => {
    try {
      return decodeURIComponent(part)
    } catch {
      return ''
    }
  })
  const last = parts.at(-1) as View
  const view = VIEWS.includes(last) ? last : 'secrets'
  const context = VIEWS.includes(last) ? parts.slice(0, -1) : parts
  return { view, project: context[0] ?? '', env: context[0] ? context[1] ?? '' : '' }
}

export function routeHref({ view, project, env }: Route) {
  return '#/' + [project, project && env, view].filter(Boolean).map((part) => encodeURIComponent(part as string)).join('/')
}

export const sameRoute = (a: Route, b: Route) => a.view === b.view && a.project === b.project && a.env === b.env
