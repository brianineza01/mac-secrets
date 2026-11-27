import { useEffect } from 'react'

// Edge lens for the glass: red bends sideways, green up and down, and the flat middle stays put.
const LENS_MAP = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100' preserveAspectRatio='none'%3E%3Cdefs%3E%3ClinearGradient id='x'%3E%3Cstop offset='0' stop-color='%23000'/%3E%3Cstop offset='1' stop-color='%23f00'/%3E%3C/linearGradient%3E%3ClinearGradient id='y' x2='0' y2='1'%3E%3Cstop offset='0' stop-color='%23000'/%3E%3Cstop offset='1' stop-color='%230f0'/%3E%3C/linearGradient%3E%3Cfilter id='b' x='-.2' y='-.2' width='1.4' height='1.4'%3E%3CfeGaussianBlur stdDeviation='2.5'/%3E%3C/filter%3E%3C/defs%3E%3Crect width='100' height='100' fill='url%28%23x%29'/%3E%3Crect width='100' height='100' fill='url%28%23y%29' style='mix-blend-mode:screen'/%3E%3Crect x='5' y='5' width='90' height='90' rx='5' fill='%23808000' filter='url%28%23b%29'/%3E%3C/svg%3E"

const CUBES: [number, number][] = [
  [22, 19],
  [66, 57],
]
const SPOKES = [0, 120, 240]

export function Backdrop() {
  // Only Chromium feeds SVG filters to backdrop-filter; Safari and Firefox keep the unbent glass.
  useEffect(() => {
    if ('userAgentData' in navigator) document.documentElement.dataset.lens = ''
  }, [])

  return (
    <svg className="backdrop" aria-hidden="true" focusable="false">
      <defs>
        <filter id="lens" x="0" y="0" width="1" height="1" primitiveUnits="objectBoundingBox" colorInterpolationFilters="sRGB">
          <feImage href={LENS_MAP} x="0" y="0" width="1" height="1" preserveAspectRatio="none" result="map" />
          <feDisplacementMap in="SourceGraphic" in2="map" scale="0.09" xChannelSelector="R" yChannelSelector="G" />
        </filter>
        <pattern id="iso-safes" width="88" height="76" patternUnits="userSpaceOnUse">
          <path className="iso-grid" d="M 0 38 L 44 0 L 88 38 L 44 76 Z" />
          {CUBES.map(([x, y]) => (
            <g key={`${x}-${y}`} transform={`translate(${x} ${y})`}>
              <polygon className="iso-top" points="0,-13.2 12,-6.6 0,0 -12,-6.6" />
              <polygon className="iso-side" points="-12,-6.6 0,0 0,13.2 -12,6.6" />
              <polygon className="iso-door" points="0,0 12,-6.6 12,6.6 0,13.2" />
              <polygon className="iso-bevel" points="1.8,1.1 10.2,-3.5 10.2,5.7 1.8,10.3" />
              <g transform="translate(6 3.3) skewY(-29) scale(0.86 1)">
                <circle className="iso-dial" r="3.5" />
                {SPOKES.map((a) => (
                  <line key={a} className="iso-spoke" x1="0" y1="0" x2="0" y2="-2.6" transform={`rotate(${a})`} />
                ))}
                <circle className="iso-hub" r="1.1" />
              </g>
            </g>
          ))}
        </pattern>
        <radialGradient id="room-light" cx="0.22" cy="0.12" r="0.9">
          <stop offset="0" className="light-in" />
          <stop offset="0.65" className="light-out" />
        </radialGradient>
      </defs>

      <rect className="wall" width="100%" height="100%" />
      <rect width="100%" height="100%" fill="url(#iso-safes)" />
      <rect width="100%" height="100%" fill="url(#room-light)" />
    </svg>
  )
}
