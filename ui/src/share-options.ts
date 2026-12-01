export function parseShareExpiry(input: string): string | undefined {
  const match = /^(\d+)\s*([mh])$/i.exec(input.trim())
  if (!match) return

  const minutes = Number(match[1]) * (match[2].toLowerCase() === 'h' ? 60 : 1)
  if (minutes > 0 && minutes <= 24 * 60) return `${minutes}m`
}
