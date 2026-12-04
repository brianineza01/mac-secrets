// A tiny deterministic property-testing helper with no dependencies.
// Runs are seeded (PROP_SEED overrides the default) so a failure reproduces exactly, and a failing
// input is shrunk before it is reported.

export type Rng = {
  float(): number
  int(min: number, max: number): number
  bool(chance?: number): boolean
  pick<T>(items: readonly T[]): T
}

export function mulberry32(seed: number): Rng {
  let state = seed >>> 0
  const float = () => {
    state = (state + 0x6d2b79f5) >>> 0
    let t = state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
  const int = (min: number, max: number) => min + Math.floor(float() * (max - min + 1))
  return {
    float,
    int,
    bool: (chance = 0.5) => float() < chance,
    pick: (items) => items[int(0, items.length - 1)],
  }
}

export type Gen<T> = {
  generate(rng: Rng, size: number): T
  shrink(value: T): Iterable<T>
}

const none = function* <T>(): Iterable<T> {}

export const constant = <T>(value: T): Gen<T> => ({ generate: () => value, shrink: none })

export const integer = (min: number, max: number): Gen<number> => ({
  generate: (rng) => rng.int(min, max),
  * shrink(value) {
    const target = min <= 0 && max >= 0 ? 0 : min
    if (value === target) return
    yield target
    const half = Math.trunc((value + target) / 2)
    if (half !== value && half !== target) yield half
    if (value - 1 >= min && value - 1 !== target) yield value - 1
  },
})

export const bool: Gen<boolean> = {
  generate: (rng) => rng.bool(),
  * shrink(value) {
    if (value) yield false
  },
}

export const oneOf = <T>(items: readonly T[]): Gen<T> => ({
  generate: (rng) => rng.pick(items),
  * shrink(value) {
    const index = items.indexOf(value)
    if (index > 0) yield items[0]
  },
})

// Picks one of several generators; shrinking tries the value's own generator first.
export const choice = <T>(...gens: Gen<T>[]): Gen<T> => ({
  generate: (rng, size) => rng.pick(gens).generate(rng, size),
  * shrink(value) {
    for (const gen of gens) yield* gen.shrink(value)
  },
})

export const map = <A, B>(gen: Gen<A>, to: (value: A) => B, from?: (value: B) => A): Gen<B> => ({
  generate: (rng, size) => to(gen.generate(rng, size)),
  * shrink(value) {
    if (!from) return
    for (const smaller of gen.shrink(from(value))) yield to(smaller)
  },
})

export function array<T>(item: Gen<T>, { min = 0, max = 12 }: { min?: number; max?: number } = {}): Gen<T[]> {
  return {
    generate(rng, size) {
      const length = rng.int(min, Math.max(min, Math.min(max, min + size)))
      return Array.from({ length }, () => item.generate(rng, size))
    },
    * shrink(value) {
      if (value.length > min) {
        yield value.slice(0, min)
        yield value.slice(0, Math.max(min, value.length >> 1))
        for (let i = 0; i < value.length; i++) {
          if (value.length - 1 >= min) yield [...value.slice(0, i), ...value.slice(i + 1)]
        }
      }
      for (let i = 0; i < value.length; i++) {
        for (const smaller of item.shrink(value[i])) yield [...value.slice(0, i), smaller, ...value.slice(i + 1)]
      }
    },
  }
}

export function uniqueArray<T>(item: Gen<T>, options: { min?: number; max?: number } = {}, key: (value: T) => unknown = (value) => value): Gen<T[]> {
  const unique = (values: T[]) => {
    const seen = new Set<unknown>()
    return values.filter((value) => !seen.has(key(value)) && seen.add(key(value)))
  }
  const base = array(item, options)
  return {
    generate: (rng, size) => {
      const max = options.max ?? 12
      const values = unique(base.generate(rng, size + 4)).slice(0, max)
      for (let attempt = 0; values.length < (options.min ?? 0) && attempt < 200; attempt++) {
        const extra = item.generate(rng, size)
        if (!values.some((value) => key(value) === key(extra))) values.push(extra)
      }
      return values
    },
    * shrink(value) {
      for (const smaller of base.shrink(value)) {
        const values = unique(smaller)
        if (values.length >= (options.min ?? 0)) yield values
      }
    },
  }
}

export function string(alphabet: string | readonly string[], { min = 0, max = 16 }: { min?: number; max?: number } = {}): Gen<string> {
  const chars = typeof alphabet === 'string' ? [...alphabet] : alphabet
  return map(array(oneOf(chars), { min, max }), (items) => items.join(''), (text) => [...text])
}

export function record<T extends Record<string, unknown>>(gens: { [K in keyof T]: Gen<T[K]> }): Gen<T> {
  const keys = Object.keys(gens) as (keyof T)[]
  return {
    generate(rng, size) {
      const out = {} as T
      for (const key of keys) out[key] = gens[key].generate(rng, size)
      return out
    },
    * shrink(value) {
      for (const key of keys) {
        for (const smaller of gens[key].shrink(value[key])) yield { ...value, [key]: smaller }
      }
    },
  }
}

// Raw bytes as numbers so they shrink like any array; wrap with `Uint8Array.from` where needed.
export const byteValue: Gen<number> = integer(0, 255)

export function bytes(options: { min?: number; max?: number } = {}): Gen<number[]> {
  return array(byteValue, { max: 24, ...options })
}

export type Options = { runs?: number; seed?: number; maxShrinks?: number }

export const DEFAULT_SEED = 0x5eed_c0de

export function seedFromEnv(fallback = DEFAULT_SEED): number {
  const raw = process.env.PROP_SEED
  return raw && Number.isFinite(Number(raw)) ? Number(raw) : fallback
}

async function fails<T>(property: (value: T) => unknown, value: T): Promise<unknown> {
  try {
    await property(value)
    return undefined
  } catch (error) {
    return error ?? new Error('property threw a falsy value')
  }
}

const show = (value: unknown) => JSON.stringify(value, (_, item) => (item instanceof Uint8Array ? { bytes: [...item] } : typeof item === 'bigint' ? String(item) : item))

// Runs `property` against `runs` generated inputs; the first failure is shrunk and rethrown with its seed.
export async function forAll<T>(name: string, gen: Gen<T>, property: (value: T) => unknown, options: Options = {}): Promise<void> {
  const { runs = 200, maxShrinks = 400 } = options
  const seed = options.seed ?? seedFromEnv()
  const rng = mulberry32(seed)
  for (let run = 0; run < runs; run++) {
    const size = Math.min(30, 1 + Math.floor((run * 30) / runs))
    const input = gen.generate(rng, size)
    const error = await fails(property, input)
    if (error === undefined) continue

    let smallest = input
    let smallestError = error
    let budget = maxShrinks
    for (let progress = true; progress && budget > 0;) {
      progress = false
      for (const candidate of gen.shrink(smallest)) {
        if (budget-- <= 0) break
        const candidateError = await fails(property, candidate)
        if (candidateError !== undefined) {
          smallest = candidate
          smallestError = candidateError
          progress = true
          break
        }
      }
    }
    const detail = smallestError instanceof Error ? smallestError.message : String(smallestError)
    throw new Error(`${name} failed on run ${run + 1}/${runs} (seed ${seed}; rerun with PROP_SEED=${seed})\ncounterexample: ${show(smallest)}\n${detail}`, { cause: smallestError })
  }
}
