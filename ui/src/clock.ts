import { createContext, useContext } from 'react'

export const ClockContext = createContext(Date.now())

// Ticks once a second while an environment is unlocked, so countdowns need no server polling.
export const useClock = () => useContext(ClockContext)
