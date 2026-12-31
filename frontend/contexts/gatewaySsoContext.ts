import { createContext } from 'react'

// The server supplies this deployment setting before the first render.
export const GatewaySsoContext = createContext(false)
