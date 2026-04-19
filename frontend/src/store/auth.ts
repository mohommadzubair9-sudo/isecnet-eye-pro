interface AuthUser {
  id: string
  email: string
  full_name: string
  role: string
  organization?: string
}

// Plain module state — no external state library needed
let _state: { token: string | null; user: AuthUser | null } = {
  token: localStorage.getItem('token'),
  user: null,
}

type Listener = () => void
const listeners = new Set<Listener>()

export const authStore = {
  getState: () => _state,
  setAuth: (token: string, user: AuthUser) => {
    localStorage.setItem('token', token)
    _state = { token, user }
    listeners.forEach((l) => l())
  },
  logout: () => {
    localStorage.removeItem('token')
    _state = { token: null, user: null }
    listeners.forEach((l) => l())
    window.location.href = '/login'
  },
  subscribe: (listener: Listener) => {
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  },
}
