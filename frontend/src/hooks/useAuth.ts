import { useState, useEffect } from 'react'
import { authStore } from '../store/auth'
import { authApi } from '../api/client'

export function useAuth() {
  const [state, setState] = useState(authStore.getState())

  useEffect(() => {
    const unsub = authStore.subscribe(() => setState(authStore.getState()))
    return () => { unsub() }
  }, [])

  useEffect(() => {
    if (state.token && !state.user) {
      authApi.me().then((res) => {
        authStore.setAuth(state.token!, res.data)
      }).catch(() => authStore.logout())
    }
  }, [state.token])

  return {
    ...state,
    isAuthenticated: !!state.token,
    setAuth: authStore.setAuth,
    logout: authStore.logout,
  }
}
