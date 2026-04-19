import { useEffect, useRef, useCallback } from 'react'

export function useWebSocket(orgId: string, onMessage: (data: any) => void) {
  const ws = useRef<WebSocket | null>(null)
  const reconnectTimer = useRef<any>(null)

  const connect = useCallback(() => {
    const token = localStorage.getItem('token')
    if (!token || !orgId) return

    const proto = window.location.protocol === 'https:' ? 'wss' : 'ws'
    const url = `${proto}://${window.location.host}/ws/${orgId}?token=${token}`
    ws.current = new WebSocket(url)

    ws.current.onmessage = (e) => {
      if (e.data === 'pong') return
      try { onMessage(JSON.parse(e.data)) } catch {}
    }

    ws.current.onclose = () => {
      reconnectTimer.current = setTimeout(connect, 5000)
    }

    // Heartbeat
    const heartbeat = setInterval(() => {
      if (ws.current?.readyState === WebSocket.OPEN) ws.current.send('ping')
    }, 30000)

    ws.current.onclose = () => {
      clearInterval(heartbeat)
      reconnectTimer.current = setTimeout(connect, 5000)
    }
  }, [orgId, onMessage])

  useEffect(() => {
    connect()
    return () => {
      clearTimeout(reconnectTimer.current)
      ws.current?.close()
    }
  }, [connect])
}
