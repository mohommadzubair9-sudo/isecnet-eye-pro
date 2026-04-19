import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem('token')
      window.location.href = '/login'
    }
    return Promise.reject(err)
  }
)

export default api

export const authApi = {
  login: (email: string, password: string) =>
    api.post('/auth/login', new URLSearchParams({ username: email, password })),
  register: (data: any) => api.post('/auth/register', data),
  me: () => api.get('/auth/me'),
}

export const targetsApi = {
  list: () => api.get('/targets/'),
  create: (data: any) => api.post('/targets/', data),
  update: (id: string, data: any) => api.patch(`/targets/${id}`, data),
  delete: (id: string) => api.delete(`/targets/${id}`),
}

export const scansApi = {
  start: (targetId: string, engine = 'full') =>
    api.post('/scans/', { target_id: targetId, engine }),
  list: (targetId?: string) =>
    api.get('/scans/', { params: targetId ? { target_id: targetId } : {} }),
  get: (id: string) => api.get(`/scans/${id}`),
  cancel: (id: string) => api.post(`/scans/${id}/cancel`),
}

export const vulnsApi = {
  list: (params?: any) => api.get('/vulnerabilities/', { params }),
  get: (id: string) => api.get(`/vulnerabilities/${id}`),
  updateStatus: (id: string, status: string) =>
    api.patch(`/vulnerabilities/${id}/status`, { status }),
}

export const dashboardApi = {
  overview: () => api.get('/dashboard/overview'),
  compliance: () => api.get('/dashboard/compliance'),
}

export const alertsApi = {
  list: (status?: string) => api.get('/alerts/', { params: status ? { status } : {} }),
  acknowledge: (id: string) => api.post(`/alerts/${id}/acknowledge`),
  acknowledgeAll: () => api.post('/alerts/acknowledge-all'),
}

export const reportsApi = {
  list: () => api.get('/reports/'),
  create: (scanId: string, reportType = 'full_vapt') =>
    api.post('/reports/', { scan_id: scanId, report_type: reportType }),
  downloadUrl: (id: string) => `/api/reports/${id}/download`,
}
