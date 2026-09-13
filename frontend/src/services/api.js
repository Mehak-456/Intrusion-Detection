import axios from 'axios';

const rawApiUrl = import.meta.env.VITE_API_URL;
const API_BASE_URL = rawApiUrl
  ? (rawApiUrl.endsWith('/api/v1') ? rawApiUrl : `${rawApiUrl.replace(/\/$/, '')}/api/v1`)
  : 'http://127.0.0.1:8000/api/v1';

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor to attach JWT bearer token
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('rnids_token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
}, (error) => Promise.reject(error));

export const authAPI = {
  login: async (username, password) => {
    const formData = new FormData();
    formData.append('username', username);
    formData.append('password', password);
    const response = await api.post('/auth/login', formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return response.data;
  },
  register: async (username, password, role = 'analyst') => {
    const response = await api.post('/auth/register', { username, password, role });
    return response.data;
  },
  getProfile: async () => {
    const response = await api.get('/auth/me');
    return response.data;
  }
};

export const dashboardAPI = {
  getStatistics: async () => {
    const response = await api.get('/statistics');
    return response.data;
  },
  getModelMetrics: async () => {
    const response = await api.get('/metrics/models');
    return response.data;
  },
  getSystemHealth: async () => {
    const response = await api.get('/health');
    return response.data;
  }
};

export const alertsAPI = {
  getAlerts: async (severity = '', search = '', limit = 50) => {
    const response = await api.get('/alerts', {
      params: { severity: severity || undefined, search: search || undefined, limit }
    });
    return response.data;
  },
  markAsRead: async (alertId) => {
    const response = await api.put(`/alerts/${alertId}/read`);
    return response.data;
  },
  deleteAlert: async (alertId) => {
    const response = await api.delete(`/alerts/${alertId}`);
    return response.data;
  },
  getExportCSVUrl: () => `${API_BASE_URL}/alerts/export/csv`,
  getExportJSONUrl: () => `${API_BASE_URL}/alerts/export/json`,
  exportCSV: async () => {
    const response = await api.get('/alerts/export/csv', { responseType: 'blob' });
    return response.data;
  },
  exportJSON: async () => {
    const response = await api.get('/alerts/export/json');
    return response.data;
  }
};

export const captureAPI = {
  getStatus: async () => {
    const response = await api.get('/capture/status');
    return response.data;
  },
  start: async (mode = 'simulation', interval = 1.5) => {
    const response = await api.post('/capture/start', null, {
      params: { mode, interval }
    });
    return response.data;
  },
  stop: async () => {
    const response = await api.post('/capture/stop');
    return response.data;
  },
  getPackets: async (limit = 50) => {
    const response = await api.get('/packets', { params: { limit } });
    return response.data;
  }
};

export const predictAPI = {
  predictPacket: async (packetFeatures) => {
    const response = await api.post('/predict', packetFeatures);
    return response.data;
  }
};

export const logsAPI = {
  getLogs: async (lines = 100) => {
    const response = await api.get('/logs', { params: { lines } });
    return response.data;
  }
};

export default api;
