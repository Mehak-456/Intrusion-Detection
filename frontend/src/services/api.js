import axios from 'axios';

/**
 * Determine the backend base URL:
 * 1. Vite environment variables: VITE_API_BASE_URL (standard) or VITE_API_URL
 * 2. Production fallback: https://rnids-backend.onrender.com
 * 3. Local development fallback: http://127.0.0.1:8000
 */
const getResolvedBaseUrl = () => {
  const envUrl = import.meta.env.VITE_API_BASE_URL || import.meta.env.VITE_API_URL;
  if (envUrl && typeof envUrl === 'string' && envUrl.trim() !== '') {
    return envUrl.trim();
  }
  return import.meta.env.PROD
    ? 'https://rnids-backend.onrender.com'
    : 'http://127.0.0.1:8000';
};

const rawBaseUrl = getResolvedBaseUrl();
export const API_BASE_URL = rawBaseUrl.endsWith('/api/v1')
  ? rawBaseUrl
  : `${rawBaseUrl.replace(/\/$/, '')}/api/v1`;

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 30000, // 30-second timeout to handle Render cold-start delays
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor to attach JWT bearer token
api.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('rnids_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor with automatic retry on temporary 502/503/504 or network timeout (Render wake-up)
api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const config = error.config;
    if (!config || config.__isRetryRequest || (config.__retryCount && config.__retryCount >= 2)) {
      return Promise.reject(error);
    }

    const status = error.response ? error.response.status : null;
    const isNetworkError = !error.response && (error.code === 'ECONNABORTED' || error.message?.includes('Network Error'));
    const isColdStartStatus = status === 502 || status === 503 || status === 504;

    if (isNetworkError || isColdStartStatus) {
      config.__retryCount = (config.__retryCount || 0) + 1;
      // Exponential backoff: 2s, 4s
      const delay = config.__retryCount * 2000;
      await new Promise((resolve) => setTimeout(resolve, delay));
      return api(config);
    }

    return Promise.reject(error);
  }
);

/**
 * Extracts a human-readable error message from an Axios error or response.
 */
export const getApiErrorMessage = (error, defaultMsg = 'An unexpected error occurred.') => {
  if (!error) return defaultMsg;
  if (error.response?.data?.detail) {
    const detail = error.response.data.detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) {
      return detail.map((d) => d.msg || JSON.stringify(d)).join(', ');
    }
    return JSON.stringify(detail);
  }
  if (error.response?.data?.message) {
    return error.response.data.message;
  }
  if (error.code === 'ECONNABORTED') {
    return 'Backend request timed out. Render backend may still be spinning up from idle.';
  }
  if (error.message) {
    return error.message;
  }
  return defaultMsg;
};

export const authAPI = {
  login: async (username, password) => {
    const formData = new FormData();
    formData.append('username', username);
    formData.append('password', password);
    const response = await api.post('/auth/login', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    });
    return response.data;
  },
  register: async (username, password) => {
    const response = await api.post('/auth/register', { username, password });
    return response.data;
  },
  getProfile: async () => {
    const response = await api.get('/auth/me');
    return response.data;
  },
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
  },
};

export const alertsAPI = {
  getAlerts: async (severity = '', search = '', limit = 50) => {
    const response = await api.get('/alerts', {
      params: { severity: severity || undefined, search: search || undefined, limit },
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
  },
};

export const captureAPI = {
  getStatus: async () => {
    const response = await api.get('/capture/status');
    return response.data;
  },
  start: async (mode = 'simulation', interval = 1.5) => {
    const response = await api.post('/capture/start', null, {
      params: { mode, interval },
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
  },
};

export const predictAPI = {
  predictPacket: async (packetFeatures) => {
    const response = await api.post('/predict', packetFeatures);
    return response.data;
  },
};

export const logsAPI = {
  getLogs: async (lines = 100) => {
    const response = await api.get('/logs', { params: { lines } });
    return response.data;
  },
};

export default api;
