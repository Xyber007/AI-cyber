const BASE_URL = 'http://localhost:8000';

function getHeaders(isMultipart = false): HeadersInit {
  const token = localStorage.getItem('token');
  const headers: Record<string, string> = {};
  
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }
  
  if (!isMultipart) {
    headers['Content-Type'] = 'application/json';
  }
  
  return headers;
}

export async function request(endpoint: string, options: RequestInit = {}): Promise<any> {
  const isMultipart = options.body instanceof FormData;
  const headers = getHeaders(isMultipart);
  
  const config = {
    ...options,
    headers: {
      ...headers,
      ...(options.headers || {})
    }
  };

  const response = await fetch(`${BASE_URL}${endpoint}`, config);
  
  if (response.status === 401) {
    localStorage.removeItem('token');
    window.location.href = '/'; // redirect to login on token expire
    throw new Error('Unauthorized session expired');
  }
  
  if (!response.ok) {
    const errData = await response.json().catch(() => ({ detail: 'Request failed' }));
    throw new Error(errData.detail || 'API request failed');
  }
  
  return response.json();
}

export const api = {
  // Auth
  async register(username: string, password: string): Promise<any> {
    return request('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, password })
    });
  },

  async login(username: string, password: string): Promise<any> {
    const formData = new URLSearchParams();
    formData.append('username', username);
    formData.append('password', password);

    const response = await fetch(`${BASE_URL}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: formData
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => ({ detail: 'Login failed' }));
      throw new Error(errData.detail || 'Incorrect credentials');
    }

    const data = await response.json();
    if (data.access_token) {
      localStorage.setItem('token', data.access_token);
    }
    return data;
  },

  async getMe(): Promise<any> {
    return request('/api/auth/me');
  },

  // Logs
  async getIncidents(): Promise<any[]> {
    return request('/api/logs/incidents');
  },

  async getIncidentDetail(id: number): Promise<any> {
    return request(`/api/logs/incidents/${id}`);
  },

  async uploadLogs(file: File, fileType: string): Promise<any> {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('file_type', fileType);

    return request('/api/logs/upload', {
      method: 'POST',
      body: formData
    });
  },

  async deleteIncident(id: number): Promise<any> {
    return request(`/api/logs/incidents/${id}`, {
      method: 'DELETE'
    });
  },

  // Investigations
  async triggerInvestigation(incidentId: number, apiKey?: string): Promise<any> {
    return request(`/api/investigations/trigger/${incidentId}`, {
      method: 'POST',
      body: JSON.stringify({ api_key: apiKey || null })
    });
  },

  // Chat
  async getChatHistory(incidentId: number): Promise<any[]> {
    return request(`/api/chat/history/${incidentId}`);
  },

  async sendChatMessage(incidentId: number, message: string, apiKey?: string): Promise<any> {
    return request(`/api/chat/message/${incidentId}`, {
      method: 'POST',
      body: JSON.stringify({ message, api_key: apiKey || null })
    });
  },

  // Reports
  async downloadReport(incidentId: number, attackType: string): Promise<void> {
    const token = localStorage.getItem('token');
    const headers: Record<string, string> = {};
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const response = await fetch(`${BASE_URL}/api/reports/download/${incidentId}`, {
      headers
    });

    if (!response.ok) {
      throw new Error('Failed to download PDF report');
    }

    const blob = await response.blob();
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `Incident_Report_ID_${incidentId}_${attackType.replace(/ /g, '_')}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  },

  async executeContainment(incidentId: number, actionType: string, apiKey?: string): Promise<any> {
    return request(`/api/soar/execute/${incidentId}`, {
      method: 'POST',
      body: JSON.stringify({ action_type: actionType, api_key: apiKey || null })
    });
  },

  async getAuditLogs(): Promise<any[]> {
    return request('/api/soar/audit-logs');
  },

  async getInterviewQuestions(incidentId: number): Promise<any[]> {
    return request(`/api/interviews/questions/${incidentId}`);
  },

  async submitInterview(incidentId: number, answers: any[], apiKey?: string): Promise<any> {
    return request(`/api/interviews/submit/${incidentId}`, {
      method: 'POST',
      body: JSON.stringify({ answers, api_key: apiKey || null })
    });
  },

  async getAnalytics(): Promise<any> {
    return request('/api/analytics/trends');
  }
};
