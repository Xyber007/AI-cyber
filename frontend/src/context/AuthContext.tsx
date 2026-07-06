import React, { createContext, useContext, useState, useEffect } from 'react';
import { api } from '../services/api';

interface User {
  id: number;
  username: string;
}

interface AuthContextType {
  user: User | null;
  loading: boolean;
  login: (username: string, password: string) => Promise<void>;
  register: (username: string, password: string) => Promise<void>;
  logout: () => void;
  geminiApiKey: string;
  setGeminiApiKey: (key: string) => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [geminiApiKey, setGeminiApiKeyInternal] = useState<string>('');

  useEffect(() => {
    // Load persisted token and user data
    const token = localStorage.getItem('token');
    const persistedKey = localStorage.getItem('gemini_api_key');
    
    if (persistedKey) {
      setGeminiApiKeyInternal(persistedKey);
    }

    if (token) {
      api.getMe()
        .then((userData) => setUser(userData))
        .catch(() => localStorage.removeItem('token'))
        .finally(() => setLoading(false));
    } else {
      setLoading(false);
    }
  }, []);

  const login = async (username: string, password: string) => {
    setLoading(true);
    try {
      await api.login(username, password);
      const userData = await api.getMe();
      setUser(userData);
    } finally {
      setLoading(false);
    }
  };

  const register = async (username: string, password: string) => {
    setLoading(true);
    try {
      await api.register(username, password);
      // Auto login after register
      await api.login(username, password);
      const userData = await api.getMe();
      setUser(userData);
    } finally {
      setLoading(false);
    }
  };

  const logout = () => {
    localStorage.removeItem('token');
    setUser(null);
  };

  const setGeminiApiKey = (key: string) => {
    localStorage.setItem('gemini_api_key', key);
    setGeminiApiKeyInternal(key);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        register,
        logout,
        geminiApiKey,
        setGeminiApiKey
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
