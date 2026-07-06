import React, { useState } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import Auth from './components/Auth';
import Dashboard from './components/Dashboard';
import IncidentDetail from './components/IncidentDetail';
import Settings from './components/Settings';
import LiveConsole from './components/LiveConsole';
import AuditLogs from './components/AuditLogs';
import AnalyticsDashboard from './components/AnalyticsDashboard';

const AppContent: React.FC = () => {
  const { user, loading, logout } = useAuth();
  const [view, setView] = useState<'dashboard' | 'settings' | 'detail' | 'stream' | 'audit' | 'analytics'>('dashboard');
  const [selectedIncidentId, setSelectedIncidentId] = useState<number | null>(null);

  if (loading) {
    return (
      <div style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        height: '100vh',
        backgroundColor: '#0B0F19',
        color: '#00e5ff',
        fontFamily: 'Outfit',
        fontSize: '24px',
        letterSpacing: '0.1em'
      }}>
        INITIALIZING SECURE PROTOCOLS...
      </div>
    );
  }

  if (!user) {
    return <Auth />;
  }

  const navigateToDetail = (id: number) => {
    setSelectedIncidentId(id);
    setView('detail');
  };

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div className="sidebar-logo">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          </svg>
          <h1>Aegis Engine</h1>
        </div>

        <nav style={{ flexGrow: 1 }}>
          <ul className="sidebar-menu">
            <li 
              className={`sidebar-item ${view === 'dashboard' || view === 'detail' ? 'active' : ''}`}
              onClick={() => setView('dashboard')}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <rect x="3" y="3" width="7" height="9"/>
                <rect x="14" y="3" width="7" height="5"/>
                <rect x="14" y="12" width="7" height="9"/>
                <rect x="3" y="16" width="7" height="5"/>
              </svg>
              Incidents
            </li>
            <li 
              className={`sidebar-item ${view === 'stream' ? 'active' : ''}`}
              onClick={() => setView('stream')}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="10"/>
                <path d="M12 6v6l4-2"/>
              </svg>
              Live Console
            </li>
            <li 
              className={`sidebar-item ${view === 'audit' ? 'active' : ''}`}
              onClick={() => setView('audit')}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                <path d="M9 11l2 2 4-4"/>
              </svg>
              Audit Logs
            </li>
            <li 
              className={`sidebar-item ${view === 'analytics' ? 'active' : ''}`}
              onClick={() => setView('analytics')}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <line x1="18" y1="20" x2="18" y2="10"/>
                <line x1="12" y1="20" x2="12" y2="4"/>
                <line x1="6" y1="20" x2="6" y2="14"/>
              </svg>
              Analytics
            </li>
            <li 
              className={`sidebar-item ${view === 'settings' ? 'active' : ''}`}
              onClick={() => setView('settings')}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                <circle cx="12" cy="12" r="3"/>
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
              </svg>
              Settings
            </li>
          </ul>
        </nav>

        <div className="sidebar-footer">
          <div className="user-badge">
            <div className="user-avatar">
              {user.username.substring(0, 2).toUpperCase()}
            </div>
            <div>
              <div style={{ fontWeight: 600 }}>{user.username}</div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', textTransform: 'uppercase', fontWeight: 'bold', letterSpacing: '0.05em' }}>
                {user.role}
              </div>
            </div>
          </div>
          <button className="btn btn-secondary" style={{ padding: '8px 12px', fontSize: '12px' }} onClick={logout}>
            Logout
          </button>
        </div>
      </aside>

      {/* Main Panel View Switching */}
      <main className="main-content">
        {view === 'dashboard' && <Dashboard onSelectIncident={navigateToDetail} />}
        {view === 'detail' && selectedIncidentId !== null && (
          <IncidentDetail incidentId={selectedIncidentId} onBack={() => setView('dashboard')} />
        )}
        {view === 'stream' && <LiveConsole />}
        {view === 'audit' && <AuditLogs />}
        {view === 'analytics' && <AnalyticsDashboard />}
        {view === 'settings' && <Settings />}
      </main>
    </div>
  );
};

const App: React.FC = () => {
  return (
    <AuthProvider>
      <AppContent />
    </AuthProvider>
  );
};

export default App;
