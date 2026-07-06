import React, { useState, useEffect } from 'react';
import { api } from '../services/api';

interface AuditLog {
  id: number;
  user_id: number;
  incident_id: number | null;
  action: string;
  status: string;
  details: string | null;
  timestamp: string;
}

const AuditLogs: React.FC = () => {
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expandedLogId, setExpandedLogId] = useState<number | null>(null);

  const fetchLogs = async () => {
    try {
      const data = await api.getAuditLogs();
      setLogs(data);
    } catch (err: any) {
      setError(err.message || 'Failed to load audit logs');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchLogs();
  }, []);

  const getStatusClass = (statusStr: string) => {
    const s = statusStr.toLowerCase();
    if (s.includes('success') || s.includes('simulated')) {
      return 'var(--cyber-green)';
    }
    return 'var(--cyber-red)';
  };

  return (
    <div>
      <div className="incident-header">
        <div className="incident-title-block">
          <h2>Containment Audit Board</h2>
          <p>Compliance and operations record for active SOAR script executions</p>
        </div>
        <button className="btn btn-secondary" onClick={fetchLogs} disabled={loading}>
          REFRESH LOGS
        </button>
      </div>

      {error && (
        <div style={{
          backgroundColor: 'rgba(255, 23, 68, 0.1)',
          border: '1px solid rgba(255, 23, 68, 0.25)',
          color: 'var(--cyber-red)',
          padding: '12px 16px',
          borderRadius: '8px',
          fontSize: '14px',
          marginBottom: '20px'
        }}>
          {error}
        </div>
      )}

      <div className="cyber-card">
        {loading ? (
          <div style={{ textAlign: 'center', padding: '40px', color: 'var(--cyber-cyan)' }}>
            RETRIEVING AUDIT ARCHIVES...
          </div>
        ) : logs.length === 0 ? (
          <div style={{ textAlign: 'center', padding: '40px', color: 'var(--text-secondary)' }}>
            No containment actions have been executed yet. Trigger SOAR scripts inside incidents to populate the board.
          </div>
        ) : (
          <div className="table-container">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th style={{ width: '40px' }}></th>
                  <th>ID</th>
                  <th>Timestamp</th>
                  <th>Incident</th>
                  <th>Action</th>
                  <th>Execution Status</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <React.Fragment key={log.id}>
                    <tr onClick={() => setExpandedLogId(expandedLogId === log.id ? null : log.id)}>
                      <td style={{ color: 'var(--cyber-cyan)', cursor: 'pointer', textAlign: 'center' }}>
                        {expandedLogId === log.id ? '▼' : '►'}
                      </td>
                      <td style={{ fontWeight: 700, color: 'var(--text-secondary)' }}>#{log.id}</td>
                      <td>{new Date(log.timestamp).toLocaleString()}</td>
                      <td style={{ fontWeight: 600, color: 'var(--cyber-cyan)' }}>
                        {log.incident_id ? `Incident #${log.incident_id}` : 'Global'}
                      </td>
                      <td style={{ fontWeight: 600 }}>{log.action}</td>
                      <td style={{ fontWeight: 700, color: getStatusClass(log.status) }}>
                        {log.status.toUpperCase()}
                      </td>
                    </tr>
                    {expandedLogId === log.id && (
                      <tr>
                        <td colSpan={6} style={{ backgroundColor: 'rgba(0,0,0,0.15)', padding: '20px' }}>
                          <div style={{ 
                            fontSize: '12px', 
                            color: 'var(--text-secondary)', 
                            marginBottom: '8px',
                            fontWeight: 600,
                            textTransform: 'uppercase',
                            letterSpacing: '0.05em'
                          }}>
                            Execution Transcript & Diagnostics:
                          </div>
                          <pre style={{
                            backgroundColor: 'var(--bg-darkest)',
                            border: '1px solid var(--border-light)',
                            borderRadius: '8px',
                            padding: '16px',
                            fontFamily: 'var(--font-mono)',
                            fontSize: '13px',
                            color: '#f8fafc',
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-all'
                          }}>
                            {log.details || 'No trace output recorded.'}
                          </pre>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default AuditLogs;
