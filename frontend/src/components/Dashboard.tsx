import React, { useState, useEffect, useRef } from 'react';
import { api } from '../services/api';

interface Incident {
  id: number;
  upload_id: number;
  attack_type: string;
  threat_score: number;
  severity: string;
  confidence: string;
  predicted_probability: number;
  status: string;
  created_at: string;
}

interface DashboardProps {
  onSelectIncident: (id: number) => void;
}

const Dashboard: React.FC<DashboardProps> = ({ onSelectIncident }) => {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  
  // Upload State
  const [fileType, setFileType] = useState('windows');
  const [uploading, setUploading] = useState(false);
  const [uploadSuccess, setUploadSuccess] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);

  const fetchIncidents = async () => {
    try {
      const data = await api.getIncidents();
      setIncidents(data);
    } catch (err: any) {
      setError(err.message || 'Failed to load incidents');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchIncidents();
  }, []);

  const handleUploadClick = () => {
    fileInputRef.current?.click();
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setUploading(true);
    setError('');
    setUploadSuccess('');

    try {
      await api.uploadLogs(file, fileType);
      setUploadSuccess(`Successfully uploaded and parsed "${file.name}"`);
      fetchIncidents();
    } catch (err: any) {
      setError(err.message || 'Upload failed');
    } finally {
      setUploading(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
  };

  const handleDrop = async (e: React.DragEvent) => {
    e.preventDefault();
    const file = e.dataTransfer.files?.[0];
    if (!file) return;

    setUploading(true);
    setError('');
    setUploadSuccess('');

    try {
      await api.uploadLogs(file, fileType);
      setUploadSuccess(`Successfully uploaded and parsed "${file.name}"`);
      fetchIncidents();
    } catch (err: any) {
      setError(err.message || 'Upload failed');
    } finally {
      setUploading(false);
    }
  };

  const handleDelete = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation(); // prevent clicking row
    if (!confirm('Are you sure you want to delete this incident?')) return;
    
    try {
      await api.deleteIncident(id);
      fetchIncidents();
    } catch (err: any) {
      setError(err.message || 'Failed to delete incident');
    }
  };

  // Stats calculators
  const totalIncidents = incidents.length;
  const criticalCount = incidents.filter(i => i.severity === 'Critical').length;
  const highCount = incidents.filter(i => i.severity === 'High').length;
  const mediumCount = incidents.filter(i => i.severity === 'Medium').length;
  const lowCount = incidents.filter(i => i.severity === 'Low').length;

  const averageThreatScore = totalIncidents > 0
    ? Math.round(incidents.reduce((acc, i) => acc + i.threat_score, 0) / totalIncidents)
    : 0;

  // Severity color badge resolver
  const getSeverityClass = (sev: string) => {
    switch (sev) {
      case 'Critical': return 'badge-critical';
      case 'High': return 'badge-high';
      case 'Medium': return 'badge-medium';
      case 'Low': return 'badge-low';
      default: return 'badge-low';
    }
  };

  return (
    <div>
      <div className="incident-header">
        <div className="incident-title-block">
          <h2>Security Operations Center</h2>
          <p>AI Security Reasoning Engine & Diagnostics Dashboard</p>
        </div>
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

      {uploadSuccess && (
        <div style={{
          backgroundColor: 'rgba(0, 230, 118, 0.1)',
          border: '1px solid rgba(0, 230, 118, 0.25)',
          color: 'var(--cyber-green)',
          padding: '12px 16px',
          borderRadius: '8px',
          fontSize: '14px',
          marginBottom: '20px'
        }}>
          {uploadSuccess}
        </div>
      )}

      {/* Metric Cards Grid */}
      <div className="dashboard-metrics">
        <div className="cyber-card metric-card">
          <div className="cyber-card-title">Total Alerts</div>
          <div className="metric-val">{totalIncidents}</div>
          <div className="metric-desc">Parsed from uploaded logs</div>
        </div>

        <div className="cyber-card metric-card" style={{ display: 'flex', flexDirection: 'row', alignItems: 'center' }}>
          <div style={{ flexGrow: 1 }}>
            <div className="cyber-card-title">Mean Threat Score</div>
            <div className="metric-val" style={{ color: averageThreatScore > 75 ? 'var(--cyber-red)' : averageThreatScore > 40 ? 'var(--cyber-amber)' : 'var(--cyber-green)' }}>
              {averageThreatScore}
            </div>
            <div className="metric-desc">Out of 100 maximum threat rating</div>
          </div>
          
          {/* Custom SVG Threat Dial Indicator */}
          <div className="threat-dial" style={{ width: '70px', height: '70px' }}>
            <svg width="70" height="70" viewBox="0 0 36 36">
              <circle cx="18" cy="18" r="16" fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth="3" />
              <circle cx="18" cy="18" r="16" fill="none" 
                stroke={averageThreatScore > 70 ? 'var(--cyber-red)' : averageThreatScore > 40 ? 'var(--cyber-amber)' : 'var(--cyber-green)'} 
                strokeWidth="3" 
                strokeDasharray={`${averageThreatScore}, 100`} 
                strokeDashoffset="25"
                strokeLinecap="round"
                style={{ filter: `drop-shadow(0 0 4px ${averageThreatScore > 70 ? 'var(--cyber-red)' : 'var(--cyber-green)'})` }}
              />
            </svg>
          </div>
        </div>

        <div className="cyber-card metric-card">
          <div className="cyber-card-title">Threat Breakdown</div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '6px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
              <span style={{ color: 'var(--cyber-purple)' }}>Critical:</span>
              <span>{criticalCount}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
              <span style={{ color: 'var(--cyber-red)' }}>High:</span>
              <span>{highCount}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
              <span style={{ color: 'var(--cyber-amber)' }}>Medium:</span>
              <span>{mediumCount}</span>
            </div>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
              <span style={{ color: 'var(--cyber-green)' }}>Low:</span>
              <span>{lowCount}</span>
            </div>
          </div>
        </div>

        <div className="cyber-card metric-card">
          <div className="cyber-card-title">Engine Status</div>
          <div className="metric-val" style={{ color: 'var(--cyber-green)', fontSize: '24px', letterSpacing: '0.05em' }}>
            OPERATIONAL
          </div>
          <div className="metric-desc">Cognitive model v1.0 offline fallback</div>
        </div>
      </div>

      {/* Log Uploader section */}
      <div className="cyber-card" style={{ marginBottom: '30px' }}>
        <h3 style={{ fontSize: '18px', marginBottom: '15px', color: 'var(--text-primary)' }}>Ingest Security Event Logs</h3>
        <div style={{ display: 'flex', gap: '20px', alignItems: 'center', marginBottom: '20px' }}>
          <div style={{ flexGrow: 1 }}>
            <label className="form-group" style={{ display: 'block', marginBottom: '6px', fontSize: '12px', color: 'var(--text-secondary)' }}>Log Source Format</label>
            <select 
              className="form-control" 
              value={fileType} 
              onChange={(e) => setFileType(e.target.value)}
              disabled={uploading}
            >
              <option value="windows">Windows Event Log (Security logon audit logs)</option>
              <option value="linux">Linux Syslog / auth.log (SSH logons)</option>
              <option value="firewall">Firewall Log (ALLOW/DENY network connections)</option>
              <option value="network">Network Traffic CSV (Standard packet captures)</option>
              <option value="ids">IDS Signatures (Snort alert events)</option>
            </select>
          </div>
          <div style={{ marginTop: '20px' }}>
            <input 
              type="file" 
              ref={fileInputRef} 
              style={{ display: 'none' }} 
              onChange={handleFileChange}
            />
            <button 
              className="btn btn-primary" 
              onClick={handleUploadClick}
              disabled={uploading}
              style={{ height: '42px' }}
            >
              {uploading ? 'UPLOADING...' : 'CHOOSE FILE & UPLOAD'}
            </button>
          </div>
        </div>
        
        <div 
          className="upload-zone" 
          onClick={handleUploadClick}
          onDragOver={handleDragOver}
          onDrop={handleDrop}
        >
          <svg className="upload-icon" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
            <polyline points="17 8 12 3 7 8"/>
            <line x1="12" y1="3" x2="12" y2="15"/>
          </svg>
          <h3>Click or Drag & Drop logs here</h3>
          <p>Windows Event XML/TXT, Syslog, firewall dumps, network CSV, or Snort alerts. Size limit 20MB.</p>
        </div>
      </div>

      {/* Incidents Table grid */}
      <div className="cyber-card">
        <h3 style={{ fontSize: '18px', marginBottom: '15px' }}>Security Incidents List</h3>
        
        {loading ? (
          <div style={{ textAlign: 'center', padding: '40px', color: 'var(--cyber-cyan)' }}>
            LOADING OPERATIONS INCIDENTS...
          </div>
        ) : incidents.length === 0 ? (
          <div style={{ textAlign: 'center', padding: '40px', color: 'var(--text-secondary)' }}>
            No security incidents flagged. Ingest logs to launch investigations.
          </div>
        ) : (
          <div className="table-container">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Detection Date</th>
                  <th>Attack Type</th>
                  <th>Severity</th>
                  <th>Confidence</th>
                  <th>Threat Score</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((i) => (
                  <tr key={i.id} onClick={() => onSelectIncident(i.id)}>
                    <td style={{ fontWeight: 700, color: 'var(--cyber-cyan)' }}>#{i.id}</td>
                    <td>{new Date(i.created_at).toLocaleString()}</td>
                    <td style={{ fontWeight: 600 }}>{i.attack_type}</td>
                    <td>
                      <span className={`badge ${getSeverityClass(i.severity)}`}>
                        {i.severity}
                      </span>
                    </td>
                    <td>
                      <span className="badge badge-status">
                        {i.confidence} ({Math.round(i.predicted_probability * 100)}%)
                      </span>
                    </td>
                    <td style={{ fontWeight: 800, color: i.threat_score > 75 ? 'var(--cyber-red)' : i.threat_score > 40 ? 'var(--cyber-amber)' : 'var(--cyber-green)' }}>
                      {i.threat_score}/100
                    </td>
                    <td>
                      <span className={`badge badge-status ${i.status !== 'New' ? 'active' : ''}`}>
                        {i.status}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
                        <button className="btn btn-secondary" style={{ padding: '6px 12px', fontSize: '12px' }}>
                          Investigate
                        </button>
                        <button 
                          className="btn btn-danger" 
                          style={{ padding: '6px 10px', fontSize: '12px' }}
                          onClick={(e) => handleDelete(e, i.id)}
                        >
                          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                            <polyline points="3 6 5 6 21 6"/>
                            <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>
                          </svg>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};

export default Dashboard;
