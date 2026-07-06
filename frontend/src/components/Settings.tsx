import React, { useState } from 'react';
import { useAuth } from '../context/AuthContext';

const Settings: React.FC = () => {
  const { geminiApiKey, setGeminiApiKey } = useAuth();
  const [apiKeyInput, setApiKeyInput] = useState(geminiApiKey);
  const [showKey, setShowKey] = useState(false);
  const [saveStatus, setSaveStatus] = useState('');

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    setGeminiApiKey(apiKeyInput.trim());
    setSaveStatus('Settings updated successfully!');
    setTimeout(() => setSaveStatus(''), 3000);
  };

  const handleClear = () => {
    setApiKeyInput('');
    setGeminiApiKey('');
    setSaveStatus('API key cleared. System is running in fallback mode.');
    setTimeout(() => setSaveStatus(''), 3000);
  };

  return (
    <div>
      <div className="incident-header">
        <div className="incident-title-block">
          <h2>Engine Configuration</h2>
          <p>Manage model endpoints and generative reasoning settings</p>
        </div>
      </div>

      <div style={{ maxWidth: '650px', display: 'flex', flexDirection: 'column', gap: '25px' }}>
        
        {/* Status indicator card */}
        <div className="cyber-card" style={{ borderLeft: geminiApiKey ? '4px solid var(--cyber-green)' : '4px solid var(--cyber-amber)' }}>
          <div className="cyber-card-title">Engine Operating State</div>
          {geminiApiKey ? (
            <div>
              <div style={{ color: 'var(--cyber-green)', fontWeight: 700, fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: 'var(--cyber-green)', boxShadow: 'var(--glow-green)' }}></span>
                ONLINE (LIVE AI REASONING ACTIVE)
              </div>
              <p style={{ fontSize: '14px', color: 'var(--text-secondary)' }}>
                Security investigations, timelines, and chat dialogues are being handled dynamically by the **Gemini 2.5 Flash** model via the official Google GenAI integration.
              </p>
            </div>
          ) : (
            <div>
              <div style={{ color: 'var(--cyber-amber)', fontWeight: 700, fontSize: '16px', display: 'flex', alignItems: 'center', gap: '8px', marginBottom: '8px' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: 'var(--cyber-amber)' }}></span>
                STANDBY (OFFLINE fallback MODE ACTIVE)
              </div>
              <p style={{ fontSize: '14px', color: 'var(--text-secondary)' }}>
                The engine is currently running in offline mock reasoning mode. When you ingest logs and click "Investigate", the system will generate realistic analyst templates, copyable CLI scripts, and answers containing your log details.
              </p>
            </div>
          )}
        </div>

        {/* API settings form */}
        <div className="cyber-card">
          <h3 style={{ fontSize: '18px', marginBottom: '15px' }}>Gemini API Token</h3>
          
          {saveStatus && (
            <div style={{
              backgroundColor: 'rgba(0, 230, 118, 0.1)',
              border: '1px solid rgba(0, 230, 118, 0.25)',
              color: 'var(--cyber-green)',
              padding: '10px 14px',
              borderRadius: '8px',
              fontSize: '13px',
              marginBottom: '20px',
              fontWeight: 600
            }}>
              {saveStatus}
            </div>
          )}

          <form onSubmit={handleSave}>
            <div className="form-group" style={{ position: 'relative' }}>
              <label htmlFor="api-key">Gemini API Key</label>
              <input
                type={showKey ? 'text' : 'password'}
                id="api-key"
                className="form-control"
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder="AIzaSy..."
                style={{ paddingRight: '70px', fontFamily: 'var(--font-mono)' }}
              />
              <button
                type="button"
                onClick={() => setShowKey(!showKey)}
                style={{
                  position: 'absolute',
                  right: '10px',
                  bottom: '8px',
                  background: 'none',
                  border: 'none',
                  color: 'var(--text-secondary)',
                  cursor: 'pointer',
                  fontSize: '12px',
                  fontWeight: 600
                }}
              >
                {showKey ? 'HIDE' : 'SHOW'}
              </button>
            </div>

            <p style={{ fontSize: '12px', color: 'var(--text-muted)', marginBottom: '20px' }}>
              * This token is saved locally in your browser's secure storage (LocalStorage) and is only transmitted directly to the backend to authenticate Gemini API client calls. It is never stored persistently on the database server.
            </p>

            <div style={{ display: 'flex', gap: '10px' }}>
              <button type="submit" className="btn btn-primary">
                SAVE CONFIG
              </button>
              {geminiApiKey && (
                <button type="button" className="btn btn-danger" onClick={handleClear}>
                  CLEAR KEY
                </button>
              )}
            </div>
          </form>
        </div>

        {/* Informational card */}
        <div className="cyber-card">
          <h3 style={{ fontSize: '16px', marginBottom: '10px' }}>Where do I get an API Key?</h3>
          <p style={{ fontSize: '14px', color: 'var(--text-secondary)', marginBottom: '12px' }}>
            You can generate a free developer API key in Google AI Studio to connect this analyst dashboard to the Gemini LLM models.
          </p>
          <a 
            href="https://aistudio.google.com/" 
            target="_blank" 
            rel="noopener noreferrer"
            style={{ fontWeight: 600, display: 'inline-flex', alignItems: 'center', gap: '4px' }}
          >
            Go to Google AI Studio
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <line x1="7" y1="17" x2="17" y2="7"/>
              <polyline points="7 7 17 7 17 17"/>
            </svg>
          </a>
        </div>
      </div>
    </div>
  );
};

export default Settings;
