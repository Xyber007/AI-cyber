import React, { useState, useEffect, useRef } from 'react';

interface StreamedLog {
  timestamp: string;
  raw: string;
  attack_type: string;
  threat_score: number;
  severity: string;
  source_ip: string;
  is_threat: boolean;
}

const LiveConsole: React.FC = () => {
  const [logs, setLogs] = useState<StreamedLog[]>([]);
  const [activeAlert, setActiveAlert] = useState<StreamedLog | null>(null);
  const [isPaused, setIsPaused] = useState(false);
  const [connectionStatus, setConnectionStatus] = useState('Disconnected');
  const wsRef = useRef<WebSocket | null>(null);
  const consoleBottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (isPaused) {
      if (wsRef.current) {
        wsRef.current.close();
      }
      setConnectionStatus('Paused');
      return;
    }

    setConnectionStatus('Connecting...');
    const ws = new WebSocket('ws://localhost:8000/api/stream/logs');
    wsRef.current = ws;

    ws.onopen = () => {
      setConnectionStatus('Connected');
    };

    ws.onmessage = (event) => {
      try {
        const payload: StreamedLog = JSON.parse(event.data);
        setLogs((prev) => [...prev.slice(-99), payload]); // keep last 100 logs
        
        if (payload.is_threat) {
          setActiveAlert(payload);
        }
      } catch (err) {
        console.error('Failed to parse WebSocket message', err);
      }
    };

    ws.onerror = () => {
      setConnectionStatus('Error');
    };

    ws.onclose = () => {
      setConnectionStatus('Disconnected');
    };

    return () => {
      ws.close();
    };
  }, [isPaused]);

  // Scroll console to bottom on new logs
  useEffect(() => {
    consoleBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  const handleClear = () => {
    setLogs([]);
    setActiveAlert(null);
  };

  const getThreatColor = (score: number) => {
    if (score > 75) return 'var(--cyber-red)';
    if (score > 40) return 'var(--cyber-amber)';
    return 'var(--cyber-green)';
  };

  return (
    <div>
      <div className="incident-header">
        <div className="incident-title-block">
          <h2>Live Security Console</h2>
          <p>Real-time log ingestion pipeline stream & heuristic evaluation</p>
        </div>
        <div style={{ display: 'flex', gap: '10px' }}>
          <button 
            className="btn btn-secondary" 
            onClick={() => setIsPaused(!isPaused)}
            style={{ borderColor: isPaused ? 'var(--cyber-green)' : 'var(--border-light)' }}
          >
            {isPaused ? 'RESUME STREAM' : 'PAUSE STREAM'}
          </button>
          <button className="btn btn-danger" onClick={handleClear}>
            CLEAR CONSOLE
          </button>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '30px', height: 'calc(100vh - 200px)' }}>
        
        {/* Terminal log panel */}
        <div className="cyber-card" style={{ 
          display: 'flex', 
          flexDirection: 'column', 
          height: '100%', 
          backgroundColor: 'var(--bg-darkest)',
          padding: '16px'
        }}>
          <div style={{ 
            display: 'flex', 
            justifyContent: 'space-between', 
            fontSize: '12px', 
            color: 'var(--text-secondary)',
            borderBottom: '1px solid var(--border-light)',
            paddingBottom: '8px',
            marginBottom: '10px'
          }}>
            <span>SYSTEM CONSOLE FEED [100 LOGS MAX]</span>
            <span style={{ 
              fontWeight: 700, 
              color: connectionStatus === 'Connected' ? 'var(--cyber-green)' : connectionStatus === 'Connecting...' ? 'var(--cyber-amber)' : 'var(--cyber-red)' 
            }}>
              STATUS: {connectionStatus.toUpperCase()}
            </span>
          </div>

          <div style={{ 
            flexGrow: 1, 
            overflowY: 'auto', 
            fontFamily: 'var(--font-mono)', 
            fontSize: '12px',
            lineHeight: '1.6',
            display: 'flex',
            flexDirection: 'column',
            gap: '4px'
          }}>
            {logs.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', padding: '20px', textAlign: 'center' }}>
                -- Streaming connection established. Waiting for logs... --
              </div>
            ) : (
              logs.map((log, idx) => (
                <div key={idx} style={{ 
                  color: log.is_threat ? 'var(--cyber-red)' : '#f1f5f9',
                  backgroundColor: log.is_threat ? 'rgba(255, 23, 68, 0.05)' : 'transparent',
                  padding: log.is_threat ? '2px 6px' : '0',
                  borderRadius: '4px',
                  display: 'flex',
                  gap: '15px'
                }}>
                  <span style={{ color: 'var(--text-muted)', userSelect: 'none' }}>[{log.timestamp.substring(11, 19)}]</span>
                  <span style={{ flexGrow: 1 }}>{log.raw}</span>
                  {log.is_threat && (
                    <span style={{ fontWeight: 700, color: 'var(--cyber-red)', textTransform: 'uppercase', fontStyle: 'italic' }}>
                      [{log.attack_type}]
                    </span>
                  )}
                </div>
              ))
            )}
            <div ref={consoleBottomRef} />
          </div>
        </div>

        {/* Threat Alert display panel */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', height: '100%', overflowY: 'auto' }}>
          
          {/* Active threat box */}
          {activeAlert ? (
            <div className="cyber-card" style={{ 
              border: '1px solid var(--cyber-red)', 
              boxShadow: 'var(--glow-red)',
              background: 'radial-gradient(circle at top right, rgba(255, 23, 68, 0.1) 0%, var(--bg-surface) 70%)',
              animation: 'pulse 2s infinite'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', color: 'var(--cyber-red)', fontWeight: 700, fontSize: '15px', marginBottom: '15px', textTransform: 'uppercase' }}>
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" style={{ filter: 'drop-shadow(0 0 4px var(--cyber-red))' }}>
                  <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                  <line x1="12" y1="9" x2="12" y2="13"/>
                  <line x1="12" y1="17" x2="12.01" y2="17"/>
                </svg>
                CRITICAL THREAT TRIGGERED
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Threat Classification</div>
                  <div style={{ fontSize: '20px', fontWeight: 700 }}>{activeAlert.attack_type}</div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '15px' }}>
                  <div>
                    <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Attacker Address</div>
                    <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, color: 'var(--cyber-cyan)' }}>{activeAlert.source_ip || 'Internal'}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Severity Level</div>
                    <div style={{ fontWeight: 700, color: getThreatColor(activeAlert.threat_score) }}>{activeAlert.severity}</div>
                  </div>
                </div>

                <div>
                  <div style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Threat Conf Score</div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginTop: '4px' }}>
                    <div style={{ flexGrow: 1, height: '6px', backgroundColor: 'var(--border-light)', borderRadius: '3px', overflow: 'hidden' }}>
                      <div style={{ 
                        height: '100%', 
                        width: `${activeAlert.threat_score}%`, 
                        backgroundColor: getThreatColor(activeAlert.threat_score)
                      }}></div>
                    </div>
                    <span style={{ fontWeight: 800, fontSize: '14px' }}>{activeAlert.threat_score}/100</span>
                  </div>
                </div>

                <div style={{ 
                  backgroundColor: 'rgba(0,0,0,0.2)', 
                  border: '1px solid var(--border-light)', 
                  padding: '10px 14px', 
                  borderRadius: '8px', 
                  fontFamily: 'var(--font-mono)', 
                  fontSize: '11px',
                  lineHeight: '1.4',
                  maxHeight: '120px',
                  overflowY: 'auto'
                }}>
                  {activeAlert.raw}
                </div>

                <div style={{ fontSize: '12px', color: 'var(--text-muted)', fontStyle: 'italic', marginTop: '5px' }}>
                  * This alert was auto-detected in the live streaming console logs. You can upload files on the main dashboard to run deep generative analysis and contain this attacker.
                </div>
              </div>
            </div>
          ) : (
            <div className="cyber-card" style={{ textAlign: 'center', padding: '40px', color: 'var(--text-secondary)' }}>
              <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" style={{ marginBottom: '10px', opacity: 0.5 }}>
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              </svg>
              <h3>No Active Threats</h3>
              <p style={{ fontSize: '13px', marginTop: '4px' }}>Logs are evaluated continuously. Malicious activities will trigger alerts here.</p>
            </div>
          )}
          
          {/* Legend helper */}
          <div className="cyber-card">
            <h4 style={{ fontSize: '14px', marginBottom: '10px' }}>Stream Diagnostics</h4>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '13px', color: 'var(--text-secondary)' }}>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--cyber-green)' }}></span>
                <span>Normal traffic processed continuously.</span>
              </div>
              <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                <span style={{ width: '6px', height: '6px', borderRadius: '50%', backgroundColor: 'var(--cyber-red)' }}></span>
                <span>Threats evaluated using the RandomForest ML classifier.</span>
              </div>
            </div>
          </div>
        </div>
        
      </div>
    </div>
  );
};

export default LiveConsole;
