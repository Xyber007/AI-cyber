import React, { useState, useEffect, useRef } from 'react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';

interface IncidentDetailProps {
  incidentId: number;
  onBack: () => void;
}

interface LogEvent {
  timestamp: string;
  source_ip: string;
  dest_ip: string;
  source_port: string;
  dest_port: string;
  user: string;
  action: string;
  status: string;
  message: string;
  raw: string;
}

interface Asset {
  type: string;
  name: string;
  role: string;
}

interface TimelineEvent {
  timestamp: string;
  event: string;
  severity: string;
}

interface InvestigationData {
  summary: string;
  root_cause: string;
  risk_explanation: string;
  timeline: TimelineEvent[];
  affected_assets: Asset[];
  recommendations: string[];
  commands: {
    firewall: string;
    bash: string;
    powershell: string;
  };
  report_path: string | null;
}

interface ChatMessage {
  id: number;
  role: string;
  message: string;
  timestamp: string;
}

const IncidentDetail: React.FC<IncidentDetailProps> = ({ incidentId, onBack }) => {
  const { geminiApiKey, user } = useAuth();
  
  // States
  const [incident, setIncident] = useState<any>(null);
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [investigation, setInvestigation] = useState<InvestigationData | null>(null);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [investigating, setInvestigating] = useState(false);
  const [executing, setExecuting] = useState(false);
  const [executionResult, setExecutionResult] = useState<string | null>(null);
  const [interviewQuestions, setInterviewQuestions] = useState<any[]>([]);
  const [interviewAnswers, setInterviewAnswers] = useState<Record<string, { qText: string, option: string }>>({});
  const [submittingInterview, setSubmittingInterview] = useState(false);
  
  // Navigation tabs
  const [activeTab, setActiveTab] = useState<'investigation' | 'timeline' | 'dialogue' | 'logs'>('investigation');
  const [activeCmdTab, setActiveCmdTab] = useState<'firewall' | 'bash' | 'powershell'>('firewall');
  
  // Chat input
  const [chatInput, setChatInput] = useState('');
  const [sendingChat, setSendingChat] = useState(false);
  const chatBottomRef = useRef<HTMLDivElement>(null);
  const [copySuccess, setCopySuccess] = useState('');

  const loadData = async () => {
    try {
      const data = await api.getIncidentDetail(incidentId);
      setIncident(data.incident);
      setEvents(data.events);
      setInvestigation(data.investigation);
      
      if (data.investigation) {
        const chatHist = await api.getChatHistory(incidentId);
        setChatMessages(chatHist);
        const qData = await api.getInterviewQuestions(incidentId);
        setInterviewQuestions(qData);
      }
    } catch (err: any) {
      setError(err.message || 'Failed to load incident detail');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [incidentId]);

  // Scroll to bottom of chat
  useEffect(() => {
    chatBottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [chatMessages]);

  const handleRunInvestigation = async () => {
    setInvestigating(true);
    setError('');
    try {
      const result = await api.triggerInvestigation(incidentId, geminiApiKey);
      setInvestigation(result);
      // Fetch fresh incident metadata (status updated)
      const data = await api.getIncidentDetail(incidentId);
      setIncident(data.incident);
      
      // Auto load history
      const chatHist = await api.getChatHistory(incidentId);
      setChatMessages(chatHist);
    } catch (err: any) {
      setError(err.message || 'AI Investigation failed');
    } finally {
      setInvestigating(false);
    }
  };

  const handleSendChat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!chatInput.trim() || sendingChat) return;

    const userText = chatInput;
    setChatInput('');
    setSendingChat(true);

    // Optimistic user bubble insert
    const tempUserMsg: ChatMessage = {
      id: Date.now(),
      role: 'user',
      message: userText,
      timestamp: new Date().toISOString()
    };
    setChatMessages(prev => [...prev, tempUserMsg]);

    try {
      const result = await api.sendChatMessage(incidentId, userText, geminiApiKey);
      setChatMessages(prev => [...prev, result]);
    } catch (err: any) {
      setError(err.message || 'Failed to send chat message');
    } finally {
      setSendingChat(false);
    }
  };

  const handleCopyCommand = (text: string) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopySuccess('Copied to clipboard!');
    setTimeout(() => setCopySuccess(''), 2000);
  };

  const handleExecute = async (actionType: string) => {
    if (user?.role !== 'admin') return;

    setExecuting(true);
    setExecutionResult(null);
    setError('');

    try {
      const res = await api.executeContainment(incidentId, actionType, geminiApiKey);
      setExecutionResult(`Action Executed:\n[Status]: ${res.status.toUpperCase()}\n[Trace Log]:\n${res.details}`);
      
      // Fetch fresh incident metadata
      const data = await api.getIncidentDetail(incidentId);
      setIncident(data.incident);
    } catch (err: any) {
      setError(err.message || 'Execution failed');
    } finally {
      setExecuting(false);
    }
  };

  const handleSubmitInterview = async () => {
    const answersList = Object.entries(interviewAnswers).map(([qId, val]) => ({
      question_id: qId,
      question_text: val.qText,
      selected_option: val.option
    }));
    
    if (answersList.length === 0) return;
    
    setSubmittingInterview(true);
    setError('');
    setExecutionResult(null);
    
    try {
      const res = await api.submitInterview(incidentId, answersList, geminiApiKey);
      setIncident(res.incident);
      setInvestigation(res.investigation);
    } catch (err: any) {
      setError(err.message || 'Failed to submit interview answers');
    } finally {
      setSubmittingInterview(false);
    }
  };

  const handleDownloadReport = async () => {
    if (!incident) return;
    try {
      await api.downloadReport(incident.id, incident.attack_type);
    } catch (err: any) {
      setError(err.message || 'PDF download failed');
    }
  };

  if (loading) {
    return (
      <div style={{ textAlign: 'center', padding: '100px', color: 'var(--cyber-cyan)' }}>
        RETRIEVING SECURITY ARCHIVE RECORDS...
      </div>
    );
  }

  if (!incident) {
    return (
      <div className="cyber-card" style={{ textAlign: 'center', padding: '40px' }}>
        <h3>Incident Record Not Found</h3>
        <button className="btn btn-secondary" onClick={onBack} style={{ marginTop: '15px' }}>
          Back to Dashboard
        </button>
      </div>
    );
  }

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
      {/* Back Button */}
      <button className="btn btn-secondary" onClick={onBack} style={{ marginBottom: '20px' }}>
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" style={{ marginRight: '6px' }}>
          <line x1="19" y1="12" x2="5" y2="12"/>
          <polyline points="12 19 5 12 12 5"/>
        </svg>
        Dashboard
      </button>

      {/* Header */}
      <div className="incident-header">
        <div className="incident-title-block">
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <h2>Incident #{incident.id}: {incident.attack_type}</h2>
            <span className={`badge ${getSeverityClass(incident.severity)}`}>
              {incident.severity}
            </span>
            <span className="badge badge-status">
              {incident.status}
            </span>
          </div>
          <p>Assigned threat score: <strong style={{ color: incident.threat_score > 75 ? 'var(--cyber-red)' : 'var(--cyber-amber)' }}>{incident.threat_score}/100</strong> | Class probability: <strong>{(incident.predicted_probability * 100).toFixed(1)}%</strong></p>
        </div>
        
        {investigation && (
          <button className="btn btn-primary" onClick={handleDownloadReport}>
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" style={{ marginRight: '6px' }}>
              <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/>
              <polyline points="7 10 12 15 17 10"/>
              <line x1="12" y1="15" x2="12" y2="3"/>
            </svg>
            Export PDF Report
          </button>
        )}
      </div>

      {/* Threat Intelligence enrichment details */}
      {incident && incident.attacker_country && (
        <div className="cyber-card" style={{ 
          display: 'flex', 
          justifyContent: 'space-between', 
          alignItems: 'center', 
          marginBottom: '20px',
          padding: '12px 20px',
          background: 'linear-gradient(90deg, rgba(0, 229, 255, 0.05) 0%, rgba(11, 15, 25, 0.5) 100%)',
          border: '1px solid var(--border-light)'
        }}>
          <div style={{ display: 'flex', gap: '25px', alignItems: 'center' }}>
            <div>
              <span style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'block', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Origin Country</span>
              <span style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <span style={{ fontSize: '18px' }}>
                  {incident.attacker_country === 'RU' ? '🇷🇺' : 
                   incident.attacker_country === 'CN' ? '🇨🇳' : 
                   incident.attacker_country === 'NL' ? '🇳🇱' : 
                   incident.attacker_country === 'UA' ? '🇺🇦' : 
                   incident.attacker_country === 'US' ? '🇺🇸' : 
                   incident.attacker_country === 'GB' ? '🇬🇧' : 
                   incident.attacker_country === 'DE' ? '🇩🇪' : 
                   incident.attacker_country === 'FR' ? '🇫🇷' : '🌐'}
                </span>
                {incident.attacker_country}
              </span>
            </div>
            <div style={{ width: '1px', height: '24px', backgroundColor: 'var(--border-light)' }}></div>
            <div>
              <span style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'block', textTransform: 'uppercase', letterSpacing: '0.05em' }}>Attacker ISP</span>
              <span style={{ fontSize: '15px', fontWeight: 700, color: 'var(--cyber-cyan)' }}>{incident.attacker_isp || 'Unknown Provider'}</span>
            </div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <span style={{ fontSize: '11px', color: 'var(--text-secondary)', display: 'block', textTransform: 'uppercase', letterSpacing: '0.05em' }}>IP Abuse Score</span>
            <span style={{ 
              fontSize: '16px', 
              fontWeight: 800, 
              color: incident.reputation_score > 75 ? 'var(--cyber-red)' : incident.reputation_score > 40 ? 'var(--cyber-amber)' : 'var(--cyber-green)'
            }}>
              {incident.reputation_score}% Malicious
            </span>
          </div>
        </div>
      )}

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

      {/* If not investigated yet */}
      {!investigation && (
        <div className="cyber-card" style={{ textAlign: 'center', padding: '40px', marginBottom: '30px', border: '1px solid rgba(0, 229, 255, 0.2)' }}>
          <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="var(--cyber-cyan)" strokeWidth="1.5" style={{ marginBottom: '15px', filter: 'drop-shadow(0 0 6px var(--cyber-cyan))' }}>
            <circle cx="12" cy="12" r="10"/>
            <line x1="12" y1="16" x2="12" y2="12"/>
            <line x1="12" y1="8" x2="12.01" y2="8"/>
          </svg>
          <h3 style={{ fontSize: '18px', marginBottom: '8px' }}>Security Incident Awaiting AI Analyst Reasoning</h3>
          <p style={{ color: 'var(--text-secondary)', maxWidth: '550px', margin: '0 auto 20px' }}>
            The log dataset is classified by the Machine Learning module. Click below to launch the cognitive reasoning agent to build the timeline, map affected systems, and generate containment commands.
          </p>
          <button className="btn btn-primary" onClick={handleRunInvestigation} disabled={investigating}>
            {investigating ? 'AI ANALYST IS REASONING OVER DATA...' : 'LAUNCH AI INVESTIGATION ENGINE'}
          </button>
        </div>
      )}

      {/* Proactive Interview Questionnaire Card */}
      {investigation && interviewQuestions.length > 0 && incident.status !== 'Contained' && (
        <div className="cyber-card" style={{ 
          marginBottom: '25px', 
          border: '1px solid var(--cyber-cyan)',
          boxShadow: 'var(--glow-cyan)',
          background: 'linear-gradient(135deg, rgba(0, 229, 255, 0.03) 0%, var(--bg-surface) 100%)'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--cyber-cyan)', fontWeight: 700, fontSize: '14px', marginBottom: '15px', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
              <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
            </svg>
            SOC Coordinator Proactive Interview (Grill Me)
          </div>
          
          <div style={{ display: 'flex', flexDirection: 'column', gap: '15px' }}>
            {interviewQuestions.map((q) => (
              <div key={q.id} style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <span style={{ fontSize: '13px', fontWeight: 600, color: 'var(--text-primary)' }}>{q.question}</span>
                <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                  {q.options.map((opt: string) => {
                    const isSelected = interviewAnswers[q.id]?.option === opt;
                    return (
                      <button 
                        key={opt}
                        className="btn"
                        onClick={() => setInterviewAnswers(prev => ({
                          ...prev,
                          [q.id]: { qText: q.question, option: opt }
                        }))}
                        style={{
                          fontSize: '12px',
                          padding: '6px 12px',
                          border: `1px solid ${isSelected ? 'var(--cyber-cyan)' : 'var(--border-light)'}`,
                          backgroundColor: isSelected ? 'rgba(0, 229, 255, 0.08)' : 'transparent',
                          color: isSelected ? 'var(--cyber-cyan)' : 'var(--text-secondary)'
                        }}
                      >
                        {opt}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
            
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '10px' }}>
              <button 
                className="btn btn-primary"
                onClick={handleSubmitInterview}
                disabled={submittingInterview || Object.keys(interviewAnswers).length < interviewQuestions.length}
                style={{ 
                  opacity: Object.keys(interviewAnswers).length < interviewQuestions.length ? 0.5 : 1,
                  cursor: Object.keys(interviewAnswers).length < interviewQuestions.length ? 'not-allowed' : 'pointer'
                }}
              >
                {submittingInterview ? 'RE-EVALUATING SYSTEM STATE...' : 'RE-RUN AI ANALYSIS WITH DIRECTIVES'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Main Grid: Left is Investigation tabs, Right is Chat */}
      {investigation && (
        <div className="incident-grid">
          {/* Left panel: Details tabs */}
          <div className="analysis-blocks">
            <div className="detail-tabs">
              <span 
                className={`detail-tab ${activeTab === 'investigation' ? 'active' : ''}`}
                onClick={() => setActiveTab('investigation')}
              >
                Analyst Findings
              </span>
              <span 
                className={`detail-tab ${activeTab === 'timeline' ? 'active' : ''}`}
                onClick={() => setActiveTab('timeline')}
              >
                Event Timeline
              </span>
              <span 
                className={`detail-tab ${activeTab === 'dialogue' ? 'active' : ''}`}
                onClick={() => setActiveTab('dialogue')}
              >
                Agent Team Dialogue
              </span>
              <span 
                className={`detail-tab ${activeTab === 'logs' ? 'active' : ''}`}
                onClick={() => setActiveTab('logs')}
              >
                Raw Logs ({events.length})
              </span>
            </div>

            {/* TAB 1: Analyst investigation findings */}
            {activeTab === 'investigation' && (
              <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column', gap: '25px' }}>
                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/>
                      <polyline points="14 2 14 8 20 8"/>
                      <line x1="16" y1="13" x2="8" y2="13"/>
                      <line x1="16" y1="17" x2="8" y2="17"/>
                      <polyline points="10 9 9 9 8 9"/>
                    </svg>
                    Incident Summary
                  </div>
                  <div className="analysis-block-content">{investigation.summary}</div>
                </div>

                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <circle cx="12" cy="12" r="10"/>
                      <line x1="12" y1="8" x2="12" y2="12"/>
                      <line x1="12" y1="16" x2="12.01" y2="16"/>
                    </svg>
                    Root Cause Analysis
                  </div>
                  <div className="analysis-block-content">{investigation.root_cause}</div>
                </div>

                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                      <line x1="12" y1="9" x2="12" y2="13"/>
                      <line x1="12" y1="17" x2="12.01" y2="17"/>
                    </svg>
                    Potential Risk & Impact
                  </div>
                  <div className="analysis-block-content">{investigation.risk_explanation}</div>
                </div>

                {/* Affected Assets list */}
                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <rect x="2" y="2" width="20" height="8" rx="2" ry="2"/>
                      <rect x="2" y="14" width="20" height="8" rx="2" ry="2"/>
                      <line x1="6" y1="6" x2="6.01" y2="6"/>
                      <line x1="6" y1="18" x2="6.01" y2="18"/>
                    </svg>
                    Affected Assets Mapping
                  </div>
                  {investigation.affected_assets.length === 0 ? (
                    <div style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>No specific assets identified.</div>
                  ) : (
                    <div className="table-container">
                      <table className="cyber-table" style={{ marginTop: '5px' }}>
                        <thead>
                          <tr>
                            <th>Type</th>
                            <th>Identifier</th>
                            <th>Role in Attack</th>
                          </tr>
                        </thead>
                        <tbody>
                          {investigation.affected_assets.map((asset, aIdx) => (
                            <tr key={aIdx}>
                              <td style={{ fontWeight: 600 }}>{asset.type}</td>
                              <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--cyber-cyan)' }}>{asset.name}</td>
                              <td>{asset.role}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Mitigations panel */}
                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <path d="M5.05 9a5 5 0 0 1-1.07 1.07z"/>
                      <path d="M9 5.05a5 5 0 0 1 1.07-1.07z"/>
                      <path d="M2 2l20 20"/>
                      <path d="M22 2l-20 20"/>
                    </svg>
                    Containment & Containment Command Generator (Suggestions Only)
                  </div>
                  
                  <div className="mitigation-tabs">
                    <button 
                      className={`mitigation-tab ${activeCmdTab === 'firewall' ? 'active' : ''}`}
                      onClick={() => setActiveCmdTab('firewall')}
                    >
                      Firewall Rules
                    </button>
                    <button 
                      className={`mitigation-tab ${activeCmdTab === 'bash' ? 'active' : ''}`}
                      onClick={() => setActiveCmdTab('bash')}
                    >
                      Linux Bash
                    </button>
                    <button 
                      className={`mitigation-tab ${activeCmdTab === 'powershell' ? 'active' : ''}`}
                      onClick={() => setActiveCmdTab('powershell')}
                    >
                      PowerShell
                    </button>
                  </div>

                  {copySuccess && (
                    <div style={{ color: 'var(--cyber-green)', fontSize: '12px', marginBottom: '8px', fontWeight: 600 }}>
                      {copySuccess}
                    </div>
                  )}

                  <div className="code-block-container">
                    {activeCmdTab === 'firewall' && (
                      <>
                        <button className="copy-btn" onClick={() => handleCopyCommand(investigation.commands.firewall)}>Copy</button>
                        <pre className="code-block">{investigation.commands.firewall || '# No firewall rules generated'}</pre>
                      </>
                    )}
                    {activeCmdTab === 'bash' && (
                      <>
                        <button className="copy-btn" onClick={() => handleCopyCommand(investigation.commands.bash)}>Copy</button>
                        <pre className="code-block">{investigation.commands.bash || '# No Bash command scripts generated'}</pre>
                      </>
                    )}
                    {activeCmdTab === 'powershell' && (
                      <>
                        <button className="copy-btn" onClick={() => handleCopyCommand(investigation.commands.powershell)}>Copy</button>
                        <pre className="code-block">{investigation.commands.powershell || '# No PowerShell command scripts generated'}</pre>
                      </>
                    )}
                  </div>

                  {/* SOAR Active Execution */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', marginTop: '12px' }}>
                    <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                      <button 
                        className="btn btn-primary"
                        onClick={() => handleExecute(activeCmdTab)}
                        disabled={executing || user?.role !== 'admin' || incident?.status === 'Contained'}
                        style={{ 
                          height: '38px',
                          opacity: user?.role === 'admin' && incident?.status !== 'Contained' ? 1 : 0.45,
                          cursor: user?.role === 'admin' && incident?.status !== 'Contained' ? 'pointer' : 'not-allowed'
                        }}
                        title={user?.role !== 'admin' ? 'Requires administrator privileges' : incident?.status === 'Contained' ? 'Threat already contained' : ''}
                      >
                        {executing ? 'RUNNING SOAR SCRIPT...' : incident?.status === 'Contained' ? 'ATTACK CONTAINED' : `RUN ACTIVE CONTAINMENT`}
                      </button>
                      {user?.role !== 'admin' && (
                        <span style={{ fontSize: '11px', color: 'var(--cyber-red)', fontWeight: 600 }}>
                          * Admin privileges required to execute containment commands.
                        </span>
                      )}
                    </div>

                    {executionResult && (
                      <pre style={{
                        backgroundColor: '#070a13',
                        border: '1px solid var(--border-light)',
                        borderRadius: '6px',
                        padding: '12px 16px',
                        fontFamily: 'var(--font-mono)',
                        fontSize: '12px',
                        color: 'var(--cyber-green)',
                        whiteSpace: 'pre-wrap',
                        maxHeight: '200px',
                        overflowY: 'auto'
                      }}>
                        {executionResult}
                      </pre>
                    )}
                  </div>
                </div>

                {/* Recommendations checklist */}
                <div>
                  <div className="analysis-block-title">
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                      <polyline points="9 11 12 14 22 4"/>
                      <path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/>
                    </svg>
                    Mitigation Checklist
                  </div>
                  <ul style={{ listStyle: 'none', display: 'flex', flexDirection: 'column', gap: '8px', paddingLeft: '4px' }}>
                    {investigation.recommendations.map((rec, rIdx) => (
                      <li key={rIdx} style={{ display: 'flex', gap: '10px', fontSize: '14px', alignItems: 'flex-start' }}>
                        <span style={{ color: 'var(--cyber-cyan)', fontWeight: 700 }}>✓</span>
                        <span>{rec}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {/* TAB: SOC Agent Team Dialogue */}
            {activeTab === 'dialogue' && (
              <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column', gap: '15px' }}>
                <h3 style={{ fontSize: '16px' }}>Collaborative SOC Agent Team Dialogue</h3>
                <p style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '-8px' }}>
                  Dialogue transcript showing autonomous subagents collaborating and verifying company security playbooks.
                </p>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', marginTop: '10px' }}>
                  {investigation.agent_dialogue ? (
                    investigation.agent_dialogue.map((msg: any, mIdx: number) => {
                      const isCoordinator = msg.agent.includes('Coordinator');
                      const isForensics = msg.agent.includes('Forensics');
                      const isIntel = msg.agent.includes('Intel');
                      
                      const agentColor = isCoordinator ? 'var(--cyber-green)' : isForensics ? 'var(--cyber-cyan)' : isIntel ? 'var(--cyber-purple)' : 'var(--cyber-amber)';
                      
                      return (
                        <div key={mIdx} className="cyber-card" style={{ padding: '12px 16px', borderLeft: `4px solid ${agentColor}`, backgroundColor: 'rgba(0,0,0,0.1)' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', marginBottom: '6px' }}>
                            <span style={{ fontWeight: 800, color: agentColor, textTransform: 'uppercase', letterSpacing: '0.05em' }}>{msg.agent}</span>
                            <span style={{ color: 'var(--text-muted)' }}>{msg.timestamp ? new Date(msg.timestamp).toLocaleTimeString() : ''}</span>
                          </div>
                          <div style={{ fontSize: '13px', lineHeight: '1.5', color: '#f1f5f9' }}>{msg.message}</div>
                        </div>
                      );
                    })
                  ) : (
                    <div style={{ color: 'var(--text-secondary)', textAlign: 'center', padding: '20px' }}>
                      No agent logs recorded for this incident.
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* TAB 2: Visual Event Timeline */}
            {activeTab === 'timeline' && (
              <div className="cyber-card">
                <h3 style={{ fontSize: '16px', marginBottom: '20px' }}>Reconstruction Timeline</h3>
                
                {investigation.timeline.length === 0 ? (
                  <div style={{ color: 'var(--text-secondary)', padding: '20px' }}>Timeline details unavailable.</div>
                ) : (
                  <div className="timeline-list">
                    {investigation.timeline.map((item, tIdx) => (
                      <div className="timeline-item" key={tIdx}>
                        <div className={`timeline-dot ${item.severity.toLowerCase()}`}></div>
                        <div className="timeline-time">{new Date(item.timestamp).toLocaleString()}</div>
                        <div className="timeline-desc" style={{ fontWeight: item.severity === 'High' ? 600 : 400 }}>{item.event}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* TAB 3: Interactive Structured Logs Table */}
            {activeTab === 'logs' && (
              <div className="cyber-card" style={{ padding: '16px' }}>
                <h3 style={{ fontSize: '16px', marginBottom: '15px' }}>Unified Parsed Logs Grid</h3>
                <div className="table-container" style={{ maxHeight: '500px', overflowY: 'auto' }}>
                  <table className="cyber-table" style={{ fontSize: '12px' }}>
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>User</th>
                        <th>Source IP</th>
                        <th>Dest IP</th>
                        <th>Action</th>
                        <th>Status</th>
                        <th>Details</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.map((e, eIdx) => (
                        <tr key={eIdx}>
                          <td style={{ whiteSpace: 'nowrap', fontFamily: 'var(--font-mono)' }}>{e.timestamp.substring(0, 19).replace('T', ' ')}</td>
                          <td style={{ fontWeight: 600 }}>{e.user}</td>
                          <td style={{ fontFamily: 'var(--font-mono)' }}>{e.source_ip || '-'}</td>
                          <td style={{ fontFamily: 'var(--font-mono)' }}>{e.dest_ip || '-'}</td>
                          <td style={{ fontWeight: 600 }}>{e.action}</td>
                          <td>
                            <span style={{ 
                              color: e.status.toLowerCase() === 'success' || e.status.toLowerCase() === 'allowed' ? 'var(--cyber-green)' : 'var(--cyber-red)',
                              fontWeight: 700
                            }}>
                              {e.status}
                            </span>
                          </td>
                          <td style={{ color: 'var(--text-secondary)' }}>{e.message}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>

          {/* Right panel: AI Chat Sidebar */}
          <div className="chat-container">
            <div className="chat-header">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5">
                <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>
              </svg>
              <h3>AI Threat Analyst</h3>
            </div>

            <div className="chat-messages">
              <div className="chat-bubble assistant">
                Greetings. I have investigated this security threat. Feel free to ask me questions, for example:
                <ul style={{ margin: '8px 0 0 18px', padding: 0, fontSize: '13px', color: 'var(--text-secondary)' }}>
                  <li>"What systems are affected?"</li>
                  <li>"Why was this attack flagged?"</li>
                  <li>"Explain the attack timeline."</li>
                  <li>"Show the PowerShell script I should run."</li>
                </ul>
              </div>

              {chatMessages.map((msg) => (
                <div key={msg.id} className={`chat-bubble ${msg.role}`}>
                  {msg.message}
                </div>
              ))}
              <div ref={chatBottomRef} />
            </div>

            <form className="chat-input-area" onSubmit={handleSendChat}>
              <input
                type="text"
                className="chat-input"
                placeholder="Ask about the incident..."
                value={chatInput}
                onChange={(e) => setChatInput(e.target.value)}
                disabled={sendingChat}
              />
              <button 
                type="submit" 
                className="btn btn-primary" 
                style={{ padding: '10px 15px' }}
                disabled={sendingChat || !chatInput.trim()}
              >
                {sendingChat ? '...' : 'SEND'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};

export default IncidentDetail;
