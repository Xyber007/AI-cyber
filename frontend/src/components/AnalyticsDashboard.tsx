import React, { useState, useEffect } from 'react';
import { api } from '../services/api';

interface CampaignItem {
  id: number;
  name: string;
  subnet: string;
  attack_type: string;
  incidents_count: number;
  severity: string;
}

interface AnalyticsData {
  total_incidents: number;
  severity_counts: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  category_distribution: { name: string; value: number }[];
  daily_volumes: { date: string; count: number }[];
  campaigns: CampaignItem[];
}

const AnalyticsDashboard: React.FC = () => {
  const [data, setData] = useState<AnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const fetchAnalytics = async () => {
    try {
      const result = await api.getAnalytics();
      setData(result);
    } catch (err: any) {
      setError(err.message || 'Failed to load analytics data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAnalytics();
  }, []);

  if (loading) {
    return (
      <div style={{ textAlign: 'center', padding: '100px 0', color: 'var(--cyber-cyan)' }}>
        LOADING GLOBAL SYSTEM ANALYTICS...
      </div>
    );
  }

  if (error || !data) {
    return (
      <div style={{
        backgroundColor: 'rgba(255, 23, 68, 0.1)',
        border: '1px solid rgba(255, 23, 68, 0.25)',
        color: 'var(--cyber-red)',
        padding: '20px',
        borderRadius: '8px',
        textAlign: 'center'
      }}>
        {error || 'No analytics datasets compiled.'}
      </div>
    );
  }

  // Calculate maximum daily count for SVG chart scaling
  const maxDailyCount = Math.max(...data.daily_volumes.map((d) => d.count), 1);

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
          <h2>Threat Intelligence & Analytics</h2>
          <p>Global statistics, threat trends, and coordinated campaign clusters</p>
        </div>
        <button className="btn btn-secondary" onClick={fetchAnalytics}>
          REFRESH DATA
        </button>
      </div>

      {/* Grid of Key Scorecards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '20px', marginBottom: '30px' }}>
        
        <div className="cyber-card metric-card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
          <div className="cyber-card-title">Total Incidents</div>
          <div className="metric-val" style={{ color: 'var(--cyber-cyan)' }}>{data.total_incidents}</div>
        </div>

        <div className="cyber-card metric-card" style={{ borderLeft: '3px solid var(--cyber-red)' }}>
          <div className="cyber-card-title">Critical</div>
          <div className="metric-val" style={{ color: 'var(--cyber-red)' }}>{data.severity_counts.Critical}</div>
        </div>

        <div className="cyber-card metric-card" style={{ borderLeft: '3px solid var(--cyber-amber)' }}>
          <div className="cyber-card-title">High Severity</div>
          <div className="metric-val" style={{ color: 'var(--cyber-amber)' }}>{data.severity_counts.High}</div>
        </div>

        <div className="cyber-card metric-card" style={{ borderLeft: '3px solid var(--cyber-purple)' }}>
          <div className="cyber-card-title">Medium Severity</div>
          <div className="metric-val" style={{ color: 'var(--cyber-purple)' }}>{data.severity_counts.Medium}</div>
        </div>

        <div className="cyber-card metric-card" style={{ borderLeft: '3px solid var(--cyber-green)' }}>
          <div className="cyber-card-title">Low Severity</div>
          <div className="metric-val" style={{ color: 'var(--cyber-green)' }}>{data.severity_counts.Low}</div>
        </div>

      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '30px', marginBottom: '30px' }}>
        
        {/* Daily Volume Trend SVG Chart */}
        <div className="cyber-card" style={{ display: 'flex', flexDirection: 'column' }}>
          <h3 style={{ fontSize: '16px', marginBottom: '15px' }}>Daily Incident Volume (Last 7 Days)</h3>
          
          <div style={{ flexGrow: 1, minHeight: '220px', position: 'relative', marginTop: '10px' }}>
            <svg width="100%" height="200" viewBox="0 0 500 200" style={{ overflow: 'visible' }}>
              {/* Grid Lines */}
              <line x1="40" y1="20" x2="480" y2="20" stroke="var(--border-light)" strokeDasharray="3,3" />
              <line x1="40" y1="80" x2="480" y2="80" stroke="var(--border-light)" strokeDasharray="3,3" />
              <line x1="40" y1="140" x2="480" y2="140" stroke="var(--border-light)" strokeDasharray="3,3" />
              <line x1="40" y1="170" x2="480" y2="170" stroke="var(--border-light)" />

              {/* Y Axis labels */}
              <text x="15" y="24" fill="var(--text-secondary)" fontSize="10" fontFamily="var(--font-mono)">{maxDailyCount}</text>
              <text x="15" y="84" fill="var(--text-secondary)" fontSize="10" fontFamily="var(--font-mono)">{Math.round(maxDailyCount / 2)}</text>
              <text x="15" y="144" fill="var(--text-secondary)" fontSize="10" fontFamily="var(--font-mono)">0</text>

              {/* Render Trend bars */}
              {data.daily_volumes.map((dItem, idx) => {
                const barWidth = 35;
                const gap = 20;
                const startX = 60 + idx * (barWidth + gap);
                const heightFraction = dItem.count / maxDailyCount;
                const barHeight = heightFraction * 130;
                const startY = 170 - barHeight;

                return (
                  <g key={idx}>
                    {/* Hover tooltip hint */}
                    <title>{`${dItem.date}: ${dItem.count} Incidents`}</title>
                    {/* Glowing bar */}
                    <rect 
                      x={startX} 
                      y={startY} 
                      width={barWidth} 
                      height={barHeight} 
                      fill="url(#barGradient)" 
                      rx="3"
                      style={{ 
                        filter: 'drop-shadow(0 0 2px rgba(0, 229, 255, 0.35))',
                        transition: 'all 0.5s ease' 
                      }}
                    />
                    {/* Date label */}
                    <text 
                      x={startX + barWidth / 2} 
                      y="190" 
                      fill="var(--text-secondary)" 
                      fontSize="9" 
                      fontFamily="var(--font-mono)" 
                      textAnchor="middle"
                    >
                      {dItem.date.substring(5)}
                    </text>
                    {/* Count value */}
                    {dItem.count > 0 && (
                      <text 
                        x={startX + barWidth / 2} 
                        y={startY - 6} 
                        fill="var(--cyber-cyan)" 
                        fontSize="10" 
                        fontWeight="bold"
                        fontFamily="var(--font-mono)" 
                        textAnchor="middle"
                      >
                        {dItem.count}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Gradients declaration */}
              <defs>
                <linearGradient id="barGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="var(--cyber-cyan)" />
                  <stop offset="100%" stopColor="rgba(0, 229, 255, 0.1)" />
                </linearGradient>
              </defs>
            </svg>
          </div>
        </div>

        {/* Threat Distribution pie list */}
        <div className="cyber-card">
          <h3 style={{ fontSize: '16px', marginBottom: '15px' }}>Incident Vector Breakdown</h3>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '15px', marginTop: '10px' }}>
            {data.category_distribution.length === 0 ? (
              <div style={{ color: 'var(--text-muted)', textAlign: 'center', padding: '20px' }}>
                No threat events logged yet.
              </div>
            ) : (
              data.category_distribution.map((cat, idx) => {
                const percentage = data.total_incidents > 0 ? (cat.value / data.total_incidents) * 100 : 0;
                
                return (
                  <div key={idx}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '13px', marginBottom: '4px' }}>
                      <span style={{ fontWeight: 600 }}>{cat.name}</span>
                      <span style={{ color: 'var(--cyber-cyan)', fontWeight: 700 }}>
                        {cat.value} ({percentage.toFixed(0)}%)
                      </span>
                    </div>
                    <div style={{ height: '8px', backgroundColor: 'var(--border-light)', borderRadius: '4px', overflow: 'hidden' }}>
                      <div style={{ 
                        height: '100%', 
                        width: `${percentage}%`, 
                        backgroundColor: 'var(--cyber-cyan)',
                        boxShadow: '0 0 6px var(--cyber-cyan)'
                      }}></div>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

      </div>

      {/* Identified Coordinated Campaigns */}
      <div className="cyber-card">
        <h3 style={{ fontSize: '16px', marginBottom: '15px' }}>
          Identified Coordinated Attack Campaigns
        </h3>
        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', marginBottom: '15px' }}>
          Our heuristics engine clusters incidents sharing the same attacker subnet range (/24) targeting our systems.
        </p>

        <div className="table-container">
          <table className="cyber-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Campaign Name</th>
                <th>Subnet Range</th>
                <th>Attack Types</th>
                <th>Incident Count</th>
                <th>Threat Severity</th>
              </tr>
            </thead>
            <tbody>
              {data.campaigns.map((camp) => (
                <tr key={camp.id}>
                  <td style={{ fontWeight: 700, color: 'var(--text-secondary)' }}>#{camp.id}</td>
                  <td style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{camp.name}</td>
                  <td style={{ fontFamily: 'var(--font-mono)', color: 'var(--cyber-cyan)' }}>{camp.subnet}</td>
                  <td>{camp.attack_type}</td>
                  <td style={{ fontWeight: 700, textAlign: 'center' }}>{camp.incidents_count} events</td>
                  <td>
                    <span className={`badge ${getSeverityClass(camp.severity)}`}>
                      {camp.severity}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default AnalyticsDashboard;
