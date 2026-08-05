import React, { useState, useEffect } from 'react';
import { Clock, Search, Filter, ShieldAlert } from 'lucide-react';
import { alertsAPI } from '../services/api';

const formatIndianTime = (ts) => {
  if (!ts) return '';
  try {
    return new Date(ts).toLocaleString('en-IN', {
      year: 'numeric',
      month: 'numeric',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true
    });
  } catch (e) {
    return String(ts);
  }
};

export default function ThreatTimeline() {
  const [alerts, setAlerts] = useState([]);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchAlerts = async () => {
      try {
        const data = await alertsAPI.getAlerts(severityFilter, search, 100);
        setAlerts(data);
      } catch (err) {
        console.error("Error fetching threat timeline:", err);
      } finally {
        setLoading(false);
      }
    };
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 3000);
    return () => clearInterval(interval);
  }, [search, severityFilter]);

  return (
    <div className="space-y-6">
      {/* Search and Filters */}
      <div className="glass-panel p-5 rounded-2xl flex flex-col sm:flex-row items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <Clock className="w-5 h-5 text-purple-400" /> Chronological Threat Timeline
          </h2>
          <p className="text-xs text-gray-400 mt-1">Audit log of all detected signature attacks and zero-day anomalies (Indian Standard Time - IST)</p>
        </div>

        <div className="flex items-center space-x-3 w-full sm:w-auto">
          <div className="relative flex-1 sm:w-64">
            <Search className="w-4 h-4 absolute left-3 top-3 text-gray-500" />
            <input
              type="text"
              placeholder="Search IP or Attack Type..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-dark-bg border border-dark-border rounded-xl pl-9 pr-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
            />
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-dark-bg border border-dark-border rounded-xl px-3 py-2 text-xs text-gray-300 focus:outline-none focus:border-blue-500"
          >
            <option value="">All Severities</option>
            <option value="High">High Severity</option>
            <option value="Medium">Medium Severity</option>
            <option value="Low">Low Severity</option>
          </select>
        </div>
      </div>

      {/* Timeline Stream */}
      <div className="glass-panel rounded-2xl p-6 border border-dark-border">
        <div className="relative pl-6 border-l-2 border-dark-border space-y-6">
          {alerts.length === 0 ? (
            <p className="text-xs text-gray-500 py-6 text-center">No matching threat incidents found.</p>
          ) : (
            alerts.map((item) => (
              <div key={item.id} className="relative group">
                {/* Timeline Dot */}
                <div className={`absolute -left-[31px] top-1.5 w-4 h-4 rounded-full border-2 bg-dark-bg transition-transform group-hover:scale-125 ${
                  item.severity === 'High' ? 'border-rose-500 bg-rose-500/20' :
                  item.severity === 'Medium' ? 'border-amber-500 bg-amber-500/20' : 'border-blue-500 bg-blue-500/20'
                }`} />

                <div className="glass-panel p-4 rounded-xl border border-dark-border hover:border-blue-500/30 transition-all">
                  <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 mb-2">
                    <div className="flex items-center space-x-2">
                      <span className="font-bold text-sm text-white">{item.attack_type}</span>
                      <span className={`text-[10px] px-2.5 py-0.5 rounded-full font-mono font-semibold ${
                        item.severity === 'High' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20' : 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                      }`}>
                        {item.severity} (Score: {item.risk_score})
                      </span>
                    </div>
                    <span className="text-[11px] text-gray-400 font-mono">
                      {formatIndianTime(item.timestamp)}
                    </span>
                  </div>

                  <p className="text-xs text-gray-400 font-mono mb-2">
                    Flow: <span className="text-blue-400">{item.src_ip}:{item.src_port}</span> &rarr; <span className="text-purple-400">{item.dst_ip}:{item.dst_port}</span> ({item.protocol})
                  </p>

                  {item.recommendation && (
                    <div className="p-2.5 rounded-lg bg-dark-bg/60 border border-dark-border text-xs text-emerald-400/90 font-sans">
                      <strong>Mitigation:</strong> {item.recommendation}
                    </div>
                  )}
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
