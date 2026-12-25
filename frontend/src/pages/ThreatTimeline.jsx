import React, { useState, useEffect } from 'react';
import { Clock, Search, Filter, ShieldAlert, AlertCircle, RefreshCw, CheckCircle2, ShieldCheck, ShieldX } from 'lucide-react';
import { alertsAPI, getApiErrorMessage } from '../services/api';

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
      hour12: true,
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
  const [errorMessage, setErrorMessage] = useState('');

  const fetchAlerts = async () => {
    try {
      const data = await alertsAPI.getAlerts(severityFilter, search, 100);
      setAlerts(data || []);
      setErrorMessage('');
    } catch (err) {
      console.error("Error fetching threat timeline:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to load threat events from backend. Render server may be waking up."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 3000);
    return () => clearInterval(interval);
  }, [search, severityFilter]);

  const getDetectionOutcome = (item) => {
    if (item.is_read) {
      return {
        label: 'Resolved & Acknowledged',
        icon: CheckCircle2,
        style: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
      };
    }
    if (item.severity === 'High') {
      return {
        label: 'Critical Threat / Mitigation Required',
        icon: ShieldX,
        style: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
      };
    }
    if (item.severity === 'Medium') {
      return {
        label: 'Suspicious Flow / Flagged for Review',
        icon: ShieldAlert,
        style: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
      };
    }
    return {
      label: 'Telemetry Logged',
      icon: ShieldCheck,
      style: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
    };
  };

  return (
    <div className="space-y-6">
      {/* Error Banner */}
      {errorMessage && (
        <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0 text-amber-400" />
            <span>{errorMessage}</span>
          </div>
          <button
            onClick={fetchAlerts}
            className="px-3 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retry
          </button>
        </div>
      )}

      {/* Search and Filters */}
      <div className="glass-panel p-5 rounded-2xl flex flex-col sm:flex-row items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <Clock className="w-5 h-5 text-purple-400" /> Chronological Threat Timeline
          </h2>
          <p className="text-xs text-gray-400 mt-1">
            Real-time audit log of ML signature alerts and zero-day anomalies (Indian Standard Time - IST)
          </p>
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
          {loading && alerts.length === 0 ? (
            <p className="text-xs text-gray-500 py-6 text-center">Loading threat timeline events...</p>
          ) : alerts.length === 0 ? (
            <p className="text-xs text-gray-500 py-6 text-center">No matching threat incidents found in the database.</p>
          ) : (
            alerts.map((item) => {
              const outcome = getDetectionOutcome(item);
              const OutcomeIcon = outcome.icon;
              return (
                <div key={item.id} className="relative group">
                  {/* Timeline Dot */}
                  <div
                    className={`absolute -left-[31px] top-1.5 w-4 h-4 rounded-full border-2 bg-dark-bg transition-transform group-hover:scale-125 ${
                      item.severity === 'High'
                        ? 'border-rose-500 bg-rose-500/20'
                        : item.severity === 'Medium'
                        ? 'border-amber-500 bg-amber-500/20'
                        : 'border-blue-500 bg-blue-500/20'
                    }`}
                  />

                  <div className="glass-panel p-4 rounded-xl border border-dark-border hover:border-blue-500/30 transition-all">
                    <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 mb-2">
                      <div className="flex items-center space-x-2">
                        <span className="font-bold text-sm text-white">{item.attack_type}</span>
                        <span
                          className={`text-[10px] px-2.5 py-0.5 rounded-full font-mono font-semibold ${
                            item.severity === 'High'
                              ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                              : item.severity === 'Medium'
                              ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                              : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                          }`}
                        >
                          {item.severity} (Risk: {item.risk_score})
                        </span>
                      </div>
                      <span className="text-[11px] text-gray-400 font-mono">
                        {formatIndianTime(item.timestamp)}
                      </span>
                    </div>

                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
                      <p className="text-xs text-gray-400 font-mono">
                        Network Flow: <span className="text-blue-400">{item.src_ip}:{item.src_port}</span> &rarr;{' '}
                        <span className="text-purple-400">{item.dst_ip}:{item.dst_port}</span> ({item.protocol})
                      </p>

                      {/* Detection Outcome */}
                      <div className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[10px] font-mono border ${outcome.style}`}>
                        <OutcomeIcon className="w-3 h-3" />
                        <span>Outcome: {outcome.label}</span>
                      </div>
                    </div>

                    {item.recommendation && (
                      <div className="p-2.5 rounded-lg bg-dark-bg/60 border border-dark-border text-xs text-emerald-400/90 font-sans">
                        <strong className="text-white">Mitigation Recommendation:</strong> {item.recommendation}
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
