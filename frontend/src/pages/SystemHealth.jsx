import React, { useState, useEffect } from 'react';
import { HeartPulse, Database, Cpu, HardDrive, Terminal, AlertCircle, RefreshCw, Server } from 'lucide-react';
import { dashboardAPI, logsAPI, getApiErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function SystemHealth() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [health, setHealth] = useState(null);
  const [logs, setLogs] = useState([]);
  const [logsForbidden, setLogsForbidden] = useState(false);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const fetchHealthAndLogs = async () => {
    try {
      const healthData = await dashboardAPI.getSystemHealth();
      setHealth(healthData);
      setErrorMessage('');

      if (isAdmin) {
        try {
          const logsData = await logsAPI.getLogs(60);
          setLogs(logsData?.logs || []);
          setLogsForbidden(false);
        } catch (logErr) {
          if (logErr.response?.status === 403) {
            setLogsForbidden(true);
          } else {
            console.error("Error fetching system logs:", logErr);
          }
        }
      } else {
        setLogsForbidden(true);
      }
    } catch (err) {
      console.error("Error fetching system health:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to load system diagnostics from backend. Render server may be waking up."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHealthAndLogs();
    const interval = setInterval(fetchHealthAndLogs, 4000);
    return () => clearInterval(interval);
  }, [isAdmin]);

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
            onClick={fetchHealthAndLogs}
            className="px-3 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retry
          </button>
        </div>
      )}

      {/* Header */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <HeartPulse className="w-5 h-5 text-rose-400" /> System Health & Diagnostic Console
          </h2>
          <p className="text-xs text-gray-400 mt-1">
            Real-time resource utilization, database connectivity, and backend execution logs
          </p>
        </div>

        <div className={`flex items-center space-x-2 text-xs font-mono px-3 py-1.5 rounded-xl border ${
          health?.status === 'healthy'
            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
            : 'bg-amber-500/10 text-amber-400 border-amber-500/20'
        }`}>
          <span className={`w-2 h-2 rounded-full ${health?.status === 'healthy' ? 'bg-emerald-400 animate-ping' : 'bg-amber-400'}`}></span>
          <span>{health?.status ? `System ${health.status.toUpperCase()}` : 'Connecting...'}</span>
        </div>
      </div>

      {/* Health Metrics Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">CPU Utilization</span>
            <Cpu className="w-5 h-5 text-blue-400" />
          </div>
          <h3 className="text-3xl font-extrabold text-white">
            {health?.cpu_percent != null ? `${health.cpu_percent}%` : 'No data'}
          </h3>
          <div className="w-full h-2 bg-dark-bg rounded-full overflow-hidden">
            <div
              className="h-full bg-blue-500 rounded-full transition-all duration-500"
              style={{ width: `${health?.cpu_percent != null ? Math.min(100, health.cpu_percent) : 0}%` }}
            ></div>
          </div>
          <p className="text-[11px] text-gray-400">Host server processing load</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">RAM Memory Used</span>
            <HardDrive className="w-5 h-5 text-purple-400" />
          </div>
          <h3 className="text-3xl font-extrabold text-white">
            {health?.memory_percent != null ? `${health.memory_percent}%` : 'No data'}
          </h3>
          <div className="w-full h-2 bg-dark-bg rounded-full overflow-hidden">
            <div
              className="h-full bg-purple-500 rounded-full transition-all duration-500"
              style={{ width: `${health?.memory_percent != null ? Math.min(100, health.memory_percent) : 0}%` }}
            ></div>
          </div>
          <p className="text-[11px] text-gray-400">
            Available: {health?.memory_available_mb != null ? `${health.memory_available_mb} MB` : 'No data'}
          </p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Database Engine</span>
            <Database className="w-5 h-5 text-emerald-400" />
          </div>
          <h3 className="text-xl font-bold text-emerald-400 mt-1">SQLite / SQLAlchemy</h3>
          <p className="text-xs text-gray-400">
            Status: <span className="text-emerald-400 font-mono font-semibold">{health?.database_connected ? 'Connected' : 'Connecting...'}</span>
          </p>
          <p className="text-[11px] text-gray-500">Persistent disk storage</p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">ML Pipeline State</span>
            <Server className="w-5 h-5 text-cyan-400" />
          </div>
          <h3 className="text-xl font-bold text-cyan-400 mt-1">
            {health?.ml_pipeline_ready ? 'Pipeline Ready' : 'Loading Models...'}
          </h3>
          <p className="text-xs text-gray-400">
            RF + Autoencoder: <span className="text-emerald-400 font-mono">{health?.ml_pipeline_ready ? 'Online' : 'Initializing'}</span>
          </p>
          <p className="text-[11px] text-gray-500">Real-time inference active</p>
        </div>
      </div>

      {/* Terminal Log Console */}
      <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" /> Real-Time Application Diagnostics Log
          </h3>
          <span className="text-[10px] font-mono text-gray-400">rnids.log stream</span>
        </div>

        <div className="h-64 bg-[#080B11] p-4 rounded-xl font-mono text-xs text-emerald-400/90 overflow-y-auto border border-dark-border space-y-1">
          {logsForbidden ? (
            <p className="text-amber-400/90">
              Administrator privileges are required to inspect backend runtime logs.
            </p>
          ) : logs.length === 0 ? (
            <p className="text-gray-500">
              {loading ? 'Retrieving runtime execution logs...' : 'No system logs available.'}
            </p>
          ) : (
            logs.map((line, idx) => (
              <p key={idx} className="whitespace-pre-wrap leading-relaxed">
                {line}
              </p>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
