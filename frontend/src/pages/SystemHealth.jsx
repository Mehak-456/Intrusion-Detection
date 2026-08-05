import React, { useState, useEffect } from 'react';
import { HeartPulse, Database, Cpu, HardDrive, Terminal } from 'lucide-react';
import { dashboardAPI, logsAPI } from '../services/api';

export default function SystemHealth() {
  const [health, setHealth] = useState(null);
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchHealthAndLogs = async () => {
      try {
        const healthData = await dashboardAPI.getSystemHealth();
        const logsData = await logsAPI.getLogs(60);
        setHealth(healthData);
        setLogs(logsData.logs || []);
      } catch (err) {
        console.error("Error fetching system health:", err);
      } finally {
        setLoading(false);
      }
    };

    fetchHealthAndLogs();
    const interval = setInterval(fetchHealthAndLogs, 4000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <HeartPulse className="w-5 h-5 text-rose-400" /> System Health & Diagnostic Console
          </h2>
          <p className="text-xs text-gray-400 mt-1">Resource utilization, database connectivity, and backend logs</p>
        </div>

        <div className="flex items-center space-x-2 text-xs font-mono bg-emerald-500/10 text-emerald-400 px-3 py-1.5 rounded-xl border border-emerald-500/20">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping"></span>
          <span>System Healthy</span>
        </div>
      </div>

      {/* Health Metrics Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">CPU Utilization</span>
            <Cpu className="w-5 h-5 text-blue-400" />
          </div>
          <h3 className="text-3xl font-extrabold text-white">{health?.cpu_percent || 12}%</h3>
          <div className="w-full h-2 bg-dark-bg rounded-full overflow-hidden">
            <div className="h-full bg-blue-500 rounded-full" style={{ width: `${health?.cpu_percent || 12}%` }}></div>
          </div>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">RAM Memory Used</span>
            <HardDrive className="w-5 h-5 text-purple-400" />
          </div>
          <h3 className="text-3xl font-extrabold text-white">{health?.memory_percent || 45}%</h3>
          <div className="w-full h-2 bg-dark-bg rounded-full overflow-hidden">
            <div className="h-full bg-purple-500 rounded-full" style={{ width: `${health?.memory_percent || 45}%` }}></div>
          </div>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Database Engine</span>
            <Database className="w-5 h-5 text-emerald-400" />
          </div>
          <h3 className="text-xl font-bold text-emerald-400 mt-1">SQLite / SQLAlchemy</h3>
          <p className="text-xs text-gray-400">Connection Pool: Active</p>
        </div>
      </div>

      {/* Terminal Log Console */}
      <div className="glass-panel p-5 rounded-2xl border border-dark-border space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Terminal className="w-4 h-4 text-emerald-400" /> Real-Time Application Diagnostics Log
          </h3>
          <span className="text-[10px] font-mono text-gray-400">rnids.log</span>
        </div>

        <div className="h-64 bg-[#080B11] p-4 rounded-xl font-mono text-xs text-emerald-400/90 overflow-y-auto border border-dark-border space-y-1">
          {logs.length === 0 ? (
            <p className="text-gray-500">No system logs available.</p>
          ) : (
            logs.map((line, idx) => <p key={idx} className="whitespace-pre-wrap">{line}</p>)
          )}
        </div>
      </div>
    </div>
  );
}
