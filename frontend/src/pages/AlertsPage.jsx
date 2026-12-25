import React, { useState, useEffect } from 'react';
import { AlertTriangle, Download, Trash2, CheckCircle2, Eye, Search, Filter, AlertCircle, RefreshCw } from 'lucide-react';
import { alertsAPI, getApiErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';

const formatIndianTime = (ts) => {
  if (!ts) return '';
  try {
    const d = new Date(ts);
    return d.toLocaleString('en-IN', {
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

export default function AlertsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [alerts, setAlerts] = useState([]);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');
  const [exporting, setExporting] = useState(false);

  const fetchAlerts = async () => {
    try {
      const data = await alertsAPI.getAlerts(severityFilter, search, 100);
      setAlerts(data || []);
      setErrorMessage('');
    } catch (err) {
      console.error("Error fetching alerts:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to fetch security alerts. Render backend may be waking up."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 3000);
    return () => clearInterval(interval);
  }, [search, severityFilter]);

  const handleMarkRead = async (id) => {
    try {
      await alertsAPI.markAsRead(id);
      fetchAlerts();
    } catch (err) {
      console.error("Failed to mark alert as read:", err);
    }
  };

  const handleDelete = async (id) => {
    if (!window.confirm("Are you sure you want to delete this security alert?")) return;
    try {
      await alertsAPI.deleteAlert(id);
      fetchAlerts();
    } catch (err) {
      console.error("Failed to delete alert:", err);
    }
  };

  const handleExportCSV = async () => {
    setExporting(true);
    try {
      const blob = await alertsAPI.exportCSV();
      const url = window.URL.createObjectURL(new Blob([blob], { type: 'text/csv' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'rnids_security_alerts.csv';
      link.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('CSV export failed:', err);
      alert('Failed to export CSV. Please check backend connection.');
    } finally {
      setExporting(false);
    }
  };

  const handleExportJSON = async () => {
    setExporting(true);
    try {
      const data = await alertsAPI.exportJSON();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = 'rnids_security_alerts.json';
      link.click();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('JSON export failed:', err);
      alert('Failed to export JSON. Please check backend connection.');
    } finally {
      setExporting(false);
    }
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

      {/* Header & Export Actions */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <AlertTriangle className="w-5 h-5 text-rose-400" /> Security Alerts Management
          </h2>
          <p className="text-xs text-gray-400 mt-1">
            Review active security incidents, assign risk scores, and export audit reports
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            type="button"
            onClick={handleExportCSV}
            disabled={exporting}
            className="px-3.5 py-2 bg-dark-hover hover:bg-dark-border text-gray-200 text-xs font-semibold rounded-xl flex items-center space-x-2 border border-dark-border transition-colors disabled:opacity-50"
          >
            <Download className="w-4 h-4 text-emerald-400" />
            <span>{exporting ? 'Exporting...' : 'Export CSV'}</span>
          </button>
          <button
            type="button"
            onClick={handleExportJSON}
            disabled={exporting}
            className="px-3.5 py-2 bg-dark-hover hover:bg-dark-border text-gray-200 text-xs font-semibold rounded-xl flex items-center space-x-2 border border-dark-border transition-colors disabled:opacity-50"
          >
            <Download className="w-4 h-4 text-blue-400" />
            <span>{exporting ? 'Exporting...' : 'Export JSON'}</span>
          </button>
        </div>
      </div>

      {/* Search and Filter Controls */}
      <div className="glass-panel p-4 rounded-2xl border border-dark-border flex flex-col sm:flex-row items-center justify-between gap-4">
        <div className="relative flex-1 w-full sm:w-auto">
          <Search className="w-4 h-4 absolute left-3 top-3 text-gray-500" />
          <input
            type="text"
            placeholder="Search alerts by IP or Attack Verdict..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-dark-bg border border-dark-border rounded-xl pl-9 pr-3 py-2 text-xs text-white focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex items-center space-x-3 w-full sm:w-auto">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="bg-dark-bg border border-dark-border rounded-xl px-3 py-2 text-xs text-gray-300 focus:outline-none focus:border-blue-500 w-full sm:w-auto"
          >
            <option value="">All Severities</option>
            <option value="High">High Severity</option>
            <option value="Medium">Medium Severity</option>
            <option value="Low">Low Severity</option>
          </select>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="glass-panel rounded-2xl p-5 border border-dark-border overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-dark-border text-[11px] font-semibold text-gray-400 uppercase tracking-wider">
                <th className="pb-3 px-3">Timestamp (IST)</th>
                <th className="pb-3 px-3">Attack Verdict</th>
                <th className="pb-3 px-3">Risk Score</th>
                <th className="pb-3 px-3">Severity</th>
                <th className="pb-3 px-3">Source & Destination IP</th>
                <th className="pb-3 px-3">Protocol</th>
                <th className="pb-3 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-border/40 text-xs font-mono">
              {loading && alerts.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-gray-500 font-sans">
                    Loading security alerts...
                  </td>
                </tr>
              ) : alerts.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-gray-500 font-sans">
                    No security alerts recorded.
                  </td>
                </tr>
              ) : (
                alerts.map((item) => (
                  <tr
                    key={item.id}
                    className={`hover:bg-dark-hover/50 transition-colors ${item.is_read ? 'opacity-75' : ''}`}
                  >
                    <td className="py-3 px-3 text-gray-400">{formatIndianTime(item.timestamp)}</td>
                    <td className="py-3 px-3 font-semibold text-white">{item.attack_type}</td>
                    <td className="py-3 px-3 font-bold text-amber-400">{item.risk_score}</td>
                    <td className="py-3 px-3">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-semibold ${
                          item.severity === 'High'
                            ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                            : item.severity === 'Medium'
                            ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                            : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                        }`}
                      >
                        {item.severity}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-gray-300">
                      {item.src_ip}:{item.src_port} &rarr; {item.dst_ip}:{item.dst_port}
                    </td>
                    <td className="py-3 px-3 text-blue-400 uppercase">{item.protocol}</td>
                    <td className="py-3 px-3 text-right space-x-2">
                      <button
                        onClick={() => setSelectedAlert(item)}
                        title="View Details"
                        className="p-1.5 text-gray-400 hover:text-blue-400 hover:bg-blue-500/10 rounded-lg transition-colors"
                      >
                        <Eye className="w-4 h-4" />
                      </button>
                      {!item.is_read && (
                        <button
                          onClick={() => handleMarkRead(item.id)}
                          title="Mark as Read"
                          className="p-1.5 text-gray-400 hover:text-emerald-400 hover:bg-emerald-500/10 rounded-lg transition-colors"
                        >
                          <CheckCircle2 className="w-4 h-4" />
                        </button>
                      )}
                      {isAdmin && (
                        <button
                          onClick={() => handleDelete(item.id)}
                          title="Delete Alert (Admin only)"
                          className="p-1.5 text-gray-400 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg transition-colors"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Detail Modal */}
      {selectedAlert && (
        <div className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="glass-panel max-w-lg w-full p-6 rounded-3xl border border-dark-border space-y-4 shadow-2xl relative">
            <h3 className="text-lg font-bold text-white flex items-center justify-between">
              <span>Security Incident #{selectedAlert.id}</span>
              <button
                onClick={() => setSelectedAlert(null)}
                className="text-gray-400 hover:text-white text-sm"
              >
                ✕
              </button>
            </h3>

            <div className="space-y-2 text-xs font-mono bg-dark-bg p-4 rounded-xl border border-dark-border">
              <p>
                <strong className="text-gray-400">Attack Classification:</strong>{' '}
                <span className="text-white font-bold">{selectedAlert.attack_type}</span>
              </p>
              <p>
                <strong className="text-gray-400">Time (IST):</strong>{' '}
                <span className="text-blue-400">{formatIndianTime(selectedAlert.timestamp)}</span>
              </p>
              <p>
                <strong className="text-gray-400">Risk Score:</strong>{' '}
                <span className="text-rose-400 font-bold">{selectedAlert.risk_score} / 100</span>
              </p>
              <p>
                <strong className="text-gray-400">Severity:</strong>{' '}
                <span className="text-amber-400">{selectedAlert.severity}</span>
              </p>
              <p>
                <strong className="text-gray-400">Source:</strong> {selectedAlert.src_ip}:{selectedAlert.src_port}
              </p>
              <p>
                <strong className="text-gray-400">Destination:</strong> {selectedAlert.dst_ip}:{selectedAlert.dst_port}
              </p>
              <p>
                <strong className="text-gray-400">Protocol:</strong> {selectedAlert.protocol}
              </p>
              <p>
                <strong className="text-gray-400">Resolution Status:</strong>{' '}
                <span className={selectedAlert.is_read ? 'text-emerald-400' : 'text-amber-400'}>
                  {selectedAlert.is_read ? 'Acknowledged' : 'Unacknowledged'}
                </span>
              </p>
            </div>

            {selectedAlert.recommendation && (
              <div className="p-3 bg-emerald-500/10 border border-emerald-500/20 rounded-xl text-xs text-emerald-300">
                <strong className="block mb-1 text-emerald-400 font-semibold">Recommended Security Action:</strong>
                {selectedAlert.recommendation}
              </div>
            )}

            <div className="pt-2 text-right">
              <button
                onClick={() => setSelectedAlert(null)}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold rounded-xl"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
