import React, { useState, useEffect, useRef } from 'react';
import { Shield, Activity, AlertTriangle, Cpu, Radio, ShieldAlert, AlertCircle, RefreshCw } from 'lucide-react';
import MetricCard from '../components/MetricCard';
import RiskGauge from '../components/RiskGauge';
import { dashboardAPI, alertsAPI, captureAPI, getApiErrorMessage } from '../services/api';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, PieChart, Pie, Cell } from 'recharts';

const PIE_COLORS = ['#3B82F6', '#EF4444', '#F59E0B', '#10B981', '#8B5CF6', '#EC4899'];

export default function Dashboard({ onNavigate }) {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [captureStatus, setCaptureStatus] = useState(null);
  const [trafficHistory, setTrafficHistory] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const prevPacketsRef = useRef(null);
  const prevPollTimeRef = useRef(null);

  const fetchData = async () => {
    try {
      const [statsData, alertsData, statusData] = await Promise.all([
        dashboardAPI.getStatistics(),
        alertsAPI.getAlerts('', '', 6),
        captureAPI.getStatus().catch(() => null),
      ]);

      setStats(statsData);
      setAlerts(alertsData || []);
      if (statusData) setCaptureStatus(statusData);
      setError(null);

      // Compute real packets/sec from consecutive backend packet counts and elapsed time
      const currentTotal = statsData.total_packets ?? 0;
      const nowMs = Date.now();
      const nowStr = new Date(nowMs).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

      if (prevPacketsRef.current !== null && prevPollTimeRef.current !== null) {
        const elapsedSec = Math.max(0.5, (nowMs - prevPollTimeRef.current) / 1000);
        const delta = Math.max(0, currentTotal - prevPacketsRef.current);
        const pps = Number((delta / elapsedSec).toFixed(2));
        setTrafficHistory((prev) => {
          const updated = [
            ...prev,
            {
              time: nowStr,
              packetsPerSec: pps,
              packetsDelta: delta,
              totalPackets: currentTotal,
              highAlerts: statsData.high_alerts ?? 0,
            },
          ];
          return updated.slice(-12);
        });
      }
      prevPacketsRef.current = currentTotal;
      prevPollTimeRef.current = nowMs;
    } catch (err) {
      console.error("Error fetching dashboard telemetry:", err);
      setError(getApiErrorMessage(err, "Failed to load backend telemetry. Render server may be waking up."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  const getEngineBadge = () => {
    if (!captureStatus) {
      return {
        label: 'Checking Telemetry...',
        color: 'bg-gray-500/10 text-gray-400 border-gray-500/20',
        dot: 'bg-gray-400',
      };
    }
    if (captureStatus.is_active) {
      if (captureStatus.mode === 'live') {
        return {
          label: 'Live Scapy Sniffing Active',
          color: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
          dot: 'bg-emerald-400 animate-ping',
        };
      }
      return {
        label: 'Synthetic Traffic Simulation Active',
        color: 'bg-blue-500/10 text-blue-400 border-blue-500/20',
        dot: 'bg-blue-400 animate-ping',
      };
    }
    return {
      label: 'Detection Engine Stopped',
      color: 'bg-amber-500/10 text-amber-400 border-amber-500/20',
      dot: 'bg-amber-400',
    };
  };

  const engineBadge = getEngineBadge();

  if (loading && !stats) {
    return (
      <div className="p-12 text-center text-gray-400 flex flex-col items-center justify-center space-y-3">
        <RefreshCw className="w-6 h-6 animate-spin text-blue-400" />
        <p className="text-sm">Connecting to RNIDS backend telemetry...</p>
        <p className="text-xs text-gray-500">If the Render backend was idle, it may take 30-45 seconds to spin up.</p>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Backend Alert / Warning Banner if communication fails */}
      {error && (
        <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0 text-amber-400" />
            <span>{error}</span>
          </div>
          <button
            onClick={fetchData}
            className="px-3 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retry
          </button>
        </div>
      )}

      {/* Top Banner */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 glass-panel p-6 rounded-2xl border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Real-Time Threat Overview</h2>
          <p className="text-xs text-gray-400 mt-1">
            Hybrid ML Monitoring (Supervised Attack Classifier + Deep Autoencoder Zero-Day Engine)
          </p>
        </div>
        <div className={`flex items-center space-x-2 text-xs font-mono px-3 py-1.5 rounded-xl border ${engineBadge.color}`}>
          <span className={`w-2 h-2 rounded-full ${engineBadge.dot}`}></span>
          <span>{engineBadge.label}</span>
        </div>
      </div>

      {/* Grid Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Packets Analyzed"
          value={stats?.total_packets ?? 0}
          subtext={captureStatus?.mode === 'live' ? 'Live Interface Packets' : 'Simulation Replay Packets'}
          icon={Radio}
          color="blue"
        />
        <MetricCard
          title="Security Alerts"
          value={stats?.total_alerts ?? 'No data'}
          subtext={`${stats?.high_alerts ?? 0} High Risk`}
          icon={ShieldAlert}
          color="red"
        />
        <MetricCard
          title="Medium Risk Incidents"
          value={stats?.medium_alerts ?? 'No data'}
          subtext="Requires Analyst Review"
          icon={AlertTriangle}
          color="yellow"
        />
        <MetricCard
          title="Zero-Day Detection"
          value={captureStatus?.is_active ? 'Active' : 'Standby'}
          subtext="Autoencoder Reconstruction Engine"
          icon={Cpu}
          color="purple"
        />
      </div>

      {/* Risk Gauge & Real-Time Traffic Flow */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1 flex flex-col">
          <RiskGauge score={stats?.current_risk_score ?? null} />
        </div>

        <div className="lg:col-span-2 glass-panel p-5 rounded-2xl flex flex-col justify-between border border-dark-border">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Network Traffic Flow (Packets/Sec)</h3>
              <p className="text-[11px] text-gray-400 mt-0.5">Calculated from real backend packet count delta &divide; elapsed seconds</p>
            </div>
            <span className="text-[10px] text-blue-400 font-mono bg-blue-500/10 px-2 py-0.5 rounded border border-blue-500/20">
              Live Backend Rate
            </span>
          </div>
          <div className="h-48 w-full flex items-center justify-center">
            {trafficHistory.length === 0 ? (
              <p className="text-xs text-gray-500">Collecting real packet count samples...</p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={trafficHistory}>
                  <defs>
                    <linearGradient id="colorPackets" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.4} />
                      <stop offset="95%" stopColor="#3B82F6" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <XAxis dataKey="time" stroke="#4B5563" fontSize={10} />
                  <YAxis stroke="#4B5563" fontSize={10} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#151C2C', borderColor: '#2A354D', borderRadius: '8px', fontSize: '12px' }}
                    formatter={(value) => [`${value} pkt/s`, 'Packets/Sec']}
                  />
                  <Area type="monotone" dataKey="packetsPerSec" stroke="#3B82F6" fillOpacity={1} fill="url(#colorPackets)" name="Packets/Sec" />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Threat Distribution & Recent Alerts Ticker */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Pie Chart */}
        <div className="glass-panel p-5 rounded-2xl flex flex-col justify-between border border-dark-border">
          <h3 className="text-sm font-semibold text-white mb-2">Threat Category Breakdown</h3>
          <div className="h-48 w-full flex items-center justify-center">
            {(!stats?.attack_distribution || stats.attack_distribution.length === 0) ? (
              <p className="text-xs text-gray-500">No attack incidents classified yet.</p>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={stats.attack_distribution}
                    cx="50%"
                    cy="50%"
                    innerRadius={45}
                    outerRadius={70}
                    paddingAngle={4}
                    dataKey="value"
                  >
                    {stats.attack_distribution.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={PIE_COLORS[index % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#151C2C', borderColor: '#2A354D', borderRadius: '8px', fontSize: '12px' }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
          <div className="flex flex-wrap gap-2 justify-center text-[10px] text-gray-400 pt-2 border-t border-dark-border">
            {(stats?.attack_distribution || []).map((entry, idx) => (
              <div key={idx} className="flex items-center space-x-1">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: PIE_COLORS[idx % PIE_COLORS.length] }}></span>
                <span>{entry.name} ({entry.value})</span>
              </div>
            ))}
          </div>
        </div>

        {/* Live Alerts Feed */}
        <div className="lg:col-span-2 glass-panel p-5 rounded-2xl flex flex-col justify-between border border-dark-border">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" /> Recent Security Alerts
            </h3>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('alerts')}
                className="text-xs text-blue-400 hover:underline cursor-pointer"
              >
                View All
              </button>
            )}
          </div>

          <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
            {alerts.length === 0 ? (
              <p className="text-xs text-gray-500 py-8 text-center">No security alerts detected yet.</p>
            ) : (
              alerts.map((alert) => (
                <div
                  key={alert.id}
                  className="p-3 bg-dark-bg/60 border border-dark-border rounded-xl flex items-center justify-between text-xs hover:border-blue-500/30 transition-colors"
                >
                  <div className="space-y-0.5">
                    <div className="flex items-center space-x-2">
                      <span className="font-semibold text-white">{alert.attack_type}</span>
                      <span
                        className={`text-[10px] px-2 py-0.2 rounded font-mono ${
                          alert.severity === 'High'
                            ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                            : alert.severity === 'Medium'
                            ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                            : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                        }`}
                      >
                        {alert.severity} ({alert.risk_score})
                      </span>
                      {alert.is_read && (
                        <span className="text-[9px] px-1.5 py-0.2 bg-dark-card text-gray-400 rounded">
                          Acknowledged
                        </span>
                      )}
                    </div>
                    <p className="text-[11px] text-gray-400 font-mono">
                      {alert.src_ip}:{alert.src_port} &rarr; {alert.dst_ip}:{alert.dst_port} ({alert.protocol})
                    </p>
                  </div>
                  <span className="text-[10px] text-gray-500 font-mono">
                    {new Date(alert.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
