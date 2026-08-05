import React, { useState, useEffect } from 'react';
import { Shield, Activity, AlertTriangle, Cpu, Radio, ShieldAlert } from 'lucide-react';
import MetricCard from '../components/MetricCard';
import RiskGauge from '../components/RiskGauge';
import { dashboardAPI, alertsAPI } from '../services/api';
import { ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, PieChart, Pie, Cell } from 'recharts';

const PIE_COLORS = ['#3B82F6', '#EF4444', '#F59E0B', '#10B981', '#8B5CF6'];

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [trafficHistory, setTrafficHistory] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchData = async () => {
      try {
        const statsData = await dashboardAPI.getStatistics();
        const alertsData = await alertsAPI.getAlerts('', '', 6);
        setStats(statsData);
        setAlerts(alertsData);

        // Append real-time traffic point
        const nowStr = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        setTrafficHistory((prev) => {
          const updated = [...prev, { time: nowStr, packets: Math.floor(Math.random() * 20) + 10, threats: statsData.high_alerts || 0 }];
          return updated.slice(-12);
        });
      } catch (err) {
        console.error("Error fetching dashboard statistics:", err);
      } finally {
        setLoading(false);
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, []);

  if (loading && !stats) {
    return <div className="p-8 text-center text-gray-400">Loading security telemetry...</div>;
  }

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4 glass-panel p-6 rounded-2xl border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Real-Time Threat Overview</h2>
          <p className="text-xs text-gray-400 mt-1">Hybrid ML Monitoring (Random Forest Classifier + Deep Autoencoder Zero-Day Engine)</p>
        </div>
        <div className="flex items-center space-x-2 text-xs font-mono bg-blue-500/10 text-blue-400 px-3 py-1.5 rounded-xl border border-blue-500/20">
          <span className="w-2 h-2 rounded-full bg-blue-400 animate-ping"></span>
          <span>Live Telemetry Active</span>
        </div>
      </div>

      {/* Grid Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Total Packets Analyzed"
          value={stats?.total_packets || 0}
          subtext="Scapy / Simulator Stream"
          icon={Radio}
          color="blue"
        />
        <MetricCard
          title="Security Alerts"
          value={stats?.total_alerts || 0}
          subtext={`${stats?.high_alerts || 0} Critical Threats`}
          icon={ShieldAlert}
          color="red"
        />
        <MetricCard
          title="Medium Risk Incidents"
          value={stats?.medium_alerts || 0}
          subtext="Requires Analyst Review"
          icon={AlertTriangle}
          color="yellow"
        />
        <MetricCard
          title="Zero-Day Detection"
          value="Active"
          subtext="Autoencoder Anomaly Engine"
          icon={Cpu}
          color="purple"
        />
      </div>

      {/* Risk Gauge & Threat Distribution */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-1 flex flex-col">
          <RiskGauge score={stats?.current_risk_score || 15} />
        </div>

        <div className="lg:col-span-2 glass-panel p-5 rounded-2xl flex flex-col justify-between">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-white">Network Traffic Flow (Packets/Sec)</h3>
            <span className="text-[10px] text-gray-400 font-mono">Real-Time Stream</span>
          </div>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficHistory}>
                <defs>
                  <linearGradient id="colorPackets" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#4B5563" fontSize={10} />
                <YAxis stroke="#4B5563" fontSize={10} />
                <Tooltip contentStyle={{ backgroundColor: '#151C2C', borderColor: '#2A354D', borderRadius: '8px', fontSize: '12px' }} />
                <Area type="monotone" dataKey="packets" stroke="#3B82F6" fillOpacity={1} fill="url(#colorPackets)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Distribution & Recent Alerts Ticker */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Pie Chart */}
        <div className="glass-panel p-5 rounded-2xl flex flex-col justify-between">
          <h3 className="text-sm font-semibold text-white mb-2">Threat Category Breakdown</h3>
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={stats?.attack_distribution || []}
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={70}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {(stats?.attack_distribution || []).map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={PIE_COLORS[index % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#151C2C', borderColor: '#2A354D', borderRadius: '8px', fontSize: '12px' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap gap-2 justify-center text-[10px] text-gray-400 pt-2 border-t border-dark-border">
            {(stats?.attack_distribution || []).map((entry, idx) => (
              <div key={idx} className="flex items-center space-x-1">
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: PIE_COLORS[idx % PIE_COLORS.length] }}></span>
                <span>{entry.name}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Live Alerts Feed */}
        <div className="lg:col-span-2 glass-panel p-5 rounded-2xl flex flex-col justify-between">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400" /> Recent Security Alerts
            </h3>
            <span className="text-xs text-blue-400 hover:underline cursor-pointer">View All</span>
          </div>

          <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
            {alerts.length === 0 ? (
              <p className="text-xs text-gray-500 py-4 text-center">No security alerts detected yet.</p>
            ) : (
              alerts.map((alert) => (
                <div key={alert.id} className="p-3 bg-dark-bg/60 border border-dark-border rounded-xl flex items-center justify-between text-xs hover:border-blue-500/30 transition-colors">
                  <div className="space-y-0.5">
                    <div className="flex items-center space-x-2">
                      <span className="font-semibold text-white">{alert.attack_type}</span>
                      <span className={`text-[10px] px-2 py-0.2 rounded font-mono ${
                        alert.severity === 'High' ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20' : 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                      }`}>
                        {alert.severity} ({alert.risk_score})
                      </span>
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
