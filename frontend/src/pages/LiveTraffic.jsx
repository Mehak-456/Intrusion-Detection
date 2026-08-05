import React, { useState, useEffect } from 'react';
import { Radio, Play, Square, RefreshCw, Zap } from 'lucide-react';
import { captureAPI } from '../services/api';

export default function LiveTraffic() {
  const [packets, setPackets] = useState([]);
  const [status, setStatus] = useState({ mode: 'stopped', is_active: false });
  const [loading, setLoading] = useState(false);

  const fetchStatusAndPackets = async () => {
    try {
      const statusData = await captureAPI.getStatus();
      const packetsData = await captureAPI.getPackets(30);
      setStatus(statusData);
      setPackets(packetsData);
    } catch (err) {
      console.error("Error fetching capture status:", err);
    }
  };

  useEffect(() => {
    fetchStatusAndPackets();
    const interval = setInterval(fetchStatusAndPackets, 2000);
    return () => clearInterval(interval);
  }, []);

  const handleStart = async (mode) => {
    setLoading(true);
    try {
      await captureAPI.start(mode);
      await fetchStatusAndPackets();
    } catch (err) {
      alert(err.response?.data?.detail || "Failed to start packet capture engine.");
    } finally {
      setLoading(false);
    }
  };

  const handleStop = async () => {
    setLoading(true);
    try {
      await captureAPI.stop();
      await fetchStatusAndPackets();
    } catch (err) {
      console.error("Error stopping engine:", err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Control Header */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <Radio className="w-5 h-5 text-blue-400" /> Live Network Packet Sniffer Stream
          </h2>
          <p className="text-xs text-gray-400 mt-1">Real-time Scapy interface capture & synthetic attack flow simulation</p>
        </div>

        <div className="flex items-center space-x-3">
          {status.is_active ? (
            <button
              onClick={handleStop}
              disabled={loading}
              className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all"
            >
              <Square className="w-4 h-4 fill-current" />
              <span>Stop Engine</span>
            </button>
          ) : (
            <>
              <button
                onClick={() => handleStart('simulation')}
                disabled={loading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all shadow-lg shadow-blue-600/20"
              >
                <Zap className="w-4 h-4" />
                <span>Start Traffic Simulator</span>
              </button>
              <button
                onClick={() => handleStart('live')}
                disabled={loading}
                className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all shadow-lg shadow-emerald-600/20"
              >
                <Play className="w-4 h-4" />
                <span>Start Live Scapy</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Packet Table */}
      <div className="glass-panel rounded-2xl p-5 border border-dark-border overflow-hidden">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white">Live Packet Inspection Feed</h3>
          <span className="text-xs font-mono text-gray-400">
            Engine Mode: <strong className="text-blue-400 uppercase">{status.mode}</strong>
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-dark-border text-[11px] font-semibold text-gray-400 uppercase tracking-wider">
                <th className="pb-3 px-3">Timestamp</th>
                <th className="pb-3 px-3">Source IP</th>
                <th className="pb-3 px-3">Destination IP</th>
                <th className="pb-3 px-3">Protocol</th>
                <th className="pb-3 px-3">Ports</th>
                <th className="pb-3 px-3">Payload (Bytes)</th>
                <th className="pb-3 px-3">TCP Flags</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-border/40 text-xs font-mono">
              {packets.length === 0 ? (
                <tr>
                  <td colSpan="7" className="py-8 text-center text-gray-500 font-sans">
                    No packet streams captured yet. Click 'Start Traffic Simulator' above!
                  </td>
                </tr>
              ) : (
                packets.map((pkt) => (
                  <tr key={pkt.id} className="hover:bg-dark-hover/50 transition-colors">
                    <td className="py-3 px-3 text-gray-400">{new Date(pkt.timestamp).toLocaleTimeString()}</td>
                    <td className="py-3 px-3 text-blue-400 font-semibold">{pkt.src_ip}</td>
                    <td className="py-3 px-3 text-purple-400 font-semibold">{pkt.dst_ip}</td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-dark-hover text-gray-300 font-mono text-[10px]">
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-gray-300">{pkt.src_port} &rarr; {pkt.dst_port}</td>
                    <td className="py-3 px-3 text-emerald-400">{pkt.packet_length} B</td>
                    <td className="py-3 px-3 text-amber-400 font-bold">{pkt.tcp_flags || 'SF'}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
