import React, { useState, useEffect } from 'react';
import { Radio, Play, Square, RefreshCw, Zap, AlertCircle, Info, ShieldCheck } from 'lucide-react';
import { captureAPI, getApiErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function LiveTraffic() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';
  const [packets, setPackets] = useState([]);
  const [status, setStatus] = useState({ mode: 'stopped', is_active: false, packets_processed: 0 });
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const [infoMessage, setInfoMessage] = useState('');

  const fetchStatusAndPackets = async () => {
    try {
      const [statusData, packetsData] = await Promise.all([
        captureAPI.getStatus(),
        captureAPI.getPackets(35),
      ]);
      setStatus(statusData);
      setPackets(packetsData || []);
      setErrorMessage('');
    } catch (err) {
      console.error("Error fetching capture status or packets:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to connect to capture engine. Render backend may be waking up."));
    }
  };

  useEffect(() => {
    fetchStatusAndPackets();
    const interval = setInterval(fetchStatusAndPackets, 2500);
    return () => clearInterval(interval);
  }, []);

  const handleStart = async (mode) => {
    setLoading(true);
    setErrorMessage('');
    setInfoMessage('');
    try {
      const res = await captureAPI.start(mode);
      setInfoMessage(res.message || `Started ${mode} traffic engine.`);
      await fetchStatusAndPackets();
    } catch (err) {
      const detail = getApiErrorMessage(err);
      if (mode === 'live') {
        setErrorMessage(
          `Live Scapy sniffer requires Administrator / Npcap permissions (unavailable on cloud hosts like Render). Use 'Start Traffic Simulator' for seamless cloud demonstration.`
        );
      } else {
        setErrorMessage(detail);
      }
    } finally {
      setLoading(false);
    }
  };

  const handleStop = async () => {
    setLoading(true);
    setErrorMessage('');
    setInfoMessage('');
    try {
      const res = await captureAPI.stop();
      setInfoMessage(res.message || "Traffic capture engine stopped.");
      await fetchStatusAndPackets();
    } catch (err) {
      console.error("Error stopping engine:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to stop capture engine."));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Alert Messages */}
      {errorMessage && (
        <div className="p-4 rounded-2xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <AlertCircle className="w-5 h-5 shrink-0 text-rose-400" />
            <span>{errorMessage}</span>
          </div>
          <button
            onClick={() => setErrorMessage('')}
            className="text-xs text-rose-400 hover:text-white px-2 py-1"
          >
            Dismiss
          </button>
        </div>
      )}

      {infoMessage && (
        <div className="p-4 rounded-2xl bg-blue-500/10 border border-blue-500/30 text-blue-300 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Info className="w-5 h-5 shrink-0 text-blue-400" />
            <span>{infoMessage}</span>
          </div>
          <button
            onClick={() => setInfoMessage('')}
            className="text-xs text-blue-400 hover:text-white px-2 py-1"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Control Header */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <Radio className="w-5 h-5 text-blue-400" /> Live Network Packet Sniffer Stream
          </h2>
          <p className="text-xs text-gray-400 mt-1">
            Real-time interface packet inspection and synthetic NSL-KDD attack flow generator
          </p>
        </div>

        <div className="flex items-center space-x-3">
          {!isAdmin ? (
            <span className="px-3 py-1.5 bg-dark-bg border border-dark-border text-gray-400 text-[11px] font-mono rounded-xl">
              Admin role required to control engine
            </span>
          ) : status.is_active ? (
            <button
              onClick={handleStop}
              disabled={loading}
              className="px-4 py-2 bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all disabled:opacity-50"
            >
              <Square className="w-4 h-4 fill-current" />
              <span>Stop Engine</span>
            </button>
          ) : (
            <>
              <button
                onClick={() => handleStart('simulation')}
                disabled={loading}
                className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all shadow-lg shadow-blue-600/20 disabled:opacity-50"
              >
                <Zap className="w-4 h-4" />
                <span>Start Traffic Simulator</span>
              </button>
              <button
                onClick={() => handleStart('live')}
                disabled={loading}
                className="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold rounded-xl flex items-center space-x-2 transition-all shadow-lg shadow-emerald-600/20 disabled:opacity-50"
              >
                <Play className="w-4 h-4" />
                <span>Start Live Scapy</span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Mode Identification Callout */}
      <div className={`p-4 rounded-2xl border text-xs flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 ${
        status.mode === 'live'
          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
          : status.mode === 'simulation'
          ? 'bg-blue-500/10 border-blue-500/30 text-blue-300'
          : 'bg-dark-bg/60 border-dark-border text-gray-400'
      }`}>
        <div className="flex items-center gap-2">
          {status.mode === 'live' ? (
            <ShieldCheck className="w-5 h-5 shrink-0 text-emerald-400" />
          ) : status.mode === 'simulation' ? (
            <Zap className="w-5 h-5 shrink-0 text-blue-400" />
          ) : (
            <Info className="w-5 h-5 shrink-0 text-gray-400" />
          )}
          <div>
            <strong className="uppercase font-mono tracking-wider mr-2">
              [{status.mode === 'live' ? 'Live Packet Capture' : status.mode === 'simulation' ? 'Synthetic Simulation Mode' : 'Engine Idle'}]
            </strong>
            <span>
              {status.mode === 'live'
                ? 'Sniffing physical/virtual network packets in real-time using Scapy interface sockets.'
                : status.mode === 'simulation'
                ? 'Generating realistic network packet flows (DoS, Probe, R2L, U2R & Normal) using NSL-KDD profiles for zero-permission cloud operation.'
                : 'Packet capture engine is currently stopped. Start either simulator or live Scapy mode to begin streaming.'}
            </span>
          </div>
        </div>

        <div className="shrink-0 font-mono text-[11px] text-gray-400">
          Processed: <strong className="text-white">{status.packets_processed || packets.length}</strong> packets
        </div>
      </div>

      {/* Packet Table */}
      <div className="glass-panel rounded-2xl p-5 border border-dark-border overflow-hidden">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-white">Live Packet Inspection Feed</h3>
          <div className="flex items-center space-x-2">
            <span className="text-xs font-mono text-gray-400">
              Active Mode: <strong className="text-blue-400 uppercase font-semibold">{status.mode}</strong>
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-dark-border text-[11px] font-semibold text-gray-400 uppercase tracking-wider">
                <th className="pb-3 px-3">Timestamp</th>
                <th className="pb-3 px-3">Type</th>
                <th className="pb-3 px-3">Source IP</th>
                <th className="pb-3 px-3">Destination IP</th>
                <th className="pb-3 px-3">Protocol</th>
                <th className="pb-3 px-3">Ports</th>
                <th className="pb-3 px-3">Payload</th>
                <th className="pb-3 px-3">Flags</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-dark-border/40 text-xs font-mono">
              {packets.length === 0 ? (
                <tr>
                  <td colSpan="8" className="py-8 text-center text-gray-500 font-sans">
                    No packet streams recorded yet. Click 'Start Traffic Simulator' above to stream packets!
                  </td>
                </tr>
              ) : (
                packets.map((pkt) => (
                  <tr key={pkt.id} className="hover:bg-dark-hover/50 transition-colors">
                    <td className="py-3 px-3 text-gray-400">
                      {new Date(pkt.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-3 px-3">
                      <span className={`text-[10px] px-2 py-0.5 rounded font-mono ${
                        status.mode === 'live'
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                          : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                      }`}>
                        {status.mode === 'live' ? 'Live' : 'Simulated'}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-blue-400 font-semibold">{pkt.src_ip}</td>
                    <td className="py-3 px-3 text-purple-400 font-semibold">{pkt.dst_ip}</td>
                    <td className="py-3 px-3">
                      <span className="px-2 py-0.5 rounded bg-dark-hover text-gray-300 font-mono text-[10px]">
                        {pkt.protocol}
                      </span>
                    </td>
                    <td className="py-3 px-3 text-gray-300">
                      {pkt.src_port} &rarr; {pkt.dst_port}
                    </td>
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
