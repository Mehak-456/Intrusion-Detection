import React from 'react';
import { 
  LayoutDashboard, 
  Radio, 
  Clock, 
  AlertTriangle, 
  BrainCircuit, 
  HeartPulse, 
  FileText 
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'traffic', label: 'Live Traffic', icon: Radio },
  { id: 'timeline', label: 'Threat Timeline', icon: Clock },
  { id: 'alerts', label: 'Security Alerts', icon: AlertTriangle },
  { id: 'models', label: 'Model Metrics', icon: BrainCircuit },
  { id: 'health', label: 'System Health', icon: HeartPulse },
];

export default function Sidebar({ activeTab, setActiveTab }) {
  return (
    <aside className="w-64 border-r border-dark-border bg-dark-bg/60 p-4 flex flex-col justify-between shrink-0 hidden md:flex">
      <div className="space-y-1">
        <p className="text-[10px] font-semibold text-gray-500 uppercase tracking-widest px-3 mb-2">Navigation</p>
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setActiveTab(item.id)}
              className={`w-full flex items-center space-x-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all ${
                isActive
                  ? 'bg-blue-600/15 text-blue-400 border border-blue-500/30 shadow-lg shadow-blue-500/5'
                  : 'text-gray-400 hover:text-gray-200 hover:bg-dark-card'
              }`}
            >
              <Icon className={`w-4 h-4 ${isActive ? 'text-blue-400' : 'text-gray-400'}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </div>

      <div className="p-3 glass-panel rounded-xl text-xs space-y-1 border-dark-border">
        <p className="font-semibold text-gray-300">Hybrid ML Engine</p>
        <p className="text-gray-500 text-[11px]">Random Forest + Deep Autoencoder</p>
        <div className="pt-2 flex items-center justify-between text-[10px] text-gray-400 font-mono">
          <span>Status:</span>
          <span className="text-emerald-400 flex items-center gap-1">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-ping"></span> Ready
          </span>
        </div>
      </div>
    </aside>
  );
}
