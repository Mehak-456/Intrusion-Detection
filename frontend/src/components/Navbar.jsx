import React from 'react';
import { Shield, Bell, User, LogOut, Activity } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function Navbar({ activeCapture, toggleCapture }) {
  const { user, logout } = useAuth();

  return (
    <header className="h-16 border-b border-dark-border glass-panel sticky top-0 z-30 px-6 flex items-center justify-between">
      <div className="flex items-center space-x-3">
        <div className="p-2 bg-blue-600/20 text-blue-400 rounded-lg border border-blue-500/30">
          <Shield className="w-6 h-6 animate-pulse" />
        </div>
        <div>
          <h1 className="font-bold text-lg text-white tracking-wide flex items-center gap-2">
            RNIDS <span className="text-xs px-2 py-0.5 rounded bg-blue-500/10 text-blue-400 border border-blue-500/20 font-mono">v1.0</span>
          </h1>
          <p className="text-xs text-gray-400">Real-Time Network Intrusion Detection System</p>
        </div>
      </div>

      <div className="flex items-center space-x-4">
        {/* Capture Mode Toggle */}
        <button
          onClick={toggleCapture}
          disabled={user?.role !== 'admin'}
          title={user?.role === 'admin' ? 'Toggle capture engine' : 'Administrator role required to control capture engine'}
          className={`flex items-center space-x-2 px-3 py-1.5 rounded-lg text-xs font-medium border transition-all disabled:opacity-75 disabled:cursor-not-allowed ${
            activeCapture
              ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/20'
              : 'bg-rose-500/10 border-rose-500/30 text-rose-400 hover:bg-rose-500/20'
          }`}
        >
          <Activity className={`w-4 h-4 ${activeCapture ? 'animate-spin' : ''}`} />
          <span>{activeCapture ? 'Engine Active' : 'Engine Stopped'}</span>
        </button>

        {/* Profile */}
        <div className="flex items-center space-x-3 pl-4 border-l border-dark-border">
          <div className="text-right hidden sm:block">
            <p className="text-xs font-semibold text-white">{user?.username || 'Analyst'}</p>
            <span className="text-[10px] text-blue-400 uppercase tracking-wider font-mono">{user?.role || 'analyst'}</span>
          </div>
          <div className="p-2 bg-dark-hover rounded-full border border-dark-border text-gray-300">
            <User className="w-4 h-4" />
          </div>
          <button
            onClick={logout}
            title="Logout"
            className="p-2 text-gray-400 hover:text-rose-400 hover:bg-rose-500/10 rounded-lg transition-colors"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </header>
  );
}
