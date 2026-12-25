import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import Navbar from './components/Navbar';
import Sidebar from './components/Sidebar';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import LiveTraffic from './pages/LiveTraffic';
import ThreatTimeline from './pages/ThreatTimeline';
import AlertsPage from './pages/AlertsPage';
import ModelPerformance from './pages/ModelPerformance';
import SystemHealth from './pages/SystemHealth';
import { captureAPI } from './services/api';

function MainContent() {
  const { user, loading } = useAuth();
  const [activeTab, setActiveTab] = useState('dashboard');
  const [activeCapture, setActiveCapture] = useState(true);

  useEffect(() => {
    const checkCapture = async () => {
      try {
        const res = await captureAPI.getStatus();
        setActiveCapture(res.is_active);
      } catch (err) {
        console.error("Capture status check failed:", err);
      }
    };
    if (user) {
      checkCapture();
    }
  }, [user]);

  const toggleCapture = async () => {
    if (user?.role !== 'admin') return;
    try {
      if (activeCapture) {
        await captureAPI.stop();
        setActiveCapture(false);
      } else {
        await captureAPI.start('simulation');
        setActiveCapture(true);
      }
    } catch (err) {
      console.error("Toggle capture failed:", err);
    }
  };

  if (loading) {
    return (
      <div className="min-h-screen bg-[#0B0F17] flex items-center justify-center text-gray-400 font-mono text-sm">
        Initializing RNIDS Security Framework...
      </div>
    );
  }

  if (!user) {
    return <Login />;
  }

  return (
    <div className="min-h-screen bg-[#0B0F17] text-gray-100 flex flex-col font-['Inter',sans-serif]">
      <Navbar activeCapture={activeCapture} toggleCapture={toggleCapture} />
      <div className="flex-1 flex overflow-hidden">
        <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} />
        <main className="flex-1 overflow-y-auto p-6">
          {activeTab === 'dashboard' && <Dashboard onNavigate={setActiveTab} />}
          {activeTab === 'traffic' && <LiveTraffic />}
          {activeTab === 'timeline' && <ThreatTimeline />}
          {activeTab === 'alerts' && <AlertsPage />}
          {activeTab === 'models' && <ModelPerformance />}
          {activeTab === 'health' && <SystemHealth />}
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <MainContent />
    </AuthProvider>
  );
}
