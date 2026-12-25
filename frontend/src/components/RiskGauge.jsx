import React from 'react';

export default function RiskGauge({ score }) {
  const hasData = score !== null && score !== undefined && !Number.isNaN(Number(score));
  const numericScore = hasData ? Number(score) : 0;

  const getSeverity = (val) => {
    if (!hasData) return { label: 'No Data', color: 'text-gray-400', bar: 'bg-gray-600', bg: 'bg-gray-500/10' };
    if (val >= 70) return { label: 'High Risk', color: 'text-rose-400', bar: 'bg-rose-500', bg: 'bg-rose-500/10' };
    if (val >= 31) return { label: 'Medium Risk', color: 'text-amber-400', bar: 'bg-amber-500', bg: 'bg-amber-500/10' };
    return { label: 'Low / Baseline Risk', color: 'text-emerald-400', bar: 'bg-emerald-500', bg: 'bg-emerald-500/10' };
  };

  const status = getSeverity(numericScore);

  return (
    <div className="glass-panel p-5 rounded-2xl flex flex-col justify-between">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Overall System Threat Level</span>
        <span className={`text-xs px-2.5 py-0.5 rounded-full font-medium ${status.bg} ${status.color}`}>
          {status.label}
        </span>
      </div>

      <div className="my-4">
        <div className="flex items-baseline space-x-2">
          <span className="text-4xl font-extrabold text-white">
            {hasData ? numericScore : 'No data'}
          </span>
          {hasData && <span className="text-sm text-gray-400 font-mono">/ 100</span>}
        </div>
        
        {/* Progress Bar */}
        <div className="w-full h-3 bg-dark-card rounded-full mt-3 overflow-hidden p-0.5 border border-dark-border">
          <div
            className={`h-full rounded-full transition-all duration-700 ease-out ${status.bar}`}
            style={{ width: `${hasData ? Math.min(100, Math.max(0, numericScore)) : 0}%` }}
          />
        </div>
      </div>

      <div className="flex justify-between text-[11px] text-gray-400 font-mono">
        <span>0 (Low)</span>
        <span>30 (Medium)</span>
        <span>70 (High)</span>
        <span>100</span>
      </div>
    </div>
  );
}
