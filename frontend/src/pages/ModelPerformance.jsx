import React, { useState, useEffect } from 'react';
import { BrainCircuit, BarChart2, ShieldCheck, AlertCircle, RefreshCw, Layers, FlaskConical } from 'lucide-react';
import { dashboardAPI, getApiErrorMessage } from '../services/api';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell } from 'recharts';

export default function ModelPerformance() {
  const [metrics, setMetrics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState('');

  const fetchMetrics = async () => {
    try {
      const data = await dashboardAPI.getModelMetrics();
      setMetrics(data);
      setErrorMessage('');
    } catch (err) {
      console.error("Error fetching model performance metrics:", err);
      setErrorMessage(getApiErrorMessage(err, "Failed to load evaluated ML metrics from backend."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchMetrics();
  }, []);

  const clf = metrics?.classifier;
  const ae = metrics?.autoencoder;
  const hybrid = metrics?.hybrid_test_metrics;
  const comparison = metrics?.model_comparison_test;
  const lofo = metrics?.leave_one_family_out || [];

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
            onClick={fetchMetrics}
            className="px-3 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded-lg text-xs font-semibold flex items-center gap-1 transition-colors"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Retry
          </button>
        </div>
      )}

      {/* Header */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col md:flex-row items-start md:items-center justify-between gap-4 border border-dark-border">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight flex items-center gap-2">
            <BrainCircuit className="w-5 h-5 text-emerald-400" /> Machine Learning Model Evaluation &amp; Explainability
          </h2>
          <p className="text-xs text-gray-400 mt-1">
            Verified holdout test evaluation on {metrics?.dataset || 'CICIDS2017'} — threshold selected strictly on real benign validation split
          </p>
        </div>
        <div className="flex items-center space-x-2 text-xs font-mono bg-emerald-500/10 text-emerald-400 px-3 py-1.5 rounded-xl border border-emerald-500/20">
          <ShieldCheck className="w-4 h-4" />
          <span>{loading ? 'Loading...' : clf ? `Selected: ${clf.model_name || metrics?.selected_classifier || 'Classifier'}` : 'Not Trained'}</span>
        </div>
      </div>

      {/* Primary Metric Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-panel p-5 rounded-2xl border border-dark-border">
          <p className="text-xs text-gray-400 uppercase tracking-wider font-medium">Classifier Accuracy (Test)</p>
          <h3 className="text-3xl font-extrabold text-white mt-1">
            {clf?.accuracy !== undefined ? `${(clf.accuracy * 100).toFixed(2)}%` : loading ? '—' : 'N/A'}
          </h3>
          <p className="text-xs text-emerald-400 mt-1">
            Macro F1: {clf?.macro_f1 !== undefined ? clf.macro_f1.toFixed(4) : '—'}
          </p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border">
          <p className="text-xs text-gray-400 uppercase tracking-wider font-medium">Weighted F1-Score</p>
          <h3 className="text-3xl font-extrabold text-blue-400 mt-1">
            {clf?.f1_score !== undefined ? clf.f1_score.toFixed(4) : loading ? '—' : 'N/A'}
          </h3>
          <p className="text-xs text-gray-400 mt-1">
            Precision: {clf?.precision !== undefined ? `${(clf.precision * 100).toFixed(1)}%` : '—'} | Recall: {clf?.recall !== undefined ? `${(clf.recall * 100).toFixed(1)}%` : '—'}
          </p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border">
          <p className="text-xs text-gray-400 uppercase tracking-wider font-medium">Autoencoder Threshold</p>
          <h3 className="text-3xl font-extrabold text-purple-400 mt-1">
            {ae?.threshold !== undefined ? ae.threshold.toFixed(5) : loading ? '—' : 'N/A'}
          </h3>
          <p className="text-xs text-purple-400 mt-1">
            {ae?.test_metrics ? `Test ROC-AUC: ${ae.test_metrics.roc_auc} | FPR: ${(ae.test_metrics.false_positive_rate * 100).toFixed(1)}%` : 'Selected on validation set'}
          </p>
        </div>

        <div className="glass-panel p-5 rounded-2xl border border-dark-border">
          <p className="text-xs text-gray-400 uppercase tracking-wider font-medium">Hybrid Binary F1 (Test)</p>
          <h3 className="text-3xl font-extrabold text-cyan-400 mt-1">
            {hybrid?.binary_f1_score !== undefined ? hybrid.binary_f1_score.toFixed(4) : loading ? '—' : 'N/A'}
          </h3>
          <p className="text-xs text-gray-400 mt-1">
            {hybrid ? `Recall: ${(hybrid.binary_recall * 100).toFixed(1)}% | FPR: ${(hybrid.false_positive_rate * 100).toFixed(1)}%` : 'Classifier + Autoencoder'}
          </p>
        </div>
      </div>

      {/* Model & Schema Notes */}
      <div className="p-4 rounded-2xl bg-blue-500/10 border border-blue-500/20 text-blue-100/90 text-xs flex items-start gap-2.5">
        <AlertCircle className="w-4 h-4 shrink-0 text-blue-400 mt-0.5" />
        <span>
          <strong>Feature schema ({metrics?.feature_schema || 'cicids2017_live_21'}):</strong> Trained on real official CICIDS2017 CSVs using the 21 payload/duration/rate/IAT/port features computed identically in <code>FlowAggregator</code> (the 6 buggy CICFlowMeter binary flag columns are excluded). Autoencoder is calibrated strictly on real <code>BENIGN</code> validation flows (zero synthetic normal rows). Note: <code>U2R</code> (Bot/Infiltration) has lower precision ({clf?.per_class?.u2r ? `${(clf.per_class.u2r.precision * 100).toFixed(1)}%` : '—'}) due to small class support (n={clf?.per_class?.u2r?.support ?? '—'}), and rare ≥10 MB downloads can exceed the strict 99th-percentile AE threshold even when XGBoost classifies them as normal.
        </span>
      </div>

      {/* Per-Class Performance Table */}
      {clf?.per_class && Object.keys(clf.per_class).length > 0 && (
        <div className="glass-panel p-6 rounded-2xl border border-dark-border space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Layers className="w-4 h-4 text-purple-400" /> Per-Class Holdout Test Performance ({clf.model_name})
            </h3>
            <span className="text-[11px] font-mono text-gray-400">
              {metrics?.num_encoded_features ? `${metrics.num_encoded_features} live-observable features` : ''}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-dark-border text-[11px] text-gray-400 uppercase">
                  <th className="py-2 px-3">Class</th>
                  <th className="py-2 px-3">Precision</th>
                  <th className="py-2 px-3">Recall</th>
                  <th className="py-2 px-3">F1-Score</th>
                  <th className="py-2 px-3">Test Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-border/40">
                {Object.entries(clf.per_class).map(([name, m]) => (
                  <tr key={name}>
                    <td className="py-2.5 px-3 font-semibold text-white uppercase">{name}</td>
                    <td className="py-2.5 px-3 text-gray-300">{(m.precision * 100).toFixed(2)}%</td>
                    <td className="py-2.5 px-3 text-blue-400">{(m.recall * 100).toFixed(2)}%</td>
                    <td className="py-2.5 px-3 text-emerald-400">{m.f1_score.toFixed(4)}</td>
                    <td className="py-2.5 px-3 text-gray-400">{m.support.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Live FlowAggregator Protocol Checks */}
      {ae?.live_protocol_checks && ae.live_protocol_checks.length > 0 && (
        <div className="glass-panel p-6 rounded-2xl border border-dark-border space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" /> Live FlowAggregator Protocol Replay Checks
            </h3>
            <span className="text-[11px] font-mono text-gray-400">AE threshold: {ae.threshold?.toFixed(5)}</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-dark-border text-[11px] text-gray-400 uppercase">
                  <th className="py-2 px-3">Protocol Flow</th>
                  <th className="py-2 px-3">Hybrid Verdict</th>
                  <th className="py-2 px-3">XGBoost Pred</th>
                  <th className="py-2 px-3">AE MSE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-border/40">
                {ae.live_protocol_checks.map((row) => (
                  <tr key={row.name}>
                    <td className="py-2.5 px-3 font-semibold text-white">{row.name}</td>
                    <td className={`py-2.5 px-3 ${row.is_threat ? 'text-amber-400' : 'text-emerald-400'}`}>{row.verdict}</td>
                    <td className="py-2.5 px-3 text-gray-300">{row.rf_prediction} ({(row.rf_confidence * 100).toFixed(1)}%)</td>
                    <td className="py-2.5 px-3 text-cyan-400">{row.ae_mse.toFixed(5)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Classifier Comparison Table */}
      {comparison && Object.keys(comparison).length > 0 && (
        <div className="glass-panel p-6 rounded-2xl border border-dark-border space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Layers className="w-4 h-4 text-purple-400" /> Test Comparison (Rare Attack Handling: Class Weights, SMOTE, XGBoost)
            </h3>
            <span className="text-[11px] font-mono text-gray-400">
              {metrics?.num_encoded_features ? `${metrics.num_encoded_features} encoded features` : ''}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-dark-border text-[11px] text-gray-400 uppercase">
                  <th className="py-2 px-3">Model</th>
                  <th className="py-2 px-3">Accuracy</th>
                  <th className="py-2 px-3">Weighted F1</th>
                  <th className="py-2 px-3">Macro F1</th>
                  <th className="py-2 px-3">R2L Recall</th>
                  <th className="py-2 px-3">U2R Recall</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-border/40">
                {Object.entries(comparison).map(([name, m]) => (
                  <tr key={name} className={name === metrics?.selected_classifier ? 'bg-blue-500/10' : ''}>
                    <td className="py-2.5 px-3 font-semibold text-white">
                      {name} {name === metrics?.selected_classifier && <span className="ml-2 text-[10px] text-emerald-400">(selected)</span>}
                    </td>
                    <td className="py-2.5 px-3 text-gray-300">{(m.accuracy * 100).toFixed(2)}%</td>
                    <td className="py-2.5 px-3 text-blue-400">{m.weighted_f1.toFixed(4)}</td>
                    <td className="py-2.5 px-3 text-cyan-400">{m.macro_f1.toFixed(4)}</td>
                    <td className="py-2.5 px-3 text-amber-400">{(m.r2l_recall * 100).toFixed(2)}%</td>
                    <td className="py-2.5 px-3 text-rose-400">{(m.u2r_recall * 100).toFixed(2)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Leave-One-Attack-Family-Out Zero-Day Evaluation */}
      {lofo.length > 0 && (
        <div className="glass-panel p-6 rounded-2xl border border-dark-border space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <FlaskConical className="w-4 h-4 text-amber-400" /> Leave-One-Attack-Family-Out (Zero-Day) Evaluation
            </h3>
            <span className="text-[11px] font-mono text-gray-400">Excluded completely from training</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-dark-border text-[11px] text-gray-400 uppercase">
                  <th className="py-2 px-3">Held-Out Family</th>
                  <th className="py-2 px-3">Test Samples</th>
                  <th className="py-2 px-3">AE Caught</th>
                  <th className="py-2 px-3">Hybrid Caught</th>
                  <th className="py-2 px-3">Flagged Zero-Day</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-dark-border/40">
                {lofo.map((row) => (
                  <tr key={row.held_out_family}>
                    <td className="py-2.5 px-3 font-semibold text-white uppercase">{row.held_out_family}</td>
                    <td className="py-2.5 px-3 text-gray-300">{row.test_samples}</td>
                    <td className="py-2.5 px-3 text-purple-400">{(row.autoencoder_detection_rate * 100).toFixed(1)}% ({row.autoencoder_detected})</td>
                    <td className="py-2.5 px-3 text-emerald-400">{(row.hybrid_detection_rate * 100).toFixed(1)}% ({row.hybrid_detected})</td>
                    <td className="py-2.5 px-3 text-cyan-400">{row.hybrid_flagged_zero_day}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Feature Importances Bar Chart */}
      <div className="glass-panel p-6 rounded-2xl border border-dark-border space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <BarChart2 className="w-4 h-4 text-blue-400" /> Top Feature Importances ({clf?.model_name || 'Classifier'})
          </h3>
          <span className="text-xs font-mono text-gray-400">
            {metrics?.total_train_samples ? `Train: ${metrics.total_train_samples.toLocaleString()} | Val: ${(metrics.total_val_samples || 0).toLocaleString()} | Test: ${(metrics.total_test_samples || 0).toLocaleString()}` : 'NSL-KDD'}
          </span>
        </div>

        <div className="h-64 w-full">
          {(!clf?.top_features || clf.top_features.length === 0) ? (
            <div className="h-full flex items-center justify-center text-gray-500 text-xs">
              {loading ? 'Loading feature importance telemetry...' : 'No feature importances returned by backend.'}
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={clf.top_features} layout="vertical" margin={{ left: 60, right: 20 }}>
                <XAxis type="number" stroke="#4B5563" fontSize={10} />
                <YAxis dataKey="feature" type="category" stroke="#9CA3AF" fontSize={11} width={170} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#151C2C', borderColor: '#2A354D', borderRadius: '8px', fontSize: '12px' }}
                  formatter={(val) => [val, 'Feature Weight']}
                />
                <Bar dataKey="importance" fill="#3B82F6" radius={[0, 4, 4, 0]}>
                  {clf.top_features.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={index < 3 ? '#3B82F6' : '#60A5FA'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>
    </div>
  );
}
