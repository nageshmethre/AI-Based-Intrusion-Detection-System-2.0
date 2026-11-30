import React, { useState, useEffect } from 'react';
import {
  X,
  Cpu,
  Activity,
  TrendingUp,
  TrendingDown,
  Info,
  Layers,
  ShieldCheck
} from 'lucide-react';
import { fetchAlertExplanation } from '../services/api';

export default function AiExplainerModal({ alertId, alert, onClose }) {
  const targetId = alertId || alert?.id;
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!targetId) return;
    setLoading(true);
    fetchAlertExplanation(targetId)
      .then(setData)
      .catch(console.error)
      .finally(() => setLoading(false));
  }, [targetId]);

  if (!targetId) return null;

  return (
    <div className="fixed inset-0 z-50 overflow-hidden flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4 animate-in fade-in duration-200">
      <div className="w-full max-w-2xl bg-white border border-slate-200 rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="p-5 border-b border-slate-100 flex items-center justify-between bg-slate-50">
          <div className="flex items-center space-x-3">
            <div className="p-2.5 bg-blue-50 text-blue-600 rounded-xl border border-blue-200">
              <Cpu className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900">
                AI Decision Explanation
              </h3>
              <p className="text-xs text-slate-500">
                Why CyberShield flagged Alert #{targetId}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg hover:bg-slate-200/70 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6 overflow-y-auto space-y-5 text-sm text-slate-700">
          {loading ? (
            <div className="py-12 text-center text-slate-500 flex items-center justify-center space-x-2">
              <Activity className="w-5 h-5 animate-spin text-blue-600" />
              <span>Analyzing detection reasoning...</span>
            </div>
          ) : (data || alert) ? (
            <>
              {/* Alert Summary Card */}
              <div className="bg-slate-50 p-4 rounded-xl border border-slate-200 grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div>
                  <span className="text-[11px] font-semibold uppercase text-slate-400 block">Detected Attack</span>
                  <span className="text-sm font-bold text-slate-900">
                    {data?.prediction || alert?.threat_category || alert?.title}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-semibold uppercase text-slate-400 block">AI Confidence</span>
                  <span className="text-sm font-bold text-blue-600">
                    {data?.confidence_percentage || `${((alert?.confidence || 0.95) * 100).toFixed(0)}%`}
                  </span>
                </div>
                <div>
                  <span className="text-[11px] font-semibold uppercase text-slate-400 block">Connection Flow</span>
                  <span className="text-xs font-mono text-slate-700">
                    {data?.src_ip || alert?.src_ip} &rarr; {data?.dst_ip || alert?.dst_ip || '127.0.0.1'}:{data?.dst_port ?? alert?.dst_port ?? 8000}
                  </span>
                </div>
              </div>

              {/* Plain-English Summary if Web Threat or Alert Description */}
              {alert?.description && (
                <div className="p-4 bg-emerald-50/70 border border-emerald-200 rounded-xl flex items-start space-x-3">
                  <ShieldCheck className="w-5 h-5 text-emerald-600 flex-shrink-0 mt-0.5" />
                  <div>
                    <div className="text-xs font-bold uppercase text-emerald-800">Incident Summary</div>
                    <p className="text-xs text-emerald-900 mt-1 leading-relaxed">
                      {alert.description}
                    </p>
                  </div>
                </div>
              )}

              {/* Top Contributing Features */}
              {data?.top_contributing_features && data.top_contributing_features.length > 0 && (
                <div className="space-y-3">
                  <h4 className="text-xs font-bold text-slate-800 uppercase tracking-wider flex items-center">
                    <Layers className="w-4 h-4 text-blue-600 mr-1.5" />
                    Key Traffic Signals That Triggered the Alert
                  </h4>
                  <div className="space-y-2">
                    {data.top_contributing_features.map((feat) => (
                      <div key={feat.feature} className="p-3 bg-white rounded-xl border border-slate-200">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-slate-900 text-xs">{feat.feature}</span>
                          <div className="flex items-center space-x-1.5 text-xs">
                            {feat.direction === 'ABNORMALLY_HIGH' ? (
                              <span className="text-rose-600 flex items-center font-semibold">
                                <TrendingUp className="w-3.5 h-3.5 mr-1" />
                                +{feat.deviation_percent}% above normal
                              </span>
                            ) : (
                              <span className="text-blue-600 flex items-center font-semibold">
                                <TrendingDown className="w-3.5 h-3.5 mr-1" />
                                {feat.deviation_percent}% below normal
                              </span>
                            )}
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 mt-1.5">
                          <span>Measured: <strong className="text-slate-900">{feat.value}</strong></span>
                          <span>Normal Baseline: <strong className="text-slate-700">{feat.normal_baseline}</strong></span>
                          <span>Impact Weight: <strong className="text-amber-600">{feat.importance_score}/10</strong></span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Forensic Narrative Reasoning */}
              <div className="p-4 bg-blue-50/70 border border-blue-200 rounded-xl space-y-2">
                <span className="text-xs font-bold text-blue-900 uppercase tracking-wider flex items-center">
                  <Info className="w-4 h-4 mr-1.5 text-blue-600" />
                  Forensic Reasoning
                </span>
                {data?.forensic_reasoning && data.forensic_reasoning.length > 0 ? (
                  <ul className="list-disc pl-5 space-y-1 text-slate-700 text-xs leading-relaxed">
                    {data.forensic_reasoning.map((point, idx) => (
                      <li key={idx}>{point}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-700 leading-relaxed">
                    Detected by the CyberShield Hybrid IDS engine comparing real-time behavior and signatures against verified threat patterns.
                  </p>
                )}
              </div>
            </>
          ) : (
            <div className="text-center py-8 text-slate-500">Could not retrieve explanation details.</div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 border-t border-slate-100 bg-slate-50 flex justify-end">
          <button
            onClick={onClose}
            className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white rounded-lg text-xs font-semibold transition cursor-pointer"
          >
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
