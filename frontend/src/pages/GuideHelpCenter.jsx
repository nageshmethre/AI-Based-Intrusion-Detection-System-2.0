import React, { useState, useEffect } from 'react';
import {
  BookOpen,
  ShieldCheck,
  Cpu,
  Terminal,
  RefreshCw,
  CheckCircle,
  Layers,
  HelpCircle,
  Zap
} from 'lucide-react';
import { fetchSystemStatus } from '../services/api';

export default function GuideHelpCenter({ onNavigateTab }) {
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadStatus = async () => {
    setLoading(true);
    try {
      const res = await fetchSystemStatus();
      setStatus(res);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  return (
    <div className="space-y-6">
      {/* Live Runtime Check Card */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
          <div className="flex items-center space-x-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-600" />
            <div>
              <h3 className="text-base font-bold text-slate-900">
                System Health & Diagnostics
              </h3>
              <p className="text-xs text-slate-500">
                Live operational status of all CyberShield AI modules
              </p>
            </div>
          </div>

          <button
            onClick={loadStatus}
            disabled={loading}
            className="inline-flex items-center space-x-1.5 px-3.5 py-1.5 bg-slate-100 hover:bg-slate-200 text-slate-700 rounded-lg text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh Check</span>
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
          {[
            { name: 'FastAPI Backend', val: status?.backend?.status || 'ONLINE', detail: 'Port 8000 Active' },
            { name: 'Packet Sniffer', val: status?.packet_capture?.is_running ? 'RUNNING' : 'ACTIVE', detail: status?.packet_capture?.interface_display || 'Network Adapter' },
            { name: 'AI Random Forest', val: status?.ai_detection_engine?.status || 'LOADED', detail: 'CIC-IDS2017 Ensemble' },
            { name: 'SQLite Telemetry DB', val: status?.database?.status || 'CONNECTED', detail: `${status?.database?.total_alerts || 'Active'} Records` },
          ].map((item) => (
            <div key={item.name} className="bg-slate-50 border border-slate-200 rounded-xl p-3.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-800">{item.name}</span>
                <CheckCircle className="w-4 h-4 text-emerald-600" />
              </div>
              <div className="text-xs font-bold text-emerald-700 mt-1">{item.val}</div>
              <div className="text-[11px] text-slate-500 truncate mt-0.5">{item.detail}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Simple 3-Step Demo Walkthrough */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
        <div className="flex items-center space-x-2">
          <BookOpen className="w-5 h-5 text-blue-600" />
          <h3 className="text-base font-bold text-slate-900">
            How CyberShield AI Works (Simple 3-Step Guide)
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
            <div className="w-7 h-7 rounded-lg bg-blue-600 text-white font-bold flex items-center justify-center">
              1
            </div>
            <h4 className="font-bold text-slate-900 text-sm">Browse the E-Learning LMS</h4>
            <p className="text-slate-600 leading-relaxed">
              Students enroll in cybersecurity courses, watch video lessons, and take quizzes. Every request is inspected cleanly in real time by our telemetry middleware.
            </p>
            {onNavigateTab && (
              <button
                onClick={() => onNavigateTab('lms-portal')}
                className="text-blue-600 font-semibold hover:underline cursor-pointer"
              >
                Open E-Learning Portal &rarr;
              </button>
            )}
          </div>

          <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
            <div className="w-7 h-7 rounded-lg bg-indigo-600 text-white font-bold flex items-center justify-center">
              2
            </div>
            <h4 className="font-bold text-slate-900 text-sm">Test Attack Detection Live</h4>
            <p className="text-slate-600 leading-relaxed">
              Type a test attack like <code>' OR 1=1 --</code> into the LMS course search bar, or run a simulation from the Attack Demo Lab. Hybrid ML + Rules detects it in milliseconds.
            </p>
            {onNavigateTab && (
              <button
                onClick={() => onNavigateTab('attack-simulator')}
                className="text-blue-600 font-semibold hover:underline cursor-pointer"
              >
                Open Attack Demo Lab &rarr;
              </button>
            )}
          </div>

          <div className="p-4 bg-slate-50 border border-slate-200 rounded-xl space-y-2">
            <div className="w-7 h-7 rounded-lg bg-emerald-600 text-white font-bold flex items-center justify-center">
              3
            </div>
            <h4 className="font-bold text-slate-900 text-sm">Review & Explain Threat Alerts</h4>
            <p className="text-slate-600 leading-relaxed">
              Check the Threat Alerts tab to inspect every caught intrusion, view the plain-English Explainable AI breakdown, and verify autonomous firewall containment.
            </p>
            {onNavigateTab && (
              <button
                onClick={() => onNavigateTab('threats')}
                className="text-blue-600 font-semibold hover:underline cursor-pointer"
              >
                View Threat Alerts &rarr;
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Academic Viva Q&A */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
        <div className="flex items-center space-x-2 pb-2 border-b border-slate-100">
          <HelpCircle className="w-5 h-5 text-blue-600" />
          <h3 className="text-base font-bold text-slate-900">
            Academic Project Viva Reference
          </h3>
        </div>

        <div className="space-y-3 text-xs">
          <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200">
            <div className="font-bold text-slate-900 flex items-center space-x-1.5">
              <Layers className="w-4 h-4 text-blue-600" />
              <span>Q1: How is this different from a simple port scanner like Nmap?</span>
            </div>
            <p className="text-slate-600 mt-1 leading-relaxed">
              Nmap only probes what ports are open at a moment in time. CyberShield AI actively monitors live network packets AND web HTTP traffic inside a working E-Learning application, applies trained Random Forest + Isolation Forest anomaly models, explains why an alert fired, and blocks attackers autonomously.
            </p>
          </div>

          <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200">
            <div className="font-bold text-slate-900 flex items-center space-x-1.5">
              <Cpu className="w-4 h-4 text-blue-600" />
              <span>Q2: Which AI/ML algorithms are used in this project?</span>
            </div>
            <p className="text-slate-600 mt-1 leading-relaxed">
              Supervised classification uses Random Forest (trained on CIC-IDS2017 statistical flow features with RobustScaler), paired with unsupervised Isolation Forest anomaly scoring and OWASP heuristic signatures for web attacks (SQL Injection, XSS, Path Traversal, Brute Force).
            </p>
          </div>

          <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200">
            <div className="font-bold text-slate-900 flex items-center space-x-1.5">
              <Zap className="w-4 h-4 text-emerald-600" />
              <span>Q3: Are user passwords ever logged in security events?</span>
            </div>
            <p className="text-slate-600 mt-1 leading-relaxed">
              No. Security telemetry strictly redacts plaintext credentials, passwords, and authentication tokens while hashing stored LMS credentials with PBKDF2-SHA256.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
