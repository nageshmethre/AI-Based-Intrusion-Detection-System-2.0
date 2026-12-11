import React, { useState } from 'react';
import {
  X,
  Search,
  Copy,
  Check,
  AlertTriangle,
  BookOpen,
  Terminal,
  ExternalLink,
  HelpCircle,
  ChevronRight
} from 'lucide-react';

const QUICK_COMMANDS = [
  {
    title: 'Run Server (Backend + Frontend)',
    command: 'python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000',
    description: 'Starts the FastAPI server and serves CyberShield AI at http://127.0.0.1:8000.'
  },
  {
    title: 'Test SQL Injection on Web IDS',
    command: "GET /api/overview?search=' OR 1=1 --",
    description: 'Sending any SQL injection syntax in an API query triggers a CRITICAL Web IDS alert.'
  },
  {
    title: 'Rebuild Production Frontend',
    command: 'npm --prefix frontend run build',
    description: 'Compiles clean Vite UI assets into frontend/dist.'
  }
];

const GLOSSARY = [
  {
    term: 'Hybrid IDS (ML + Rules)',
    def: 'Combines trained Random Forest + Isolation Forest machine learning models with deterministic security rules (SQLi, XSS, Port Scan, Brute Force).'
  },
  {
    term: 'Autonomous Defense & Verification',
    def: 'Separates threat detection from firewall enforcement verification and flags unknown anomalies for investigation.'
  },
  {
    term: 'CIC-IDS2017 Dataset',
    def: 'Industry-standard cybersecurity benchmark dataset used to train our 42-feature flow classifier and score IP safety.'
  },
  {
    term: 'Security Telemetry Middleware',
    def: 'Inspects incoming HTTP requests for web attacks and authentication brute force without logging plaintext passwords.'
  }
];

export default function HelpDrawer({ isOpen, onClose, onNavigateTab }) {
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedIndex, setCopiedIndex] = useState(null);

  if (!isOpen) return null;

  const handleCopy = (text, idx) => {
    navigator.clipboard.writeText(text);
    setCopiedIndex(idx);
    setTimeout(() => setCopiedIndex(null), 2000);
  };

  const filteredCommands = QUICK_COMMANDS.filter((c) =>
    c.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
    c.command.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const filteredGlossary = GLOSSARY.filter((g) =>
    g.term.toLowerCase().includes(searchQuery.toLowerCase()) ||
    g.def.toLowerCase().includes(searchQuery.toLowerCase())
  );

  return (
    <div className="fixed inset-0 z-50 overflow-hidden flex justify-end bg-slate-900/40 backdrop-blur-xs animate-toast-in">
      <div className="w-full max-w-lg bg-white border-l border-slate-200 h-full flex flex-col shadow-2xl">
        {/* Header */}
        <div className="p-5 border-b border-slate-100 flex items-center justify-between bg-slate-50">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 bg-blue-50 text-blue-600 rounded-xl border border-blue-200">
              <BookOpen className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-900">
                Quick Help & Guide
              </h3>
              <p className="text-xs text-slate-500">
                How to use CyberShield AI & demo tips
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-slate-700 rounded-lg hover:bg-slate-200/70 transition-colors cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Search */}
        <div className="p-4 border-b border-slate-100">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search help topics or commands..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full bg-slate-50 border border-slate-200 rounded-xl pl-10 pr-4 py-2 text-xs text-slate-900 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-6 text-xs text-slate-700">
          <div className="p-3.5 bg-blue-50 border border-blue-200 rounded-xl space-y-1.5">
            <div className="flex items-center space-x-2 text-blue-800 font-bold">
              <AlertTriangle className="w-4 h-4" />
              <span>How to Demonstrate Live Detection</span>
            </div>
            <p className="text-blue-900/80 leading-relaxed">
              1. Open <strong>Port Scanner</strong> &amp; run a live sweep with Dataset AI IP Safety scoring.<br />
              2. Or go to <strong>Attack Demo Lab</strong> and click <strong>Launch Test Attack</strong>.<br />
              3. Open <strong>Threat Alerts</strong> or <strong>Test Reports</strong> to inspect verdicts &amp; forensic XAI!
            </p>
          </div>

          {/* Quick Links */}
          <div>
            <h4 className="text-xs font-bold text-slate-900 mb-2.5 flex items-center">
              <ExternalLink className="w-3.5 h-3.5 text-blue-600 mr-1.5" />
              Jump to Section
            </h4>
            <div className="grid grid-cols-2 gap-2">
              {[
                { id: 'overview', name: 'Dashboard', sub: 'Overview metrics' },
                { id: 'network-scanner', name: 'Port Scanner', sub: 'IP Safety AI & Sweep' },
                { id: 'threats', name: 'Threat Alerts', sub: 'Detected attacks' },
                { id: 'attack-simulator', name: 'Attack Lab', sub: 'Test live AI' },
              ].map((nav) => (
                <button
                  key={nav.id}
                  onClick={() => { onNavigateTab(nav.id); onClose(); }}
                  className="p-3 bg-slate-50 hover:bg-slate-100 border border-slate-200 rounded-xl text-left transition flex items-center justify-between cursor-pointer"
                >
                  <div>
                    <span className="font-semibold text-slate-900 block">{nav.name}</span>
                    <span className="text-[11px] text-slate-500">{nav.sub}</span>
                  </div>
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                </button>
              ))}
            </div>
          </div>

          {/* Commands */}
          <div>
            <h4 className="text-xs font-bold text-slate-900 mb-2.5 flex items-center">
              <Terminal className="w-3.5 h-3.5 text-blue-600 mr-1.5" />
              Useful Commands & Test Payloads
            </h4>
            <div className="space-y-3">
              {filteredCommands.map((item, idx) => (
                <div key={idx} className="bg-slate-50 border border-slate-200 rounded-xl p-3 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-900">{item.title}</span>
                    <button
                      onClick={() => handleCopy(item.command, idx)}
                      className="flex items-center space-x-1 px-2 py-0.5 bg-white hover:bg-slate-100 text-slate-700 border border-slate-200 rounded text-[11px] cursor-pointer"
                    >
                      {copiedIndex === idx ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-600" />
                          <span className="text-emerald-600 font-semibold">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <pre className="p-2 bg-white rounded-lg font-mono text-[11px] text-slate-800 border border-slate-200 overflow-x-auto">
                    {item.command}
                  </pre>
                  <p className="text-[11px] text-slate-500">{item.description}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Glossary */}
          <div>
            <h4 className="text-xs font-bold text-slate-900 mb-2.5 flex items-center">
              <HelpCircle className="w-3.5 h-3.5 text-blue-600 mr-1.5" />
              Key Concepts
            </h4>
            <div className="space-y-2">
              {filteredGlossary.map((item, idx) => (
                <div key={idx} className="p-3 bg-slate-50 rounded-xl border border-slate-200">
                  <span className="font-bold text-slate-900 block">{item.term}</span>
                  <p className="text-slate-600 mt-0.5 leading-relaxed">{item.def}</p>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Footer */}
        <div className="p-4 border-t border-slate-100 bg-slate-50 flex items-center justify-between">
          <span className="text-xs text-slate-500">CyberShield AI Platform</span>
          <button
            onClick={onClose}
            className="px-4 py-1.5 bg-slate-900 hover:bg-slate-800 text-white rounded-xl text-xs font-semibold cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
