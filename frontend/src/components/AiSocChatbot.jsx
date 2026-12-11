import React, { useState, useEffect, useRef } from 'react';
import {
  X,
  Send,
  Sparkles,
  RefreshCw,
  ArrowRight,
  Activity
} from 'lucide-react';
import { askSocChatbot, fetchChatbotLiveBrief } from '../services/api';
import hackerMascot from '../assets/hacker-mascot.png';
import mascotBody from '../assets/mascot-body.png';
import mascotArmLeft from '../assets/mascot-arm-left.png';
import mascotHandRight from '../assets/mascot-hand-right.png';
import mascotLegLeft from '../assets/mascot-leg-left.png';
import mascotLegRight from '../assets/mascot-leg-right.png';
import mascotBubble from '../assets/mascot-bubble.png';

const QUICK_PROMPTS = [
  'What is happening right now?',
  'Explain latest threats',
  'Why is my IP safe or in danger?',
  'Explain my latest website scan',
  'What did Web Auth Shield check?',
  'What threats can CyberShield detect?',
];

function MascotBotAvatar({ size = 'lg', thinking = false, live = true }) {
  if (size === 'sm') {
    return (
      <div className="relative w-10 h-10 rounded-xl bg-sky-100/95 border border-sky-300/60 flex items-center justify-center overflow-hidden shadow-xs select-none">
        <img
          src={hackerMascot}
          alt="CyberShield Assistant"
          className={`w-9 h-9 object-contain ${thinking ? 'animate-cartoon-torso' : ''}`}
          draggable="false"
        />
        <span
          className={`absolute bottom-0.5 right-0.5 w-2 h-2 rounded-full border border-white ${
            thinking ? 'bg-amber-400 animate-ping' : live ? 'bg-emerald-500 animate-pulse' : 'bg-amber-400'
          }`}
        />
      </div>
    );
  }

  return (
    <div className="relative w-24 h-24 select-none drop-shadow-[0_10px_16px_rgba(15,23,42,0.42)]">
      {/* Centered ambient glow & grounded elliptical cartoon shadow directly beneath shoes */}
      <span
        className={`absolute left-0 right-0 mx-auto bottom-1 w-16 h-3.5 rounded-full blur-[5px] animate-mascot-wake-pulse ${
          live ? 'bg-sky-500/35' : 'bg-amber-400/35'
        }`}
      />
      <span className="absolute left-0 right-0 mx-auto bottom-[7px] w-14 h-2.5 rounded-full bg-slate-900/50 blur-[3px] animate-mascot-shadow" />

      {/* Moving Left & Right Cartoon Legs */}
      <img
        src={mascotLegLeft}
        alt=""
        aria-hidden="true"
        className="absolute inset-0 w-full h-full object-contain pointer-events-none z-10 animate-cartoon-leg-l"
        draggable="false"
      />
      <img
        src={mascotLegRight}
        alt=""
        aria-hidden="true"
        className="absolute inset-0 w-full h-full object-contain pointer-events-none z-10 animate-cartoon-leg-r"
        draggable="false"
      />

      {/* Bouncing Upper Body + Waving Left Arm + Moving Right Hand + Alert Bubble */}
      <div className="absolute inset-0 z-20 animate-cartoon-torso pointer-events-none">
        <img
          src={mascotArmLeft}
          alt=""
          aria-hidden="true"
          className="absolute inset-0 w-full h-full object-contain pointer-events-none z-10 animate-cartoon-arm-l"
          draggable="false"
        />
        <img
          src={mascotBody}
          alt="CyberShield Assistant"
          className="relative w-full h-full object-contain pointer-events-none z-20"
          draggable="false"
        />
        <img
          src={mascotHandRight}
          alt=""
          aria-hidden="true"
          className="absolute inset-0 w-full h-full object-contain pointer-events-none z-30 animate-cartoon-hand-r"
          draggable="false"
        />
        <img
          src={mascotBubble}
          alt=""
          aria-hidden="true"
          className="absolute inset-0 w-full h-full object-contain pointer-events-none z-40 animate-cartoon-bubble"
          draggable="false"
        />
      </div>
    </div>
  );
}

function renderFormattedLine(text, key) {
  const trimmed = text.trim();
  if (!trimmed) return <div key={key} className="h-1.5" />;

  const renderInline = (str) => {
    const parts = str.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    return parts.map((p, idx) => {
      if (p.startsWith('**') && p.endsWith('**')) {
        return <strong key={idx} className="font-bold text-slate-900">{p.slice(2, -2)}</strong>;
      }
      if (p.startsWith('`') && p.endsWith('`')) {
        return <code key={idx} className="px-1 py-0.5 rounded bg-slate-200/70 text-slate-900 font-mono text-[11px]">{p.slice(1, -1)}</code>;
      }
      return <span key={idx}>{p}</span>;
    });
  };

  if (trimmed.startsWith('### ')) {
    return (
      <div key={key} className="font-bold text-slate-900 text-xs mt-0.5 mb-1">
        {renderInline(trimmed.slice(4))}
      </div>
    );
  }
  if (trimmed.startsWith('- ')) {
    return (
      <div key={key} className="flex items-start space-x-1.5 pl-1 text-xs leading-relaxed">
        <span className="text-blue-600 font-bold mt-0.5">&bull;</span>
        <div className="flex-1">{renderInline(trimmed.slice(2))}</div>
      </div>
    );
  }
  return (
    <p key={key} className="text-xs leading-relaxed">
      {renderInline(trimmed)}
    </p>
  );
}

export default function AiSocChatbot({
  isOpen,
  onToggleOpen,
  activeTab = 'overview',
  currentPps = 0,
  snifferRunning = true,
  openAlertCount = 0,
  onNavigateTab,
}) {
  const [messages, setMessages] = useState([
    {
      id: 'welcome-1',
      role: 'assistant',
      text: '### CyberShield AI Assistant Ready\nAsk me anything about **live network activity**, **active alerts**, **why your IP/website is SAFE or IN DANGER**, or **how to use any feature**.',
      highlights: ['Live Telemetry Linked', 'Plain-English Explainer'],
      followUps: ['What is happening right now?', 'Explain latest threats', 'Explain my latest website scan'],
      actions: [{ label: 'Scan a Website', tab: 'web-scanner' }],
    },
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [liveBrief, setLiveBrief] = useState(null);
  const [autoExplain, setAutoExplain] = useState(true);
  const messagesBoxRef = useRef(null);

  const refreshLiveBrief = async () => {
    try {
      const res = await fetchChatbotLiveBrief();
      setLiveBrief(res);
    } catch (e) {
      // ignore transient poll failures
    }
  };

  useEffect(() => {
    if (!isOpen) return;
    refreshLiveBrief();
    if (!autoExplain) return;
    const timer = setInterval(refreshLiveBrief, 8000);
    return () => clearInterval(timer);
  }, [isOpen, autoExplain]);

  useEffect(() => {
    if (isOpen && messagesBoxRef.current) {
      messagesBoxRef.current.scrollTop = messagesBoxRef.current.scrollHeight;
    }
  }, [messages, isOpen]);

  const handleSend = async (customText = null) => {
    const q = (customText ?? input).trim();
    if (!q || loading) return;
    if (!customText) setInput('');

    const userMsg = {
      id: `u-${Date.now()}`,
      role: 'user',
      text: q,
    };
    setMessages((prev) => [...prev, userMsg]);
    setLoading(true);

    try {
      const res = await askSocChatbot({ question: q, currentTab: activeTab });
      if (res?.snapshot) setLiveBrief(res);
      const botMsg = {
        id: `a-${Date.now()}`,
        role: 'assistant',
        text: res.reply,
        highlights: res.highlights || [],
        followUps: res.follow_up_questions || [],
        actions: res.suggested_actions || [],
      };
      setMessages((prev) => [...prev, botMsg]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: `e-${Date.now()}`,
          role: 'assistant',
          text: `Could not fetch live AI response: ${err.message}`,
          highlights: [],
          followUps: ['What is happening right now?'],
          actions: [],
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  if (!isOpen) {
    return (
      <div
        className="fixed bottom-3 right-4 z-40 w-[176px] h-[112px] overflow-hidden flex items-end justify-end pointer-events-none"
        style={{ contain: 'layout paint size' }}
      >
        <div className="animate-cartoon-from-right flex items-center justify-end">
          <button
            type="button"
            onClick={() => onToggleOpen(true)}
            className="pointer-events-auto mascot-walker-btn animate-mascot-patrol bg-transparent border-0 p-1 rounded-full focus:outline-none cursor-pointer group"
            aria-label="Open CyberShield AI Assistant"
          >
            <MascotBotAvatar size="lg" live={snifferRunning} />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="fixed bottom-5 right-5 z-50 w-[400px] max-w-[calc(100vw-2rem)] h-[560px] max-h-[calc(100vh-5rem)] bg-white border border-slate-300 rounded-2xl shadow-[0_24px_60px_-8px_rgba(15,23,42,0.45),0_10px_25px_-5px_rgba(37,99,235,0.22)] flex flex-col overflow-hidden animate-chatbot-popup">
      {/* Chatbot Header */}
      <div className="px-4 py-2.5 bg-slate-900 text-white flex items-center justify-between flex-shrink-0">
        <div className="flex items-center space-x-2.5">
          <MascotBotAvatar size="sm" thinking={loading} live={snifferRunning} />
          <div>
            <div className="text-xs font-bold flex items-center space-x-1.5">
              <span>CyberShield AI Assistant</span>
              <span className="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-semibold">
                LIVE DATA
              </span>
            </div>
            <div className="text-[10px] text-slate-300">
              {snifferRunning ? `Monitoring • ${currentPps} pkt/s` : 'Sniffer Paused'} &bull; {openAlertCount} Open Alerts
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => onToggleOpen(false)}
          className="p-1.5 text-slate-300 hover:text-white hover:bg-slate-800 rounded-lg cursor-pointer"
          aria-label="Close AI Chatbot"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Live Auto-Updated Activity Strip */}
      <div className="px-3.5 py-2.5 bg-blue-50/70 border-b border-blue-100 flex-shrink-0 space-y-1.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] font-bold text-blue-800 flex items-center space-x-1">
            <Activity className="w-3.5 h-3.5" />
            <span>Real-Time Activity Pulse</span>
          </span>
          <div className="flex items-center space-x-2">
            <button
              type="button"
              onClick={() => setAutoExplain((v) => !v)}
              className={`px-2 py-0.5 rounded text-[10px] font-semibold cursor-pointer ${
                autoExplain ? 'bg-emerald-100 text-emerald-800' : 'bg-slate-200 text-slate-600'
              }`}
            >
              Auto {autoExplain ? 'On' : 'Off'}
            </button>
            <button
              type="button"
              onClick={refreshLiveBrief}
              className="p-1 text-blue-600 hover:bg-blue-100 rounded cursor-pointer"
              title="Refresh live activity explanation"
            >
              <RefreshCw className="w-3 h-3" />
            </button>
          </div>
        </div>
        {liveBrief?.highlights?.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {liveBrief.highlights.map((h, i) => (
              <span key={i} className="px-2 py-0.5 bg-white border border-blue-200 text-slate-700 rounded-md text-[10px] font-semibold">
                {h}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Chat Messages Area */}
      <div ref={messagesBoxRef} className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-slate-50/60">
        {messages.map((msg) => (
          <div
            key={msg.id}
            className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
          >
            <div
              className={`max-w-[92%] rounded-2xl px-3.5 py-2.5 ${
                msg.role === 'user'
                  ? 'bg-blue-600 text-white rounded-br-sm text-xs'
                  : 'bg-white border border-slate-200 text-slate-700 rounded-bl-sm shadow-2xs space-y-1'
              }`}
            >
              {msg.role === 'user' ? (
                <p className="text-xs leading-relaxed">{msg.text}</p>
              ) : (
                <div>
                  {String(msg.text || '')
                    .split('\n')
                    .map((line, idx) => renderFormattedLine(line, idx))}
                </div>
              )}

              {msg.actions?.length > 0 && (
                <div className="flex flex-wrap gap-1.5 pt-2">
                  {msg.actions.map((act, idx) => (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => {
                        if (onNavigateTab && act.tab) onNavigateTab(act.tab);
                      }}
                      className="inline-flex items-center space-x-1 px-2.5 py-1 bg-slate-900 hover:bg-blue-700 text-white rounded-lg text-[11px] font-semibold cursor-pointer"
                    >
                      <span>{act.label}</span>
                      <ArrowRight className="w-3 h-3" />
                    </button>
                  ))}
                </div>
              )}
            </div>

            {msg.role === 'assistant' && msg.followUps?.length > 0 && (
              <div className="flex flex-wrap gap-1.5 mt-1.5 max-w-[95%]">
                {msg.followUps.map((fq, idx) => (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => handleSend(fq)}
                    className="px-2 py-0.5 bg-white hover:bg-blue-50 border border-slate-200 hover:border-blue-300 text-slate-600 hover:text-blue-700 rounded-full text-[10px] font-medium transition-colors cursor-pointer"
                  >
                    {fq}
                  </button>
                ))}
              </div>
            )}
          </div>
        ))}

        {loading && (
          <div className="flex items-center space-x-2 text-xs text-slate-500 px-2">
            <Sparkles className="w-3.5 h-3.5 text-blue-600 animate-spin" />
            <span>Inspecting live telemetry &amp; alerts...</span>
          </div>
        )}
      </div>

      {/* Quick Prompts Strip */}
      <div className="px-3 py-1.5 bg-white border-t border-slate-100 flex items-center gap-1.5 overflow-x-auto flex-shrink-0">
        {QUICK_PROMPTS.map((qp) => (
          <button
            key={qp}
            type="button"
            onClick={() => handleSend(qp)}
            disabled={loading}
            className="px-2.5 py-1 bg-slate-100 hover:bg-blue-50 text-slate-700 hover:text-blue-700 rounded-lg text-[10px] font-semibold whitespace-nowrap cursor-pointer"
          >
            {qp}
          </button>
        ))}
      </div>

      {/* Input Bar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          handleSend();
        }}
        className="p-2.5 bg-white border-t border-slate-200 flex items-center space-x-2 flex-shrink-0"
      >
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about live traffic, alerts #id, ports, websites..."
          className="flex-1 bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
        />
        <button
          type="submit"
          disabled={loading || !input.trim()}
          className="p-2 bg-blue-600 hover:bg-blue-700 disabled:bg-slate-300 text-white rounded-xl cursor-pointer"
          aria-label="Send message"
        >
          <Send className="w-4 h-4" />
        </button>
      </form>
    </div>
  );
}
