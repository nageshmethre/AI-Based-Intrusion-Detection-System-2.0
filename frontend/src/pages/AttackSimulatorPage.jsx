import React, { useState, useEffect } from 'react';
import {
  Zap,
  CheckCircle2,
  XCircle,
  Cpu,
  Sliders,
  Check,
  Award,
  ChevronRight,
  Crosshair,
  Activity,
  FileCheck2,
  Clock,
  ShieldAlert
} from 'lucide-react';
import {
  fetchAttackScenarios,
  launchAttackSimulation,
  fetchGuideEvaluationSummary
} from '../services/api';

const LIFECYCLE_STEPS = [
  { key: 'PENDING', label: 'Pending', desc: 'Init Test ID' },
  { key: 'RUNNING', label: 'Running', desc: 'Emit Events' },
  { key: 'PROCESSING', label: 'Processing', desc: 'ML / Rule Scan' },
  { key: 'DETECTED', label: 'Verdict', desc: 'Classify Threat' },
  { key: 'COMPLETED', label: 'Completed', desc: 'Saved Report' },
];

export default function AttackSimulatorPage({
  liveTestUpdates = [],
  onNavigateToThreats,
  onNavigateToReports
}) {
  const [scenarios, setScenarios] = useState([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState('BRUTE_FORCE_LOGIN');
  const [targetIp, setTargetIp] = useState('127.0.0.1');
  const [packetCount, setPacketCount] = useState(6);
  const [autoMitigate, setAutoMitigate] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [activeStageIndex, setActiveStageIndex] = useState(-1);
  const [liveStageMsg, setLiveStageMsg] = useState('Select a scenario and click Launch to begin.');
  const [simulationResult, setSimulationResult] = useState(null);
  const [guideSummary, setGuideSummary] = useState(null);
  const [showGuideModal, setShowGuideModal] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    fetchAttackScenarios()
      .then((res) => {
        if (res?.scenarios) {
          setScenarios(res.scenarios);
          if (res.scenarios.length > 0) {
            setSelectedScenarioId(res.scenarios[0].id);
            setPacketCount(res.scenarios[0].event_count || 6);
          }
        }
      })
      .catch((err) => console.error('Failed to load attack scenarios', err));

    fetchGuideEvaluationSummary()
      .then(setGuideSummary)
      .catch((err) => console.error('Failed to load guide evaluation summary', err));
  }, []);

  // Listen to real-time WebSocket TEST_LIFECYCLE progress events
  useEffect(() => {
    if (!liveTestUpdates.length) return;
    const latest = liveTestUpdates[0];
    if (!latest || !latest.status) return;
    const stageIdxMap = {
      PENDING: 0,
      RUNNING: 1,
      PROCESSING: 2,
      DETECTED: 3,
      NOT_DETECTED: 3,
      COMPLETED: 4,
      FAILED: 4
    };
    if (stageIdxMap[latest.status] !== undefined) {
      setActiveStageIndex(stageIdxMap[latest.status]);
    }
    if (latest.message) {
      setLiveStageMsg(latest.message);
    }
  }, [liveTestUpdates]);

  const selectedScenario = scenarios.find((s) => s.id === selectedScenarioId) || scenarios[0];

  const handleSelectScenario = (sc) => {
    setSelectedScenarioId(sc.id);
    setPacketCount(sc.event_count || 10);
    setErrorMsg('');
  };

  const handleLaunchAttack = async () => {
    if (!selectedScenarioId) return;
    setExecuting(true);
    setActiveStageIndex(0);
    setLiveStageMsg('Initializing controlled synthetic test...');
    setSimulationResult(null);
    setErrorMsg('');

    try {
      const res = await launchAttackSimulation({
        scenario_id: selectedScenarioId,
        target_ip: targetIp,
        packet_count: Number(packetCount),
        auto_mitigate: autoMitigate
      });
      setActiveStageIndex(4);
      setLiveStageMsg(`Completed ${res.test_id} — Result: ${res.final_result}`);
      setSimulationResult(res);
    } catch (err) {
      setErrorMsg(err.message || 'Test execution failed');
      setActiveStageIndex(-1);
      setLiveStageMsg('Test execution failed.');
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-50 text-blue-700 border border-blue-200 inline-flex items-center space-x-1">
              <Zap className="w-3.5 h-3.5" />
              <span>Controlled Laboratory Testbed</span>
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
              All Reports Persisted to SQLite
            </span>
          </div>
          <h2 className="text-xl font-bold text-slate-900">
            Live Attack Simulator &amp; Detection Verification Lab
          </h2>
          <p className="text-sm text-slate-500 mt-1 max-w-2xl">
            Dispatches clearly labelled synthetic events (SIMULATED_LAB) through the real AI, Isolation Forest, and Rule engines without disrupting live hosts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 flex-shrink-0">
          {onNavigateToReports && (
            <button
              onClick={onNavigateToReports}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-blue-50 hover:bg-blue-100 text-blue-700 border border-blue-200 font-semibold text-xs cursor-pointer"
            >
              <FileCheck2 className="w-4 h-4" />
              <span>All Test Reports</span>
            </button>
          )}
          <button
            onClick={() => setShowGuideModal(true)}
            className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-semibold text-xs cursor-pointer"
          >
            <Award className="w-4 h-4 text-amber-400" />
            <span>Project Evaluation</span>
          </button>
          {onNavigateToThreats && (
            <button
              onClick={onNavigateToThreats}
              className="inline-flex items-center space-x-1 px-3 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs cursor-pointer"
            >
              <span>Threat Alerts</span>
              <ChevronRight className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Main 2-Column Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* LEFT COLUMN: Scenarios */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100">
            <div className="flex items-center space-x-2">
              <Sliders className="w-4 h-4 text-blue-600" />
              <h3 className="text-sm font-bold text-slate-900">
                1. Choose Test Scenario ({scenarios.length})
              </h3>
            </div>
            <span className="text-xs text-slate-400">Synthetic Lab Only</span>
          </div>

          <div className="space-y-2.5 max-h-[650px] overflow-y-auto pr-1">
            {scenarios.map((sc) => {
              const isSelected = sc.id === selectedScenarioId;
              const isBenign = sc.category === 'BENIGN';
              return (
                <div
                  key={sc.id}
                  onClick={() => handleSelectScenario(sc)}
                  className={`p-3.5 rounded-xl border transition-all cursor-pointer select-none ${
                    isSelected
                      ? isBenign
                        ? 'bg-emerald-50/70 border-emerald-500 ring-1 ring-emerald-200'
                        : 'bg-blue-50/70 border-blue-500 ring-1 ring-blue-200'
                      : 'bg-slate-50/60 hover:bg-slate-50 border-slate-200'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <h4 className="text-sm font-bold text-slate-900">{sc.name}</h4>
                    <span
                      className={`text-[11px] font-semibold px-2 py-0.5 rounded-full whitespace-nowrap ${
                        isBenign
                          ? 'bg-emerald-100 text-emerald-700'
                          : sc.severity === 'CRITICAL'
                          ? 'bg-rose-100 text-rose-700'
                          : sc.severity === 'HIGH'
                          ? 'bg-orange-100 text-orange-700'
                          : 'bg-amber-100 text-amber-700'
                      }`}
                    >
                      {sc.category}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 mt-1.5 leading-relaxed">{sc.description}</p>
                  <div className="mt-2 pt-2 border-t border-slate-200/70 flex items-center justify-between text-[11px] text-slate-500">
                    <span>Expected: <strong>{sc.expected_detection}</strong></span>
                    <span className="font-mono">{sc.simulated_attacker_ip}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* RIGHT COLUMN: Launch + Lifecycle + Report */}
        <div className="lg:col-span-7 space-y-5">
          {/* Parameters & Run */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-100">
              <div className="flex items-center space-x-2">
                <Crosshair className="w-4 h-4 text-blue-600" />
                <h3 className="text-sm font-bold text-slate-900">2. Configure &amp; Execute</h3>
              </div>
              <span className="text-xs font-medium text-slate-500">
                {selectedScenario?.cve_mitre_ref || 'MITRE ATT&CK'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">Target Lab IP</label>
                <input
                  type="text"
                  value={targetIp}
                  onChange={(e) => setTargetIp(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs font-mono text-slate-900"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">Synthetic Events</label>
                <input
                  type="number"
                  min="1"
                  max="500"
                  value={packetCount}
                  onChange={(e) => setPacketCount(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs font-mono text-slate-900"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">Simulated Mitigation</label>
                <div
                  onClick={() => setAutoMitigate(!autoMitigate)}
                  className={`flex items-center justify-between px-3 py-2 rounded-xl border cursor-pointer select-none text-xs font-semibold ${
                    autoMitigate ? 'bg-indigo-50 border-indigo-300 text-indigo-700' : 'bg-slate-50 border-slate-200 text-slate-600'
                  }`}
                >
                  <span>{autoMitigate ? 'Dry-Run Sim Enabled' : 'Detection Only'}</span>
                  <div className={`w-4 h-4 rounded-full flex items-center justify-center ${autoMitigate ? 'bg-indigo-600 text-white' : 'bg-slate-300 text-white'}`}>
                    {autoMitigate && <Check className="w-2.5 h-2.5 stroke-[3]" />}
                  </div>
                </div>
              </div>
            </div>

            <button
              onClick={handleLaunchAttack}
              disabled={executing}
              className="w-full py-3 rounded-xl font-bold text-sm bg-blue-600 hover:bg-blue-700 text-white flex items-center justify-center space-x-2 cursor-pointer disabled:opacity-60"
            >
              {executing ? (
                <>
                  <div className="w-4 h-4 border-2 border-white/40 border-t-white rounded-full animate-spin" />
                  <span>Executing Controlled Test Through Pipeline...</span>
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4" />
                  <span>Run Test &amp; Generate Verified Report</span>
                </>
              )}
            </button>

            {errorMsg && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-xl text-rose-700 text-xs font-medium">
                {errorMsg}
              </div>
            )}
          </div>

          {/* Real-Time Lifecycle Tracker */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
            <div className="flex items-center justify-between pb-2.5 border-b border-slate-100">
              <div className="flex items-center space-x-2">
                <Activity className="w-4 h-4 text-blue-600" />
                <h3 className="text-sm font-bold text-slate-900">3. Real-Time Test Lifecycle</h3>
              </div>
              <span className="text-xs text-slate-500 truncate max-w-xs">{liveStageMsg}</span>
            </div>

            <div className="grid grid-cols-5 gap-2">
              {LIFECYCLE_STEPS.map((step, idx) => {
                const isDone = activeStageIndex >= idx;
                const isFailed = simulationResult?.status === 'FAILED' && idx === 4;
                return (
                  <div
                    key={step.key}
                    className={`p-2.5 rounded-xl border text-center transition-all ${
                      isFailed
                        ? 'bg-rose-50 border-rose-300 text-rose-800'
                        : isDone
                        ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
                        : 'bg-slate-50 border-slate-200 text-slate-400'
                    }`}
                  >
                    <div className="text-xs font-bold">{step.label}</div>
                    <div className="text-[10px] opacity-80 truncate">{step.desc}</div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Complete Real-Time Test Output */}
          {simulationResult && (
            <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
              <div className="flex flex-wrap items-center justify-between pb-3 border-b border-slate-100 gap-2">
                <div>
                  <div className="flex items-center space-x-2">
                    <span className="font-mono text-xs font-bold text-blue-600">{simulationResult.test_id}</span>
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-xs font-bold inline-flex items-center space-x-1 ${
                        simulationResult.final_result === 'PASS'
                          ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                          : 'bg-rose-50 text-rose-700 border border-rose-200'
                      }`}
                    >
                      {simulationResult.final_result === 'PASS' ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
                      <span>{simulationResult.final_result}</span>
                    </span>
                  </div>
                  <h4 className="text-base font-bold text-slate-900 mt-1">
                    Classification: {simulationResult.pipeline_telemetry.ai_inference.predicted_class}
                  </h4>
                </div>
                <div className="text-right">
                  <div className="text-lg font-bold text-blue-600">
                    {simulationResult.pipeline_telemetry.ai_inference.confidence_percentage}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Severity: {simulationResult.pipeline_telemetry.ai_inference.severity}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Expected / Actual</span>
                  <span className="font-bold text-slate-900">
                    {simulationResult.expected_detection} &rarr; {simulationResult.actual_detection}
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Events Processed</span>
                  <span className="font-bold text-slate-900">{simulationResult.processed_events_count}</span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Detection Latency</span>
                  <span className="font-bold text-blue-600">
                    {simulationResult.pipeline_telemetry.ai_inference.inference_latency_ms} ms
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-slate-500 block">Mitigation Mode</span>
                  <span className="font-bold text-indigo-700 truncate block">
                    {simulationResult.pipeline_telemetry.autonomous_active_defense.final_state}
                  </span>
                </div>
              </div>

              {/* Recommendation */}
              <div className="p-3.5 bg-blue-50 border border-blue-200 rounded-xl text-xs space-y-1">
                <div className="font-bold text-blue-900 flex items-center space-x-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  <span>Mitigation Recommendation (Simulated Lab Defense)</span>
                </div>
                <p className="text-blue-900/85">{simulationResult.mitigation_recommendation}</p>
              </div>

              {/* Event Timeline */}
              {simulationResult.timeline && (
                <div className="space-y-1.5">
                  <span className="text-xs font-bold text-slate-700 flex items-center">
                    <Clock className="w-3.5 h-3.5 mr-1 text-blue-600" />
                    Test Execution Timeline
                  </span>
                  <div className="bg-slate-50 border border-slate-200 rounded-xl divide-y divide-slate-200/70 text-xs">
                    {simulationResult.timeline.map((t, i) => (
                      <div key={i} className="px-3 py-2 flex items-center justify-between gap-2">
                        <div>
                          <span className="font-bold text-slate-900 mr-2">[{t.stage}]</span>
                          <span className="text-slate-600">{t.message}</span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-400">
                          {new Date(t.timestamp).toLocaleTimeString()}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Guide Evaluation Modal */}
      {showGuideModal && guideSummary && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto p-6 shadow-2xl space-y-5">
            <div className="flex items-start justify-between pb-4 border-b border-slate-100">
              <div>
                <span className="text-xs font-semibold text-blue-600 uppercase">Academic Evaluation Summary</span>
                <h3 className="text-xl font-bold text-slate-900 mt-0.5">{guideSummary.project_title}</h3>
              </div>
              <button onClick={() => setShowGuideModal(false)} className="text-slate-400 hover:text-slate-700 text-lg p-1 cursor-pointer">✕</button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200">
                <span className="text-slate-500 font-semibold uppercase block">ML Model</span>
                <div className="text-slate-900 font-bold mt-1">{guideSummary.ai_engine_metadata.model_type}</div>
                <div className="text-blue-600 mt-0.5">{guideSummary.ai_engine_metadata.trained_on_dataset}</div>
              </div>
              <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200">
                <span className="text-slate-500 font-semibold uppercase block">Measured Accuracy &amp; Latency</span>
                <div className="text-emerald-600 font-bold mt-1">{guideSummary.ai_engine_metadata.benchmark_accuracy}</div>
                <div className="text-slate-700 mt-0.5">{guideSummary.ai_engine_metadata.detection_latency}</div>
              </div>
            </div>
            <table className="w-full text-left text-xs border border-slate-200 rounded-xl overflow-hidden">
              <thead className="bg-slate-50 text-slate-600 uppercase">
                <tr>
                  <th className="p-3 border-b border-slate-200">Capability</th>
                  <th className="p-3 border-b border-slate-200">Traditional Nmap / Snort</th>
                  <th className="p-3 border-b border-slate-200 text-blue-700">CyberShield AI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-slate-700">
                {guideSummary.detection_vs_traditional_comparison?.map((row, idx) => (
                  <tr key={idx}>
                    <td className="p-3 font-semibold text-slate-900">{row.capability}</td>
                    <td className="p-3 text-slate-500">{row.traditional_nmap_snort}</td>
                    <td className="p-3 text-emerald-700 font-semibold">{row.cybersoc_inbuilt_ai}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="flex justify-end">
              <button onClick={() => setShowGuideModal(false)} className="px-4 py-2 bg-slate-900 text-white font-semibold text-xs rounded-xl cursor-pointer">Close</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
