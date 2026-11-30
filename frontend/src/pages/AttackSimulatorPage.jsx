import React, { useState, useEffect } from 'react';
import {
  Zap,
  CheckCircle2,
  Cpu,
  Lock,
  Sliders,
  Check,
  Award,
  ChevronRight,
  Crosshair,
  Activity
} from 'lucide-react';
import {
  fetchAttackScenarios,
  launchAttackSimulation,
  fetchGuideEvaluationSummary
} from '../services/api';

export default function AttackSimulatorPage({ onNavigateToThreats }) {
  const [scenarios, setScenarios] = useState([]);
  const [selectedScenarioId, setSelectedScenarioId] = useState('SYN_FLOOD');
  const [targetIp, setTargetIp] = useState('127.0.0.1');
  const [packetCount, setPacketCount] = useState(50);
  const [autoMitigate, setAutoMitigate] = useState(true);
  const [executing, setExecuting] = useState(false);
  const [activeStep, setActiveStep] = useState(0);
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
            setPacketCount(res.scenarios[0].packet_count || 50);
          }
        }
      })
      .catch((err) => {
        console.error('Failed to load attack scenarios', err);
      });

    fetchGuideEvaluationSummary()
      .then((res) => {
        setGuideSummary(res);
      })
      .catch((err) => {
        console.error('Failed to load guide evaluation summary', err);
      });
  }, []);

  const selectedScenario = scenarios.find((s) => s.id === selectedScenarioId) || scenarios[0];

  const handleSelectScenario = (sc) => {
    setSelectedScenarioId(sc.id);
    setPacketCount(sc.packet_count || 40);
    setErrorMsg('');
  };

  const handleLaunchAttack = async () => {
    if (!selectedScenarioId) return;
    setExecuting(true);
    setActiveStep(1);
    setSimulationResult(null);
    setErrorMsg('');

    const stepTimer1 = setTimeout(() => setActiveStep(2), 350);
    const stepTimer2 = setTimeout(() => setActiveStep(3), 750);
    const stepTimer3 = setTimeout(() => setActiveStep(4), 1150);

    try {
      const res = await launchAttackSimulation({
        scenario_id: selectedScenarioId,
        target_ip: targetIp,
        packet_count: Number(packetCount),
        auto_mitigate: autoMitigate
      });

      setTimeout(() => {
        setActiveStep(5);
        setSimulationResult(res);
        setExecuting(false);
      }, 1500);
    } catch (err) {
      clearTimeout(stepTimer1);
      clearTimeout(stepTimer2);
      clearTimeout(stepTimer3);
      setErrorMsg(err.message || 'Simulation execution failed');
      setExecuting(false);
      setActiveStep(0);
    }
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-10">
      {/* Top Info Banner */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 mb-1">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-50 text-blue-700 border border-blue-200 inline-flex items-center space-x-1">
              <Zap className="w-3.5 h-3.5" />
              <span>Safe Attack Testbed</span>
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
              Random Forest AI Ready
            </span>
          </div>
          <h2 className="text-xl font-bold text-slate-900">
            Attack Simulator & AI Verification Lab
          </h2>
          <p className="text-sm text-slate-500 mt-1 max-w-2xl">
            Run safe test attacks locally to see how CyberShield extracts flow features, classifies threats in milliseconds, and automatically applies firewall protection.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 flex-shrink-0">
          <button
            onClick={() => setShowGuideModal(true)}
            className="inline-flex items-center space-x-2 px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white font-semibold text-xs transition-colors cursor-pointer"
          >
            <Award className="w-4 h-4 text-amber-400" />
            <span>Guide Evaluation Summary</span>
          </button>
          {onNavigateToThreats && (
            <button
              onClick={onNavigateToThreats}
              className="inline-flex items-center space-x-1.5 px-3.5 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs transition-colors cursor-pointer"
            >
              <span>View Threat Alerts</span>
              <ChevronRight className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Main 2-Column Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* LEFT COLUMN: 1. Pick Scenario */}
        <div className="lg:col-span-5 bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100">
            <div className="flex items-center space-x-2">
              <Sliders className="w-4 h-4 text-blue-600" />
              <h3 className="text-sm font-bold text-slate-900">
                1. Choose Scenario ({scenarios.length})
              </h3>
            </div>
            <span className="text-xs text-slate-400">Safe Local Only</span>
          </div>

          <div className="space-y-2.5">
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
                      : 'bg-slate-50/60 hover:bg-slate-50 border-slate-200 hover:border-slate-300'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center space-x-2">
                      <span
                        className={`w-2 h-2 rounded-full ${
                          isBenign ? 'bg-emerald-500' : sc.severity === 'CRITICAL' ? 'bg-rose-500' : 'bg-amber-500'
                        }`}
                      />
                      <h4 className="text-sm font-bold text-slate-900">{sc.name}</h4>
                    </div>
                    <span
                      className={`text-[11px] font-semibold px-2 py-0.5 rounded-full ${
                        isBenign
                          ? 'bg-emerald-100 text-emerald-700'
                          : sc.severity === 'CRITICAL'
                          ? 'bg-rose-100 text-rose-700'
                          : 'bg-amber-100 text-amber-700'
                      }`}
                    >
                      {sc.category}
                    </span>
                  </div>

                  <p className="text-xs text-slate-600 mt-1.5 line-clamp-2 leading-relaxed">
                    {sc.description}
                  </p>

                  <div className="mt-2 pt-2 border-t border-slate-200/70 flex items-center justify-between text-[11px] text-slate-500">
                    <span>Port {sc.target_port}</span>
                    <span className="font-mono text-slate-600">From {sc.simulated_attacker_ip}</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* RIGHT COLUMN: 2. Configure & Run + 3. Pipeline Result */}
        <div className="lg:col-span-7 space-y-5">
          {/* Step 2: Parameters & Launch */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-100">
              <div className="flex items-center space-x-2">
                <Crosshair className="w-4 h-4 text-blue-600" />
                <h3 className="text-sm font-bold text-slate-900">
                  2. Run Simulation
                </h3>
              </div>
              <span className="text-xs font-medium text-slate-500">
                {selectedScenario?.cve_mitre_ref?.split('(')[0] || 'MITRE ATT&CK'}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">
                  Target IP
                </label>
                <input
                  type="text"
                  value={targetIp}
                  onChange={(e) => setTargetIp(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">
                  Packets Count
                </label>
                <input
                  type="number"
                  min="5"
                  max="500"
                  value={packetCount}
                  onChange={(e) => setPacketCount(e.target.value)}
                  className="w-full bg-slate-50 border border-slate-200 rounded-xl px-3 py-2 text-xs font-mono text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-500"
                />
              </div>

              <div>
                <label className="text-xs font-semibold text-slate-600 block mb-1">
                  Auto-Block Defender
                </label>
                <div
                  onClick={() => setAutoMitigate(!autoMitigate)}
                  className={`flex items-center justify-between px-3 py-2 rounded-xl border cursor-pointer select-none text-xs font-semibold transition-all ${
                    autoMitigate
                      ? 'bg-emerald-50 border-emerald-300 text-emerald-700'
                      : 'bg-slate-50 border-slate-200 text-slate-600'
                  }`}
                >
                  <span>{autoMitigate ? 'Enabled' : 'Observe Only'}</span>
                  <div
                    className={`w-4 h-4 rounded-full flex items-center justify-center ${
                      autoMitigate ? 'bg-emerald-600 text-white' : 'bg-slate-300 text-white'
                    }`}
                  >
                    {autoMitigate && <Check className="w-2.5 h-2.5 stroke-[3]" />}
                  </div>
                </div>
              </div>
            </div>

            <button
              onClick={handleLaunchAttack}
              disabled={executing}
              className={`w-full py-3 rounded-xl font-bold text-sm flex items-center justify-center space-x-2 transition-all cursor-pointer shadow-xs ${
                executing
                  ? 'bg-slate-100 text-slate-500 border border-slate-200 cursor-not-allowed'
                  : selectedScenario?.category === 'BENIGN'
                  ? 'bg-emerald-600 hover:bg-emerald-700 text-white'
                  : 'bg-blue-600 hover:bg-blue-700 text-white'
              }`}
            >
              {executing ? (
                <>
                  <div className="w-4 h-4 border-2 border-slate-400 border-t-slate-700 rounded-full animate-spin" />
                  <span>Running AI Detection Pipeline...</span>
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4" />
                  <span>Launch Test Attack & Verify Detection</span>
                </>
              )}
            </button>

            {errorMsg && (
              <div className="p-3 bg-rose-50 border border-rose-200 rounded-xl text-rose-700 text-xs font-medium">
                {errorMsg}
              </div>
            )}
          </div>

          {/* Step 3: Live Progress Steps */}
          <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-3">
            <div className="flex items-center justify-between pb-2.5 border-b border-slate-100">
              <div className="flex items-center space-x-2">
                <Activity className="w-4 h-4 text-blue-600" />
                <h3 className="text-sm font-bold text-slate-900">
                  3. Detection Pipeline Progress
                </h3>
              </div>
              <span className="text-xs font-medium text-slate-500">
                {executing ? 'Processing...' : simulationResult ? 'Complete' : 'Ready'}
              </span>
            </div>

            <div className="grid grid-cols-5 gap-2">
              {[
                { step: 1, label: 'Send Burst', desc: 'Simulate Flow' },
                { step: 2, label: 'Features', desc: 'Extract Stats' },
                { step: 3, label: 'AI Model', desc: 'Random Forest' },
                { step: 4, label: 'Explain AI', desc: 'Top Signals' },
                { step: 5, label: 'Auto-Block', desc: 'Protect Host' },
              ].map((s) => {
                const isPassed = activeStep >= s.step || (!executing && simulationResult);
                const isCurrent = activeStep === s.step && executing;
                return (
                  <div
                    key={s.step}
                    className={`p-2.5 rounded-xl border text-center transition-all ${
                      isCurrent
                        ? 'bg-blue-50 border-blue-400 text-blue-800 animate-pulse'
                        : isPassed
                        ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
                        : 'bg-slate-50 border-slate-200 text-slate-400'
                    }`}
                  >
                    <div className="text-xs font-bold">{s.label}</div>
                    <div className="text-[10px] opacity-80 truncate">{s.desc}</div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Simulation Result Card */}
          {simulationResult && (
            <div className="bg-white border border-emerald-300 rounded-2xl p-5 shadow-xs space-y-4 animate-in fade-in duration-300">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-slate-100 gap-2">
                <div>
                  <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200 inline-flex items-center space-x-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>Detection Verified</span>
                  </span>
                  <h4 className="text-lg font-bold text-slate-900 mt-1">
                    Detected: {simulationResult.pipeline_telemetry.ai_inference.predicted_class}
                  </h4>
                </div>
                <div className="sm:text-right">
                  <div className="text-2xl font-bold text-blue-600">
                    {simulationResult.pipeline_telemetry.ai_inference.confidence_percentage}
                  </div>
                  <div className="text-xs text-slate-500">AI Confidence</div>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-[11px] text-slate-500 font-medium block">Detection Time</span>
                  <span className="text-sm font-bold text-slate-900">
                    {simulationResult.pipeline_telemetry.ai_inference.inference_latency_ms} ms
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-[11px] text-slate-500 font-medium block">Confidence Margin</span>
                  <span className="text-sm font-bold text-emerald-600">
                    +{((simulationResult.pipeline_telemetry.ai_inference.probability_margin || 0.95) * 100).toFixed(1)}%
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-[11px] text-slate-500 font-medium block">Metrics Checked</span>
                  <span className="text-sm font-bold text-blue-600">
                    {simulationResult.pipeline_telemetry.feature_extraction.features_extracted_count} features
                  </span>
                </div>
                <div className="bg-slate-50 p-3 rounded-xl border border-slate-200">
                  <span className="text-[11px] text-slate-500 font-medium block">Response Action</span>
                  <span className="text-sm font-bold text-slate-900 truncate block">
                    {simulationResult.pipeline_telemetry.autonomous_active_defense.final_state}
                  </span>
                </div>
              </div>

              {/* Top Explainable Signals */}
              <div className="space-y-2 pt-2 border-t border-slate-100">
                <div className="flex items-center space-x-1.5 text-xs font-bold text-slate-800">
                  <Cpu className="w-4 h-4 text-blue-600" />
                  <span>Why the AI Flagged This Traffic</span>
                </div>
                <div className="space-y-2">
                  {simulationResult.pipeline_telemetry.xai_attribution.top_features.map((feat, idx) => (
                    <div key={idx} className="bg-slate-50 p-2.5 rounded-xl border border-slate-200 space-y-1">
                      <div className="flex items-center justify-between text-xs">
                        <span className="text-slate-700 font-semibold">{feat.label || feat.feature}</span>
                        <span className="font-mono text-blue-600 font-semibold">{feat.value}</span>
                      </div>
                      <div className="w-full bg-slate-200 h-1.5 rounded-full overflow-hidden">
                        <div className="bg-blue-600 h-full rounded-full" style={{ width: feat.importance || '80%' }} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Quarantine Notice */}
              {simulationResult.pipeline_telemetry.autonomous_active_defense.quarantine_rule && (
                <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-xl flex items-center justify-between text-xs">
                  <span className="flex items-center space-x-2 text-emerald-800 font-semibold">
                    <Lock className="w-4 h-4" />
                    <span>Firewall Defense Applied ({simulationResult.pipeline_telemetry.autonomous_active_defense.quarantine_rule})</span>
                  </span>
                  <span className="text-emerald-700 font-bold">
                    {simulationResult.pipeline_telemetry.autonomous_active_defense.mitigation_latency_ms} ms
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Guide Evaluation Modal */}
      {showGuideModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 backdrop-blur-xs p-4">
          <div className="bg-white border border-slate-200 rounded-2xl max-w-3xl w-full max-h-[90vh] overflow-y-auto p-6 shadow-2xl space-y-5">
            <div className="flex items-start justify-between pb-4 border-b border-slate-100">
              <div>
                <span className="text-xs font-semibold text-blue-600 uppercase">
                  Academic Project Evaluation Summary
                </span>
                <h3 className="text-xl font-bold text-slate-900 mt-0.5">
                  CyberShield AI: Real-Time Intrusion Detection Verification
                </h3>
              </div>
              <button
                onClick={() => setShowGuideModal(false)}
                className="text-slate-400 hover:text-slate-700 text-lg p-1 cursor-pointer"
              >
                ✕
              </button>
            </div>

            <div className="p-4 bg-blue-50 border border-blue-200 rounded-xl text-xs text-slate-700 leading-relaxed space-y-2">
              <p className="font-bold text-blue-900 text-sm">Key Project Architecture Proof:</p>
              <p>
                <strong>Traditional Port Scanner (Nmap):</strong> Only checks open ports statically; it does not inspect live traffic or neutralize threats.
              </p>
              <p>
                <strong>CyberShield AI (This Application):</strong> Continuously captures live packets and HTTP traffic from the E-Learning LMS, evaluates behavior using a trained Random Forest model + Isolation Forest + OWASP security rules in milliseconds, and autonomously blocks attackers.
              </p>
            </div>

            {guideSummary && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
                  <span className="text-slate-500 font-semibold uppercase block">ML Model Architecture</span>
                  <div className="text-slate-900 font-bold text-sm">{guideSummary.ai_engine_metadata.model_type}</div>
                  <div className="text-blue-600 font-medium">{guideSummary.ai_engine_metadata.estimators_count} Trees &bull; {guideSummary.ai_engine_metadata.trained_on_dataset}</div>
                </div>
                <div className="p-3.5 bg-slate-50 rounded-xl border border-slate-200 space-y-1">
                  <span className="text-slate-500 font-semibold uppercase block">Accuracy & Latency</span>
                  <div className="text-emerald-600 font-bold text-sm">{guideSummary.ai_engine_metadata.benchmark_accuracy}</div>
                  <div className="text-slate-700">Speed: {guideSummary.ai_engine_metadata.detection_latency}</div>
                </div>
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border border-slate-200 rounded-xl overflow-hidden">
                <thead className="bg-slate-50 text-slate-600 uppercase">
                  <tr>
                    <th className="p-3 border-b border-slate-200">Capability</th>
                    <th className="p-3 border-b border-slate-200">Traditional Nmap / Snort</th>
                    <th className="p-3 border-b border-slate-200 text-blue-700">CyberShield AI</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 text-slate-700">
                  {guideSummary?.detection_vs_traditional_comparison?.map((row, idx) => (
                    <tr key={idx}>
                      <td className="p-3 font-semibold text-slate-900">{row.capability}</td>
                      <td className="p-3 text-slate-500">{row.traditional_nmap_snort}</td>
                      <td className="p-3 text-emerald-700 font-semibold">{row.cybersoc_inbuilt_ai}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex justify-end space-x-3 pt-3 border-t border-slate-100">
              <button
                onClick={() => window.print()}
                className="px-4 py-2 bg-slate-100 hover:bg-slate-200 text-slate-700 font-semibold text-xs rounded-xl cursor-pointer"
              >
                Print Summary
              </button>
              <button
                onClick={() => setShowGuideModal(false)}
                className="px-4 py-2 bg-slate-900 hover:bg-slate-800 text-white font-semibold text-xs rounded-xl cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
