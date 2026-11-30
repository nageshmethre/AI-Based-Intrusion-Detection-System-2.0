import React, { useState, useEffect } from 'react';
import {
  Cpu,
  RotateCw,
  CheckCircle,
  ExternalLink,
  FolderOpen,
  Play
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell
} from 'recharts';
import {
  fetchModelMetrics,
  retrainModel,
  fetchDatasetStatus,
  processDataset
} from '../services/api';

export default function ModelPerformance() {
  const [metrics, setMetrics] = useState(null);
  const [datasetStatus, setDatasetStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [retraining, setRetraining] = useState(false);
  const [processingDs, setProcessingDs] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');
  const [useAuthentic, setUseAuthentic] = useState(true);

  const loadData = async () => {
    try {
      const [mRes, dRes] = await Promise.all([
        fetchModelMetrics().catch(() => null),
        fetchDatasetStatus().catch(() => null)
      ]);
      if (mRes) setMetrics(mRes);
      if (dRes) setDatasetStatus(dRes);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleRetrain = async () => {
    setRetraining(true);
    setStatusMsg(`Training Random Forest (${useAuthentic ? 'Authentic' : 'Augmented'})...`);
    try {
      await retrainModel({ use_authentic: useAuthentic });
      setTimeout(async () => {
        await loadData();
        setRetraining(false);
        setStatusMsg('Model training complete! Evaluation metrics updated.');
        setTimeout(() => setStatusMsg(''), 5000);
      }, 6000);
    } catch (e) {
      console.error(e);
      setStatusMsg('Failed to trigger retrain.');
      setRetraining(false);
    }
  };

  const handleProcessDataset = async () => {
    setProcessingDs(true);
    setStatusMsg('Chunk-based dataset compilation in progress...');
    try {
      await processDataset({ chunk_size: 50000, max_samples_per_class: 15000 });
      setTimeout(async () => {
        await loadData();
        setProcessingDs(false);
        setStatusMsg('Authentic dataset compiled successfully.');
        setTimeout(() => setStatusMsg(''), 5000);
      }, 7000);
    } catch (e) {
      console.error(e);
      setStatusMsg('Failed to process dataset.');
      setProcessingDs(false);
    }
  };

  if (loading && !metrics) {
    return (
      <div className="flex items-center justify-center h-64 text-slate-500">
        <Cpu className="w-5 h-5 animate-spin mr-2 text-blue-600" />
        <span>Loading AI Model metrics...</span>
      </div>
    );
  }

  const featureData = (metrics?.feature_importances || []).slice(0, 10).map((f) => ({
    name: f.feature,
    importance: parseFloat((f.importance * 100).toFixed(2)),
  }));

  const report = metrics?.classification_report || {};
  const classes = metrics?.classes || [];
  const cm = metrics?.confusion_matrix || [];
  const rawFiles = datasetStatus?.raw_files || [];

  return (
    <div className="space-y-5">
      {/* Header & Retrain Card */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs flex flex-wrap items-center justify-between gap-4">
        <div>
          <h3 className="text-base font-bold text-slate-900 flex items-center">
            <Cpu className="w-5 h-5 text-blue-600 mr-2" />
            AI Model Performance (Random Forest + CIC-IDS2017)
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Evaluation metrics, confusion matrix, and training dataset provenance
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center space-x-2 text-xs text-slate-700 cursor-pointer bg-slate-50 px-3 py-2 rounded-xl border border-slate-200">
            <input
              type="checkbox"
              checked={useAuthentic}
              onChange={(e) => setUseAuthentic(e.target.checked)}
              className="rounded accent-blue-600"
            />
            <span>Use Authentic UNB Dataset</span>
          </label>

          <button
            onClick={handleRetrain}
            disabled={retraining}
            className={`flex items-center space-x-2 px-4 py-2 bg-blue-600 hover:bg-blue-700 text-white rounded-xl text-xs font-semibold shadow-xs transition-all cursor-pointer ${
              retraining ? 'opacity-50 cursor-not-allowed' : ''
            }`}
          >
            <RotateCw className={`w-3.5 h-3.5 ${retraining ? 'animate-spin' : ''}`} />
            <span>{retraining ? 'Training...' : 'Retrain AI Model'}</span>
          </button>
        </div>
      </div>

      {statusMsg && (
        <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-xl text-emerald-700 text-xs font-semibold flex items-center space-x-2">
          <CheckCircle className="w-4 h-4 shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {/* 5 Evaluation KPIs */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs text-center">
          <p className="text-xs text-slate-500 font-medium">Accuracy</p>
          <h4 className="text-2xl font-bold text-emerald-600 mt-1">
            {((metrics?.accuracy || 0) * 100).toFixed(2)}%
          </h4>
        </div>
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs text-center">
          <p className="text-xs text-slate-500 font-medium">Precision</p>
          <h4 className="text-2xl font-bold text-blue-600 mt-1">
            {((metrics?.macro_precision || 0) * 100).toFixed(2)}%
          </h4>
        </div>
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs text-center">
          <p className="text-xs text-slate-500 font-medium">Recall</p>
          <h4 className="text-2xl font-bold text-indigo-600 mt-1">
            {((metrics?.macro_recall || 0) * 100).toFixed(2)}%
          </h4>
        </div>
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs text-center">
          <p className="text-xs text-slate-500 font-medium">F1-Score</p>
          <h4 className="text-2xl font-bold text-purple-600 mt-1">
            {((metrics?.macro_f1 || 0) * 100).toFixed(2)}%
          </h4>
        </div>
        <div className="bg-white border border-slate-200 rounded-2xl p-4 shadow-xs text-center col-span-2 sm:col-span-1">
          <p className="text-xs text-slate-500 font-medium">False Positive Rate</p>
          <h4 className="text-2xl font-bold text-amber-600 mt-1">
            {((metrics?.false_positive_rate || 0) * 100).toFixed(3)}%
          </h4>
        </div>
      </div>

      {/* Dataset Info */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-slate-100 pb-3">
          <div>
            <div className="flex items-center space-x-2">
              <span className="text-sm font-bold text-slate-900">Training Dataset Info</span>
              <span
                className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                  metrics?.is_authentic_unb
                    ? 'bg-emerald-50 text-emerald-700 border border-emerald-200'
                    : 'bg-amber-50 text-amber-700 border border-amber-200'
                }`}
              >
                {metrics?.is_authentic_unb ? 'Authentic UNB' : 'Augmented Schema'}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-0.5">
              {metrics?.dataset_source || 'Canadian Institute for Cybersecurity (UNB)'}
            </p>
          </div>

          <div className="flex items-center space-x-2">
            <a
              href="https://www.unb.ca/cic/datasets/ids-2017.html"
              target="_blank"
              rel="noreferrer"
              className="px-3 py-1.5 bg-slate-50 hover:bg-slate-100 text-blue-600 rounded-lg text-xs font-medium border border-slate-200 flex items-center space-x-1"
            >
              <span>UNB Dataset</span>
              <ExternalLink className="w-3 h-3 ml-1" />
            </a>
            <button
              onClick={handleProcessDataset}
              disabled={processingDs}
              className="px-3 py-1.5 bg-amber-50 hover:bg-amber-100 text-amber-700 rounded-lg text-xs font-semibold border border-amber-200 flex items-center space-x-1 cursor-pointer"
            >
              <Play className={`w-3 h-3 ${processingDs ? 'animate-spin' : ''}`} />
              <span>{processingDs ? 'Processing...' : `Compile CSVs (${rawFiles.length})`}</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
            <span className="text-slate-500 block">Dataset</span>
            <span className="font-bold text-slate-900">{metrics?.dataset}</span>
          </div>
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
            <span className="text-slate-500 block">Labeled Samples</span>
            <span className="font-bold text-blue-600">{metrics?.total_samples?.toLocaleString()}</span>
          </div>
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
            <span className="text-slate-500 block">Train / Test Split</span>
            <span className="font-bold text-slate-900">{metrics?.train_samples} / {metrics?.test_samples}</span>
          </div>
          <div className="p-3 bg-slate-50 rounded-xl border border-slate-200">
            <span className="text-slate-500 block">Raw CSV Files</span>
            <span className="font-bold text-slate-900 flex items-center">
              <FolderOpen className="w-3.5 h-3.5 mr-1 text-amber-500" />
              {rawFiles.length} found
            </span>
          </div>
        </div>
      </div>

      {/* Confusion Matrix & Class Report */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
          <h4 className="text-sm font-bold text-slate-900 mb-3">Confusion Matrix</h4>
          <div className="overflow-x-auto">
            <table className="w-full text-center text-xs">
              <thead>
                <tr className="border-b border-slate-200">
                  <th className="py-2 px-2 text-left text-slate-500">Actual \ Pred</th>
                  {classes.map((cls) => (
                    <th key={cls} className="py-2 px-2 text-blue-700 font-semibold">{cls}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {cm.map((row, i) => (
                  <tr key={classes[i] || i}>
                    <td className="py-2 px-2 text-left font-semibold text-slate-800">{classes[i]}</td>
                    {row.map((val, j) => {
                      const isDiag = i === j;
                      return (
                        <td
                          key={j}
                          className={`py-2 px-2 font-mono font-semibold ${
                            isDiag
                              ? val > 0 ? 'bg-emerald-50 text-emerald-700' : 'text-slate-400'
                              : val > 0 ? 'bg-rose-50 text-rose-600' : 'text-slate-300'
                          }`}
                        >
                          {val}
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
          <h4 className="text-sm font-bold text-slate-900 mb-3">Per-Class Classification Report</h4>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-50 text-slate-500 uppercase border-b border-slate-200">
                <tr>
                  <th className="py-2 px-3">Class</th>
                  <th className="py-2 px-3">Precision</th>
                  <th className="py-2 px-3">Recall</th>
                  <th className="py-2 px-3">F1-Score</th>
                  <th className="py-2 px-3">Support</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {classes.map((cls) => {
                  const stat = report[cls] || {};
                  return (
                    <tr key={cls} className="hover:bg-slate-50">
                      <td className="py-2 px-3 font-semibold text-slate-900">{cls}</td>
                      <td className="py-2 px-3 font-mono text-blue-600">{((stat.precision || 0) * 100).toFixed(1)}%</td>
                      <td className="py-2 px-3 font-mono text-indigo-600">{((stat.recall || 0) * 100).toFixed(1)}%</td>
                      <td className="py-2 px-3 font-mono font-semibold text-emerald-600">{((stat['f1-score'] || 0) * 100).toFixed(1)}%</td>
                      <td className="py-2 px-3 font-mono text-slate-500">{stat.support || 0}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Feature Importance Chart */}
      <div className="bg-white border border-slate-200 rounded-2xl p-5 shadow-xs">
        <h4 className="text-sm font-bold text-slate-900 mb-1">Top Important Flow Features</h4>
        <p className="text-xs text-slate-500 mb-4">Traffic characteristics the Random Forest model relies on most</p>
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={featureData} layout="vertical" margin={{ left: 110 }}>
              <XAxis type="number" stroke="#94a3b8" fontSize={11} domain={[0, 'auto']} />
              <YAxis type="category" dataKey="name" stroke="#475569" fontSize={11} width={140} />
              <Tooltip
                contentStyle={{ backgroundColor: '#fff', borderColor: '#e2e8f0', borderRadius: '10px', color: '#0f172a', fontSize: '12px' }}
                formatter={(val) => [`${val}%`, 'Weight']}
              />
              <Bar dataKey="importance" radius={[0, 4, 4, 0]}>
                {featureData.map((_, index) => (
                  <Cell key={`bar-${index}`} fill={index === 0 ? '#2563eb' : '#60a5fa'} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
