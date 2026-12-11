/**
 * API service and WebSocket connection manager for SOC Dashboard
 */

const API_BASE = '/api';

export const fetchOverview = async () => {
  const res = await fetch(`${API_BASE}/overview`);
  if (!res.ok) throw new Error('Failed to fetch overview metrics');
  return res.json();
};

export const fetchMonitoringEvents = async (limit = 50, offset = 0, isMalicious = null, protocol = '') => {
  let url = `${API_BASE}/monitoring/events?limit=${limit}&offset=${offset}`;
  if (isMalicious !== null) url += `&is_malicious=${isMalicious}`;
  if (protocol) url += `&protocol=${protocol}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error('Failed to fetch monitoring events');
  return res.json();
};

export const fetchThreatAlerts = async (limit = 50, offset = 0, severity = '', status = '', detectionType = '') => {
  let url = `${API_BASE}/threats/alerts?limit=${limit}&offset=${offset}`;
  if (severity) url += `&severity=${severity}`;
  if (status) url += `&status=${status}`;
  if (detectionType) url += `&detection_type=${detectionType}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error('Failed to fetch threat alerts');
  return res.json();
};

export const updateAlertStatus = async (alertId, newStatus) => {
  const res = await fetch(`${API_BASE}/threats/alerts/${alertId}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ status: newStatus }),
  });
  if (!res.ok) throw new Error('Failed to update alert status');
  return res.json();
};

export const fetchModelMetrics = async () => {
  const res = await fetch(`${API_BASE}/model/metrics`);
  if (!res.ok) throw new Error('Failed to fetch model metrics');
  return res.json();
};

export const retrainModel = async (options = { use_authentic: true }) => {
  const res = await fetch(`${API_BASE}/model/retrain`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(options),
  });
  if (!res.ok) throw new Error('Failed to trigger model retraining');
  return res.json();
};

export const fetchDatasetStatus = async () => {
  const res = await fetch(`${API_BASE}/dataset/status`);
  if (!res.ok) throw new Error('Failed to fetch dataset status');
  return res.json();
};

export const processDataset = async (params = {}) => {
  const res = await fetch(`${API_BASE}/dataset/process`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  if (!res.ok) throw new Error('Failed to trigger dataset processing');
  return res.json();
};

export const fetchSystemStatus = async () => {
  const res = await fetch(`${API_BASE}/system/status`);
  if (!res.ok) throw new Error('Failed to fetch detailed system status');
  return res.json();
};

export const fetchBlockedIps = async () => {
  const res = await fetch(`${API_BASE}/defense/blocked-ips`);
  if (!res.ok) throw new Error('Failed to fetch blocked IPs');
  return res.json();
};

export const blockAttackerIp = async (data) => {
  const res = await fetch(`${API_BASE}/defense/block`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error('Failed to block IP');
  return res.json();
};

export const unblockAttackerIp = async (ip) => {
  const res = await fetch(`${API_BASE}/defense/unblock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ip }),
  });
  if (!res.ok) throw new Error('Failed to unblock IP');
  return res.json();
};

export const toggleAutoBlock = async (enabled) => {
  const res = await fetch(`${API_BASE}/defense/toggle-auto-block?enabled=${enabled}`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to toggle auto block');
  return res.json();
};

export const fetchDefenseStatus = async () => {
  const res = await fetch(`${API_BASE}/defense/status`);
  if (!res.ok) throw new Error('Failed to fetch defense status');
  return res.json();
};

export const triggerAiAutoResolveAll = async () => {
  const res = await fetch(`${API_BASE}/defense/ai-auto-resolve-all`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to trigger AI auto-resolve');
  return res.json();
};

export const toggleAiResolve = async (enabled) => {
  const res = await fetch(`${API_BASE}/defense/toggle-ai-resolve?enabled=${enabled}`, {
    method: 'POST',
  });
  if (!res.ok) throw new Error('Failed to toggle AI resolve');
  return res.json();
};

export const fetchIpIntel = async (ip) => {
  const res = await fetch(`${API_BASE}/intel/ip/${encodeURIComponent(ip)}`);
  if (!res.ok) throw new Error('Failed to fetch IP intelligence');
  return res.json();
};

export const fetchAlertExplanation = async (alertId) => {
  const res = await fetch(`${API_BASE}/ml/explain/${alertId}`);
  if (!res.ok) throw new Error('Failed to fetch AI decision explanation');
  return res.json();
};

export const getIncidentReportUrl = () => `${API_BASE}/reports/incident-summary`;
export const getAlertsCsvUrl = () => `${API_BASE}/threats/alerts/export/csv`;
export const getLogsDownloadUrl = () => `${API_BASE}/logs/download`;

export const fetchSecurityEvents = async (limit = 50) => {
  const res = await fetch(`${API_BASE}/security-events?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch security events');
  return res.json();
};

export const runHostDiscovery = async (targetSubnet, maxThreads = 20) => {
  const res = await fetch(`${API_BASE}/network-scan/host-discovery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_subnet: targetSubnet, max_threads: maxThreads }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Host discovery failed');
  }
  return res.json();
};

export const runPortScan = async (
  targetIp,
  portsOrOpts = null,
  maxThreadsArg = 15,
  confirmAuthorizedArg = false
) => {
  let ports = null;
  let portSpec = null;
  let maxThreads = maxThreadsArg;
  let confirmAuthorized = confirmAuthorizedArg;

  if (Array.isArray(portsOrOpts)) {
    ports = portsOrOpts;
  } else if (portsOrOpts && typeof portsOrOpts === 'object') {
    ports = portsOrOpts.ports || null;
    portSpec = portsOrOpts.portSpec || null;
    maxThreads = portsOrOpts.maxThreads ?? maxThreadsArg;
    confirmAuthorized = Boolean(portsOrOpts.confirmAuthorized);
  }

  const res = await fetch(`${API_BASE}/network-scan/port-scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_ip: targetIp,
      ports,
      port_spec: portSpec,
      max_threads: maxThreads,
      confirm_authorized: confirmAuthorized,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Port scan failed');
  }
  return res.json();
};

export const fetchIpAnalysis = async (ip) => {
  const res = await fetch(`${API_BASE}/intel/ip-analysis/${encodeURIComponent(ip)}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to analyze IP safety');
  }
  return res.json();
};

export const fetchSystemIpInfo = async () => {
  const res = await fetch(`${API_BASE}/scanner/system-ip`);
  if (!res.ok) throw new Error('Failed to detect host system IP addresses');
  return res.json();
};

export const reloadDataset = async () => {
  const res = await fetch(`${API_BASE}/dataset/reload`, { method: 'POST' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to reload dataset');
  }
  return res.json();
};

export const fetchScanHistory = async (limit = 30) => {
  const res = await fetch(`${API_BASE}/network-scan/history?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch scan history');
  return res.json();
};

export const fetchScanDetail = async (scanId) => {
  const res = await fetch(`${API_BASE}/network-scan/history/${scanId}`);
  if (!res.ok) throw new Error('Failed to fetch detailed scan report');
  return res.json();
};

export const fetchLabTargets = async () => {
  const res = await fetch(`${API_BASE}/network-scan/targets`);
  if (!res.ok) throw new Error('Failed to fetch approved lab targets');
  return res.json();
};

export const addLabTarget = async (payload) => {
  const res = await fetch(`${API_BASE}/network-scan/targets`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to add lab target');
  }
  return res.json();
};

export const toggleLabTarget = async (targetId) => {
  const res = await fetch(`${API_BASE}/network-scan/targets/${targetId}/toggle`, { method: 'PATCH' });
  if (!res.ok) throw new Error('Failed to toggle lab target');
  return res.json();
};

export const deleteLabTarget = async (targetId) => {
  const res = await fetch(`${API_BASE}/network-scan/targets/${targetId}`, { method: 'DELETE' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Failed to delete lab target');
  }
  return res.json();
};

export const fetchDiscoveredHosts = async (limit = 50) => {
  const res = await fetch(`${API_BASE}/network-scan/hosts?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch discovered hosts');
  return res.json();
};

export const fetchDefenseActionsHistory = async (limit = 50) => {
  const res = await fetch(`${API_BASE}/defense/actions-history?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch defense actions history');
  return res.json();
};

export const triggerEmergencyUnblockAll = async () => {
  const res = await fetch(`${API_BASE}/defense/emergency-unblock-all`, { method: 'POST' });
  if (!res.ok) throw new Error('Emergency unblock failed');
  return res.json();
};

export const runWebScan = async (targetUrl, checkExposures = true, testWaf = true) => {
  const res = await fetch(`${API_BASE}/scanner/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_url: targetUrl,
      check_exposures: checkExposures,
      test_waf: testWaf,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Web security audit failed');
  }
  return res.json();
};

export const recordWebScanAlert = async (data) => {
  const res = await fetch(`${API_BASE}/scanner/record-alert`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error('Failed to record web scan threat alert');
  return res.json();
};

export const testWebhook = async () => {
  const res = await fetch(`${API_BASE}/notifications/test`, { method: 'POST' });
  if (!res.ok) throw new Error('Failed to test webhook');
  return res.json();
};

export const configureWebhook = async (data) => {
  const res = await fetch(`${API_BASE}/notifications/config`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error('Failed to configure webhook');
  return res.json();
};

export const fetchSystemLogs = async (limit = 100, level = '') => {
  let url = `${API_BASE}/logs?limit=${limit}`;
  if (level) url += `&level=${level}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error('Failed to fetch system logs');
  return res.json();
};

export const ingestAuthLog = async (logLine, source = 'AUTH_LOG') => {
  const res = await fetch(`${API_BASE}/logs/ingest`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log_line: logLine, source }),
  });
  if (!res.ok) throw new Error('Failed to ingest auth log');
  return res.json();
};

export const fetchSettings = async () => {
  const res = await fetch(`${API_BASE}/settings`);
  if (!res.ok) throw new Error('Failed to fetch settings');
  return res.json();
};

export const updateSettings = async (settingsData) => {
  const res = await fetch(`${API_BASE}/settings`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(settingsData),
  });
  if (!res.ok) throw new Error('Failed to update settings');
  return res.json();
};

/**
 * Resilient Real-Time Event Subscription (WebSocket + Heartbeat + Deduplication + SSE Fallback)
 */
export const createWebSocketSubscription = (onMessage, onStatusChange) => {
  let ws = null;
  let sse = null;
  let isClosedByUser = false;
  let reconnectTimeout = null;
  let heartbeatInterval = null;
  let consecutiveWsFailures = 0;
  const seenEventIds = new Set();

  const dispatchDeduped = (parsed) => {
    if (parsed?.event_id) {
      if (seenEventIds.has(parsed.event_id)) return;
      seenEventIds.add(parsed.event_id);
      if (seenEventIds.size > 500) {
        const first = seenEventIds.values().next().value;
        seenEventIds.delete(first);
      }
    }
    if (onMessage) onMessage(parsed);
  };

  const stopHeartbeat = () => {
    if (heartbeatInterval) {
      clearInterval(heartbeatInterval);
      heartbeatInterval = null;
    }
  };

  const connectSSEFallback = () => {
    if (isClosedByUser) return;
    try {
      if (sse) sse.close();
      sse = new EventSource(`${API_BASE}/stream/sse`);
      sse.onopen = () => {
        if (onStatusChange) onStatusChange('SSE_CONNECTED');
      };
      sse.onmessage = (ev) => {
        try {
          dispatchDeduped(JSON.parse(ev.data));
        } catch (e) {
          console.error('SSE parse error', e);
        }
      };
      sse.onerror = () => {
        if (onStatusChange) onStatusChange('RECONNECTING');
        sse.close();
        if (!isClosedByUser) {
          reconnectTimeout = setTimeout(connectWS, 3500);
        }
      };
    } catch {
      if (!isClosedByUser) {
        reconnectTimeout = setTimeout(connectWS, 3500);
      }
    }
  };

  const connectWS = () => {
    if (isClosedByUser) return;
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/ws/soc`;

    try {
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        consecutiveWsFailures = 0;
        if (onStatusChange) onStatusChange('CONNECTED');
        stopHeartbeat();
        heartbeatInterval = setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'PING', ts: Date.now() }));
          }
        }, 10000);
      };

      ws.onmessage = (event) => {
        try {
          dispatchDeduped(JSON.parse(event.data));
        } catch (e) {
          console.error('Failed to parse WebSocket message', e);
        }
      };

      ws.onclose = () => {
        stopHeartbeat();
        consecutiveWsFailures += 1;
        if (isClosedByUser) return;
        if (consecutiveWsFailures >= 2 && typeof EventSource !== 'undefined') {
          if (onStatusChange) onStatusChange('SSE_FALLBACK');
          connectSSEFallback();
        } else {
          if (onStatusChange) onStatusChange('DISCONNECTED');
          reconnectTimeout = setTimeout(connectWS, 2000);
        }
      };

      ws.onerror = () => {
        if (onStatusChange) onStatusChange('ERROR');
        if (ws && ws.readyState !== WebSocket.CLOSED) ws.close();
      };
    } catch {
      if (onStatusChange) onStatusChange('ERROR');
      if (!isClosedByUser) {
        reconnectTimeout = setTimeout(connectWS, 2500);
      }
    }
  };

  connectWS();

  return () => {
    isClosedByUser = true;
    stopHeartbeat();
    if (reconnectTimeout) clearTimeout(reconnectTimeout);
    if (ws) ws.close();
    if (sse) sse.close();
  };
};

/**
 * Academic Attack Simulator & Persistent Security Test Reports Endpoints
 */
export const fetchAttackScenarios = async () => {
  const res = await fetch(`${API_BASE}/simulator/scenarios`);
  if (!res.ok) throw new Error('Failed to fetch attack scenarios');
  return res.json();
};

export const launchAttackSimulation = async (scenarioData) => {
  const res = await fetch(`${API_BASE}/simulator/launch-attack`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(scenarioData),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: 'Failed to launch attack simulation' }));
    throw new Error(err.detail || 'Failed to launch attack simulation');
  }
  return res.json();
};

export const fetchGuideEvaluationSummary = async () => {
  const res = await fetch(`${API_BASE}/simulator/guide-summary`);
  if (!res.ok) throw new Error('Failed to fetch guide evaluation summary');
  return res.json();
};

export const fetchTestReports = async ({ finalResult = '', category = '', search = '', limit = 50 } = {}) => {
  const params = new URLSearchParams();
  params.set('limit', String(limit));
  if (finalResult && finalResult !== 'ALL') params.set('final_result', finalResult);
  if (category && category !== 'ALL') params.set('category', category);
  if (search && search.trim()) params.set('search', search.trim());

  const res = await fetch(`${API_BASE}/test-reports?${params.toString()}`);
  if (!res.ok) throw new Error('Failed to fetch security test reports');
  return res.json();
};

export const fetchTestReportDetail = async (testId) => {
  const res = await fetch(`${API_BASE}/test-reports/${encodeURIComponent(testId)}`);
  if (!res.ok) throw new Error('Failed to fetch test report detail');
  return res.json();
};

export const getTestReportsCsvUrl = () => `${API_BASE}/test-reports/export/csv`;
export const getTestReportsHtmlUrl = (testId = '') =>
  testId ? `${API_BASE}/test-reports/export/html?test_id=${encodeURIComponent(testId)}` : `${API_BASE}/test-reports/export/html`;

/**
 * AI Auto-Solve Resolution Reports, Cross-Platform Port Hardening & Desktop Notifications
 */
export const resolveSingleThreatWithAi = async (alertId) => {
  const res = await fetch(`${API_BASE}/defense/resolve/${alertId}`, { method: 'POST' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'AI threat resolution failed');
  }
  return res.json();
};

export const hardenPortExposure = async ({ targetIp, openPorts = null, applyOsRules = true }) => {
  const res = await fetch(`${API_BASE}/defense/resolve-port-exposure`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_ip: targetIp,
      open_ports: openPorts,
      apply_os_rules: applyOsRules,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Port hardening failed');
  }
  return res.json();
};

export const triggerTestDesktopNotification = async (payload = {}) => {
  const res = await fetch(`${API_BASE}/notifications/test-desktop`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error('Failed to trigger desktop notification');
  return res.json();
};

export const fetchRecentNotifications = async (limit = 20) => {
  const res = await fetch(`${API_BASE}/notifications/recent?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch recent notifications');
  return res.json();
};

export const fetchResolutionReports = async (limit = 50) => {
  const res = await fetch(`${API_BASE}/resolution-reports?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch AI resolution reports');
  return res.json();
};

export const getResolutionReportsCsvUrl = () => `${API_BASE}/resolution-reports/export/csv`;
export const getResolutionReportsHtmlUrl = (reportId = '') =>
  reportId ? `${API_BASE}/resolution-reports/export/html?report_id=${encodeURIComponent(reportId)}` : `${API_BASE}/resolution-reports/export/html`;

/**
 * Universal Website IP, Ports, Threats, Attack History & AI Forecast Scanner
 */
export const analyzeWebsiteTarget = async ({
  targetUrl,
  portSpec = 'web_service',
  ports = null,
  checkExposures = false,
  testWaf = false,
  maxThreads = 20,
}) => {
  const res = await fetch(`${API_BASE}/website-scan/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_url: targetUrl,
      port_spec: portSpec,
      ports,
      check_exposures: checkExposures,
      test_waf: testWaf,
      max_threads: maxThreads,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Website security scan failed');
  }
  return res.json();
};

export const fetchWebsiteScanHistory = async (limit = 30) => {
  const res = await fetch(`${API_BASE}/website-scan/history?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to fetch website scan history');
  return res.json();
};

export const fetchWebsiteScanDetail = async (scanUid) => {
  const res = await fetch(`${API_BASE}/website-scan/history/${encodeURIComponent(scanUid)}`);
  if (!res.ok) throw new Error('Failed to fetch website scan detail');
  return res.json();
};

export const hardenWebsiteTarget = async ({ targetIpOrHost, openPorts = null, applyOsRules = true }) => {
  const res = await fetch(`${API_BASE}/website-scan/harden`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      target_ip_or_host: targetIpOrHost,
      open_ports: openPorts,
      apply_os_rules: applyOsRules,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Website hardening failed');
  }
  return res.json();
};

/**
 * AI Live Activity Explainer & SOC Help Chatbot
 */
export const fetchChatbotLiveBrief = async () => {
  const res = await fetch(`${API_BASE}/chat/live-brief`);
  if (!res.ok) throw new Error('Failed to load live activity brief');
  return res.json();
};

export const askSocChatbot = async ({ question, currentTab = null }) => {
  const res = await fetch(`${API_BASE}/chat/ask`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      question,
      current_tab: currentTab,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'AI assistant request failed');
  }
  return res.json();
};

/**
 * Extended Security Toolkit (Live Connections, Payload/FIM, Log Analyzer, ARP/DNS Audit)
 */
export const scanHostConnections = async (limit = 80) => {
  const res = await fetch(`${API_BASE}/tools/connections/scan?limit=${limit}`, { method: 'POST' });
  if (!res.ok) throw new Error('Failed scanning live host connections');
  return res.json();
};

export const quarantineConnectionIp = async ({ remoteIp, processName = 'Unknown Process' }) => {
  const res = await fetch(`${API_BASE}/tools/connections/quarantine`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ remote_ip: remoteIp, process_name: processName }),
  });
  if (!res.ok) throw new Error('Failed quarantining remote IP');
  return res.json();
};

export const scanPayloadText = async ({ content, filename = 'payload.txt', createAlert = false }) => {
  const res = await fetch(`${API_BASE}/tools/payload-scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, filename, create_alert: createAlert }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Payload scan failed');
  }
  return res.json();
};

export const runFimCheck = async (rebaseline = false) => {
  const res = await fetch(`${API_BASE}/tools/fim-check`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ rebaseline }),
  });
  if (!res.ok) throw new Error('File integrity check failed');
  return res.json();
};

export const analyzeSecurityLogs = async ({ logText = null, recordAlerts = false } = {}) => {
  const res = await fetch(`${API_BASE}/tools/log-analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log_text: logText, record_alerts: recordAlerts }),
  });
  if (!res.ok) throw new Error('Log analysis failed');
  return res.json();
};

export const runArpDnsAudit = async () => {
  const res = await fetch(`${API_BASE}/tools/arp-dns-audit`, { method: 'POST' });
  if (!res.ok) throw new Error('ARP / DNS audit failed');
  return res.json();
};

export const fetchToolkitHistory = async (limit = 30) => {
  const res = await fetch(`${API_BASE}/tools/history?limit=${limit}`);
  if (!res.ok) throw new Error('Failed to load toolkit scan history');
  return res.json();
};

export const auditWebsiteAuthDefense = async (targetUrl) => {
  const res = await fetch(`${API_BASE}/tools/auth-shield/website`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ target_url: targetUrl }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Website auth defense audit failed');
  }
  return res.json();
};

export const evaluatePasswordPolicy = async (candidate) => {
  const res = await fetch(`${API_BASE}/tools/auth-shield/password-policy`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ candidate }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Password policy check failed');
  }
  return res.json();
};





