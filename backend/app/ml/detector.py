"""AI Detection Engine.

Loads the trained Random Forest model and preprocessor, evaluates completed network flows,
and generates real-time threat predictions with calibrated confidence scores, latency measurement,
and out-of-distribution anomaly detection.
"""

import logging
import time
from pathlib import Path
from typing import Dict, Any, Optional, List
import joblib
import numpy as np

from backend.app.config import settings
from backend.app.ml.schema import (
    LABEL_BENIGN,
    CLASS_NAMES,
)
from backend.app.ml.preprocessor import FlowPreprocessor

logger = logging.getLogger("AIDetector")


class AIDetectionEngine:
    """Real-time ML intrusion detection inference engine."""

    def __init__(
        self,
        model_path: Optional[str] = None,
        scaler_path: Optional[str] = None,
        alert_confidence_threshold: Optional[float] = None,
        margin_threshold: Optional[float] = None
    ):
        self.model_path = Path(model_path or settings.MODEL_PATH)
        self.scaler_path = Path(scaler_path or settings.SCALER_PATH)
        self.alert_confidence_threshold = alert_confidence_threshold or settings.ML_ALERT_CONFIDENCE_THRESHOLD
        self.margin_threshold = margin_threshold or settings.ML_PROBABILITY_MARGIN_THRESHOLD
        self.candidate_threshold = settings.ML_CANDIDATE_THRESHOLD

        self.model = None
        self.preprocessor: Optional[FlowPreprocessor] = None
        self.is_loaded: bool = False
        self.classes_: List[str] = list(CLASS_NAMES)
        self.recent_latencies_ms: List[float] = []

        self._load_artifacts()

    def _load_artifacts(self) -> bool:
        """Load model and preprocessor from disk."""
        try:
            if not self.model_path.exists() or not self.scaler_path.exists():
                logger.warning("ML artifacts not found. Engine will run in standby mode.")
                return False

            self.model = joblib.load(self.model_path)
            self.preprocessor = FlowPreprocessor.load(self.scaler_path)

            if hasattr(self.model, "classes_"):
                self.classes_ = [str(c) for c in self.model.classes_]

            self.is_loaded = True
            logger.info("AI Detection Engine successfully loaded Random Forest model and preprocessor.")
            return True
        except Exception as e:
            logger.error(f"Failed to load AI model artifacts: {e}")
            self.is_loaded = False
            return False

    def get_average_latency_ms(self) -> float:
        if not self.recent_latencies_ms:
            return 0.0
        return round(sum(self.recent_latencies_ms) / len(self.recent_latencies_ms), 2)

    def predict_flow(self, flow_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluate a single network flow against the trained Random Forest model.
        Enforces conservative confidence (>=0.80) and margin (>=0.25) thresholds to prevent false positives,
        and flags unseen feature outliers cleanly as 'Unknown Anomaly' requiring review.
        """
        t0 = time.perf_counter()

        if not self.is_loaded or self.model is None or self.preprocessor is None:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            return {
                "prediction": LABEL_BENIGN,
                "confidence": None,
                "is_malicious": False,
                "is_threat_alert": False,
                "is_candidate": False,
                "is_unknown_anomaly": False,
                "probability_margin": 0.0,
                "severity": "INFO",
                "probabilities": {},
                "inference_latency_ms": latency_ms,
                "status": "ENGINE_STANDBY"
            }

        try:
            X_scaled = self.preprocessor.transform(flow_dict)
            probs = self.model.predict_proba(X_scaled)[0]
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)

            self.recent_latencies_ms.append(latency_ms)
            if len(self.recent_latencies_ms) > 100:
                self.recent_latencies_ms.pop(0)

            pred_idx = int(np.argmax(probs))
            predicted_class = str(self.classes_[pred_idx])
            confidence = float(probs[pred_idx])

            benign_idx = self.classes_.index(LABEL_BENIGN) if LABEL_BENIGN in self.classes_ else -1
            p_benign = float(probs[benign_idx]) if benign_idx != -1 else 0.0
            malicious_prob = max(0.0, 1.0 - p_benign)

            if predicted_class != LABEL_BENIGN:
                probability_margin = max(0.0, confidence - p_benign)
            else:
                probability_margin = max(0.0, p_benign - (1.0 - p_benign))

            # Check for multi-dimensional out-of-distribution anomaly or ambiguous threat probability
            dst_port = int(flow_dict.get("dst_port", flow_dict.get("destination_port", 0)) or 0)
            src_port = int(flow_dict.get("src_port", 0) or 0)
            standard_web_or_discovery_port = (
                dst_port in {53, 80, 123, 443, 853, 1900, 3702, 5228, 5353, 5355}
                or src_port in {53, 80, 123, 443, 853, 1900, 3702, 5228, 5353, 5355}
            )

            abs_scaled = np.abs(X_scaled)
            max_abs_scaled = float(np.max(abs_scaled))
            extreme_feature_count = int(np.sum(abs_scaled >= 25.0))
            # Standard encrypted web/DNS ports (443, 80, 53, ...) often differ slightly in TLS/QUIC burst shape;
            # never mark routine port 443/80/53 model uncertainty as an Unknown Anomaly unless severely out-of-distribution.
            max_entropy_ambiguous = (
                not standard_web_or_discovery_port
                and predicted_class != LABEL_BENIGN
                and confidence < 0.58
                and malicious_prob >= 0.70
            )

            is_confirmed_threat = (
                predicted_class != LABEL_BENIGN and
                confidence >= self.alert_confidence_threshold and
                probability_margin >= self.margin_threshold
            )

            # Out-of-distribution (multiple extreme axes, not single RobustScaler TCP/QUIC burst)
            severe_ood = (
                (extreme_feature_count >= 6 and max_abs_scaled >= 120.0 and p_benign < 0.25)
                if standard_web_or_discovery_port
                else (extreme_feature_count >= 4 and max_abs_scaled >= 75.0 and p_benign < 0.50)
            )
            is_unknown_anomaly = (
                not is_confirmed_threat and
                (max_entropy_ambiguous or severe_ood)
            )

            is_candidate = (
                predicted_class != LABEL_BENIGN and
                not is_confirmed_threat and
                (confidence >= self.candidate_threshold or malicious_prob >= 0.50)
            )

            is_malicious = is_confirmed_threat

            if is_confirmed_threat:
                if confidence >= 0.92 and probability_margin >= 0.50:
                    severity = "CRITICAL"
                elif confidence >= 0.85 and probability_margin >= 0.35:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"
                status_label = "DETECTED"
                final_prediction = predicted_class
                final_confidence = round(confidence, 4)
            elif is_unknown_anomaly:
                severity = "MEDIUM"
                status_label = "SUSPICIOUS_ANOMALY_REVIEW"
                final_prediction = "Unknown Anomaly"
                final_confidence = None  # Never assign fabricated class confidence to unknown anomalies
            elif is_candidate:
                severity = "LOW"
                status_label = "SUSPICIOUS_CANDIDATE"
                final_prediction = predicted_class
                final_confidence = round(confidence, 4)
            else:
                severity = "INFO"
                status_label = "NORMAL"
                final_prediction = LABEL_BENIGN
                final_confidence = round(p_benign, 4) if benign_idx != -1 else round(confidence, 4)

            probabilities_dict = {
                cls_name: round(float(prob), 4)
                for cls_name, prob in zip(self.classes_, probs)
            }

            return {
                "prediction": final_prediction,
                "raw_top_class": predicted_class,
                "confidence": final_confidence,
                "raw_confidence": round(confidence, 4),
                "is_malicious": is_malicious,
                "is_threat_alert": is_confirmed_threat or is_unknown_anomaly,
                "is_candidate": is_candidate,
                "is_unknown_anomaly": is_unknown_anomaly,
                "probability_margin": round(probability_margin, 4),
                "malicious_probability": round(malicious_prob, 4),
                "severity": severity,
                "status": status_label,
                "probabilities": probabilities_dict,
                "inference_latency_ms": latency_ms,
                "feature_outlier_score": round(max_abs_scaled, 2),
                "detection_type": "ANOMALY_DETECTION" if is_unknown_anomaly else "MACHINE_LEARNING"
            }

        except Exception as e:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            logger.error(f"Error during flow inference: {e}")
            return {
                "prediction": "UNKNOWN",
                "confidence": None,
                "is_malicious": False,
                "is_threat_alert": False,
                "is_candidate": False,
                "is_unknown_anomaly": False,
                "probability_margin": 0.0,
                "severity": "LOW",
                "probabilities": {},
                "inference_latency_ms": latency_ms,
                "error": str(e),
                "status": "INFERENCE_ERROR"
            }
