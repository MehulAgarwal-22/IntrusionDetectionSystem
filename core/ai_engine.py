# core/ai_engine.py
"""
Robust AI Engine for IDS/IPS.

Guarantees:
- predict(features) -> (label, confidence) where label is int (1 normal, -1 anomaly)
- ai_threat_analysis(...) -> (threat_level:int, ai_detected:bool, reasons:list[str], should_block:bool)
"""

import os
import pickle
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from core.utils import calculate_behavior_score

DATA_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data"))
MODEL_PATH = os.path.join(DATA_DIR, "ids_anomaly_model.pkl")


class AIEngine:
    def __init__(self, contamination=0.05):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.model = IsolationForest(contamination=contamination, random_state=42)
        self.scaler = StandardScaler()
        self.training_data = []
        self.is_trained = False
        self.training_samples = 0
        self._load_model()

    # ---------------------------
    # model persistence
    # ---------------------------
    def _load_model(self):
        try:
            if os.path.exists(MODEL_PATH):
                with open(MODEL_PATH, "rb") as f:
                    data = pickle.load(f)
                if isinstance(data, dict) and "model" in data:
                    self.model = data["model"]
                    self.scaler = data.get("scaler", self.scaler)
                else:
                    self.model = data
                self.is_trained = True
                print("[AIEngine] Pre-trained model loaded.")
            else:
                print("[AIEngine] No saved model, starting fresh.")
        except Exception as e:
            print("[AIEngine] Failed to load model:", e)
            self.is_trained = False

    def save_model(self):
        try:
            with open(MODEL_PATH, "wb") as f:
                pickle.dump({"model": self.model, "scaler": self.scaler}, f)
            print("[AIEngine] Model saved.")
        except Exception as e:
            print("[AIEngine] Failed to save model:", e)

    # ---------------------------
    # training + sample buffering
    # ---------------------------
    def add_sample(self, features):
        try:
            arr = np.asarray(features, dtype=float).flatten()
            self.training_data.append(arr)
            if len(self.training_data) > 2000:
                self.training_data = self.training_data[-2000:]
        except Exception as e:
            print("[AIEngine] add_sample error:", e)

    def train(self):
        try:
            if len(self.training_data) < 50:
                print("[AIEngine] Not enough samples to train.")
                return False
            X = np.vstack(self.training_data)
            self.scaler.fit(X)
            Xs = self.scaler.transform(X)
            self.model.fit(Xs)
            self.training_samples = len(X)
            self.is_trained = True
            self.save_model()
            print(f"[AIEngine] Model trained on {len(X)} samples.")
            return True
        except Exception as e:
            print("[AIEngine] Train error:", e)
            return False

    # ---------------------------
    # prediction API (safe)
    # ---------------------------
    def predict(self, features):
        """
        Always returns a tuple: (label:int, confidence:float)
        label:  1 -> normal, -1 -> anomaly
        confidence: 0.0-1.0 (best-effort)
        """
        try:
            arr = np.asarray(features, dtype=float).reshape(1, -1)
        except Exception as e:
            print("[AIEngine] predict: feature conversion error:", e)
            return 1, 0.0

        if not self.is_trained:
            # not trained -> default normal with low confidence
            return 1, 0.0

        try:
            Xs = self.scaler.transform(arr)
            pred = self.model.predict(Xs)  # returns array of 1 or -1 for IsolationForest
            label = int(pred[0])
            # estimate confidence using decision_function (distance to boundary)
            if hasattr(self.model, "decision_function"):
                score = float(self.model.decision_function(Xs)[0])
                # map decision_function to 0..1 (rough)
                conf = 1 / (1 + np.exp(-score))  # sigmoid to map real->(0,1)
                conf = float(np.clip(conf, 0.0, 1.0))
            else:
                conf = 0.5
            return label, conf
        except Exception as e:
            print("[AIEngine] Predict error:", e)
            return 1, 0.0

    # ---------------------------
    # hybrid analysis
    # ---------------------------
    def analyze(self, pkt_info, features, tracking, behavior, scans,
                blacklist, whitelist, ips_enabled, auto_block):
        """
        Returns a 3-tuple: (threat_level:int, reasons:list[str], should_block:bool)
        threat_level range 0..100
        """
        try:
            src = pkt_info.get("src", "unknown")
            threat_level = 0
            reasons = []
            should_block = False

            # whitelist/blacklist checks
            if src in whitelist:
                return 0, ["Whitelisted IP"], False
            if src in blacklist:
                return 100, ["Blacklisted IP"], True

            # AI prediction
            try:
                label, conf = self.predict(features)
                if label == -1:
                    threat_level += 40
                    reasons.append(f"AI anomaly (conf={conf:.2f})")
            except Exception as e:
                print("[AIEngine] predict() raised:", e)

            # heuristics
            ct = tracking.get(src, {"count": 0})
            if ct.get("count", 0) > 50:
                threat_level += 20
                reasons.append("High connection frequency")

            if len(scans.get(src, set())) > 15:
                threat_level += 25
                reasons.append("Port scanning detected")
                should_block = True

            # behavior score
            try:
                score = calculate_behavior_score(tracking, behavior, src)
                if isinstance(score, (int, float)) and score > 0.7:
                    threat_level += 25
                    reasons.append(f"Behavior score {score:.2f}")
                    if score > 0.85:
                        should_block = True
            except Exception as e:
                print("[AIEngine] Behavior scoring error:", e)

            # auto-block condition
            if ips_enabled and auto_block and threat_level > 70:
                should_block = True

            return min(100, int(threat_level)), reasons, bool(should_block)

        except Exception as e:
            print("[AIEngine] analyze() fatal error:", e)
            return 0, [f"analyze exception: {e}"], False

    # ---------------------------
    # compatibility wrapper (safe)
    # ---------------------------
    def ai_threat_analysis(self, pkt_info, features, tracking, behavior, scans,
                           blacklist, whitelist, ips_enabled, auto_block, sensitivity=50):
        """
        Always returns a 4-tuple:
          (threat_level:int, ai_detected:bool, reasons:list[str], should_block:bool)
        """
        try:
            result = self.analyze(pkt_info, features, tracking, behavior, scans,
                                  blacklist, whitelist, ips_enabled, auto_block)

            # ensure analyze returned expected 3-tuple
            if not (isinstance(result, tuple) and len(result) == 3):
                print("[AIEngine] analyze() returned invalid result:", result)
                return 0, False, ["Invalid analysis output"], False

            threat_level, reasons, should_block = result
            ai_detected = bool(threat_level > 0)

            # sensitivity scaling (0-100)
            try:
                sensitivity = int(sensitivity)
                if 0 < sensitivity < 50:
                    threat_level = int(threat_level * (50 / sensitivity))
            except Exception:
                pass

            return min(100, int(threat_level)), ai_detected, reasons, bool(should_block)

        except Exception as e:
            print("[AIEngine] ai_threat_analysis() error:", e)
            return 0, False, [f"ai_threat_analysis error: {e}"], False
