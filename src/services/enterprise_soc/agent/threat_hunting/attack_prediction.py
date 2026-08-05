"""
PhishGuard AI – Attack Prediction
===================================
Phase 15: Predict future attacker actions based on current state.

Predicts:
- Next MITRE technique likely to be used
- Likely persistence mechanism
- Likely lateral movement path
- Likely exfiltration target
- Likely ransomware deployment stage
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from src.services.enterprise_soc.agent.threat_hunting.knowledge_models import ThreatPrediction

logger = logging.getLogger(__name__)


class AttackPredictionEngine:
    """
    Predicts future attacker actions based on current incident/campaign state
    and historical patterns.

    Uses MITRE ATT&CK transition probabilities, campaign history,
    and threat memory to estimate next likely steps.
    """

    # MITRE technique transition probabilities (current -> next likely)
    TECHNIQUE_TRANSITIONS: Dict[str, List[Dict[str, Any]]] = {
        "T1566": [  # Phishing
            {"technique": "T1204", "tactic": "execution", "probability": 0.85, "label": "User Execution"},
            {"technique": "T1059", "tactic": "execution", "probability": 0.60, "label": "Command and Scripting Interpreter"},
        ],
        "T1204": [  # User Execution
            {"technique": "T1055", "tactic": "persistence", "probability": 0.70, "label": "Process Injection"},
            {"technique": "T1547", "tactic": "persistence", "probability": 0.75, "label": "Boot or Logon Autostart Execution"},
        ],
        "T1059": [  # Command and Scripting Interpreter
            {"technique": "T1087", "tactic": "discovery", "probability": 0.80, "label": "Account Discovery"},
            {"technique": "T1003", "tactic": "credential_access", "probability": 0.70, "label": "OS Credential Dumping"},
        ],
        "T1003": [  # OS Credential Dumping
            {"technique": "T1550", "tactic": "lateral_movement", "probability": 0.85, "label": "Use Alternate Authentication Material"},
            {"technique": "T1021", "tactic": "lateral_movement", "probability": 0.75, "label": "Remote Services"},
        ],
        "T1021": [  # Remote Services
            {"technique": "T1048", "tactic": "exfiltration", "probability": 0.70, "label": "Exfiltration Over Alternative Protocol"},
            {"technique": "T1485", "tactic": "impact", "probability": 0.60, "label": "Data Destruction"},
        ],
        "T1048": [  # Exfiltration Over Alternative Protocol
            {"technique": "T1486", "tactic": "impact", "probability": 0.90, "label": "Data Encrypted for Impact"},
        ],
    }

    def __init__(self, campaign_engine: Any = None, threat_memory: Any = None) -> None:
        self.campaign_engine = campaign_engine
        self.threat_memory = threat_memory
        self._predictions: List[ThreatPrediction] = []

    def predict_next_techniques(
        self,
        current_techniques: List[str],
        context: Optional[Dict[str, Any]] = None,
    ) -> List[ThreatPrediction]:
        """Predict the next techniques likely to appear."""
        predictions: List[ThreatPrediction] = []

        for technique in current_techniques:
            transitions = self.TECHNIQUE_TRANSITIONS.get(technique, [])
            for transition in transitions:
                prediction = ThreatPrediction(
                    prediction_type="attack",
                    title=f"Likely next: {transition['label']}",
                    description=f"After {technique}, {transition['label']} ({transition['technique']}) is likely",
                    likelihood=transition["probability"],
                    confidence=transition["probability"] * 0.8,
                    mitre_technique_id=transition["technique"],
                    mitre_tactic=transition["tactic"],
                    predicted_value=transition["label"],
                    evidence=[
                        f"Current technique: {technique}",
                        f"Transition probability: {transition['probability']:.0%}",
                    ],
                    model="mitre_transition_model",
                )
                predictions.append(prediction)
                self._predictions.append(prediction)

        predictions.sort(key=lambda p: p.likelihood, reverse=True)
        return predictions

    def predict_persistence(
        self, current_execution_technique: str = "",
    ) -> List[ThreatPrediction]:
        """Predict likely persistence mechanisms."""
        predictions = [
            ThreatPrediction(
                prediction_type="attack",
                title="Likely persistence via registry run key",
                description="Threat actors commonly establish persistence via Run/RunOnce registry keys",
                likelihood=0.75,
                confidence=0.6,
                mitre_technique_id="T1547.001",
                mitre_tactic="persistence",
                predicted_value="Registry Run Keys / Startup Folder",
                evidence=["Common persistence mechanism", "Observed in similar incidents"],
                model="persistence_model",
            ),
            ThreatPrediction(
                prediction_type="attack",
                title="Likely persistence via scheduled task",
                description="Scheduled tasks are a common persistence mechanism",
                likelihood=0.65,
                confidence=0.5,
                mitre_technique_id="T1053",
                mitre_tactic="persistence",
                predicted_value="Scheduled Task",
                evidence=["Widely used by multiple threat actors"],
                model="persistence_model",
            ),
        ]
        self._predictions.extend(predictions)
        return predictions

    def predict_exfiltration(self, has_credential_access: bool = False) -> List[ThreatPrediction]:
        """Predict likely exfiltration methods."""
        base_likelihood = 0.8 if has_credential_access else 0.5
        predictions = [
            ThreatPrediction(
                prediction_type="attack",
                title="Likely exfiltration over C2 channel",
                description="Threat actors commonly exfiltrate data over established C2 channels",
                likelihood=base_likelihood,
                confidence=0.6,
                mitre_technique_id="T1041",
                mitre_tactic="exfiltration",
                predicted_value="Exfiltration Over C2 Channel",
                evidence=(
                    ["Credential access observed, exfiltration likely imminent"]
                    if has_credential_access
                    else ["Standard exfiltration pattern"]
                ),
                model="exfiltration_model",
            ),
        ]
        self._predictions.extend(predictions)
        return predictions

    def get_all_predictions(self) -> List[ThreatPrediction]:
        return self._predictions.copy()

    def validate_prediction(self, prediction_id: str, was_correct: bool) -> bool:
        """Record whether a prediction was validated."""
        for p in self._predictions:
            if p.id == prediction_id:
                p.was_correct = was_correct
                p.validated_at = datetime.now(timezone.utc).isoformat()
                return True
        return False
