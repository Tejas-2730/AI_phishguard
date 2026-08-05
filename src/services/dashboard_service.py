from __future__ import annotations

from datetime import datetime, timezone

from src.database.repositories.analysis_repository import AnalysisRepository


class DashboardService:
    def __init__(self, analysis_repository: AnalysisRepository) -> None:
        self.analysis_repository = analysis_repository

    def get_stats(self) -> dict:
        total_scans = self.analysis_repository.count_all()
        today = datetime.now(timezone.utc).replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )
        scans_today = self.analysis_repository.count_since(today)
        phishing_detected = self.analysis_repository.count_by_verdict("phishing")
        legitimate_detected = self.analysis_repository.count_by_verdict("legitimate")
        recent_scans = [
            {
                "analysis_id": analysis.id,
                "url": analysis.url,
                "final_verdict": analysis.final_verdict,
                "risk_score": analysis.risk_score,
                "submitted_at": analysis.submitted_at,
            }
            for analysis in self.analysis_repository.recent(limit=10)
        ]

        return {
            "total_scans": total_scans,
            "scans_today": scans_today,
            "phishing_detected": phishing_detected,
            "legitimate_detected": legitimate_detected,
            "detection_rate": round(phishing_detected / total_scans, 4) if total_scans else 0.0,
            "avg_risk_score": round(self.analysis_repository.average_risk_score(), 1),
            "recent_scans": recent_scans,
        }