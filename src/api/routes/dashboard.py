from fastapi import APIRouter, Depends

from src.api.dependencies import get_dashboard_service
from src.api.schemas import DashboardStatsResponse
from src.services.dashboard_service import DashboardService

router = APIRouter()


@router.get("/dashboard/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    dashboard_service: DashboardService = Depends(get_dashboard_service),
) -> DashboardStatsResponse:
    return DashboardStatsResponse(**dashboard_service.get_stats())