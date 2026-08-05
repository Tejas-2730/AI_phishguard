from fastapi import APIRouter, Depends

from src.api.dependencies import get_analysis_service, get_predictor
from src.api.schemas import (
    URLRequest,
    PredictionResponse,
    AnalysisResponse,
)
from src.models.inference.predictor import PhishGuardPredictor
from src.services.analysis_service import AnalysisService

router = APIRouter()


# -------------------------
# Simple Prediction API
# -------------------------
@router.post(
    "/predict",
    response_model=PredictionResponse
)
def predict_url(
    request: URLRequest,
    predictor: PhishGuardPredictor = Depends(get_predictor),
):

    result = predictor.predict(request.url)

    return PredictionResponse(**result)


# -------------------------
# Full Analysis API
# -------------------------
@router.post(
    "/analysis",
    response_model=AnalysisResponse
)
async def analyze_url(
    request: URLRequest,
    analysis_service: AnalysisService = Depends(get_analysis_service),
):

    return await analysis_service.analyze_url(request.url)
