import sys
from pathlib import Path
import pytest
import asyncio
from unittest.mock import MagicMock

# Add project root to sys.path so we can import src and app
project_root = str(Path(__file__).resolve().parents[3])
if project_root not in sys.path:
    sys.path.insert(0, project_root)

backend_dir = str(Path(__file__).resolve().parents[3] / "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

from src.services.website_intelligence.website_analysis_service import WebsiteAnalysisService
from src.services.website_intelligence.ip_service import IPResult


@pytest.mark.asyncio
async def test_safe_run_ip_result_success():
    service = WebsiteAnalysisService()
    mock_ip_result = IPResult(ipv4=["1.2.3.4"], ipv6=[], reverse_dns="test.com", hostname="test.com")
    
    def mock_resolve(*args, **kwargs):
        return mock_ip_result

    res = await service._safe_run("IP", mock_resolve, "test.com")
    assert res == mock_ip_result
    assert not hasattr(res, "status")
    assert not hasattr(res, "message")


@pytest.mark.asyncio
async def test_safe_run_ip_result_failure():
    service = WebsiteAnalysisService()
    
    def mock_resolve_fail(*args, **kwargs):
        raise ValueError("DNS Resolution Failed")

    res = await service._safe_run("IP", mock_resolve_fail, "test.com")
    assert isinstance(res, IPResult)
    assert res.ipv4 == []
    assert res.ipv6 == []
    assert not hasattr(res, "status")
    assert not hasattr(res, "message")
