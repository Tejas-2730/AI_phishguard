import pytest
from src.services.business_analysis.business_analysis import BusinessAnalysisService
from src.services.privacy_analysis.privacy_analysis import PrivacyAnalysisService
from src.services.shopping_analysis.shopping_analysis import ShoppingAnalysisService
from src.services.popularity.popularity import PopularitySignalsService
from src.services.category_detection.category_detection import CategoryDetectionService
from src.services.technology_detection.technology_detection import TechnologyDetectionService
from src.services.brand_detection.brand_detection import BrandImpersonationService

def test_business_analysis():
    html = "<html><body><h1>Welcome to My Store</h1><p>Contact us at support@mystore.com or 123-456-7890. Address: 123 Main St, New York. GSTIN: 22AAAAA0000A1Z5</p></body></html>"
    service = BusinessAnalysisService()
    res = service.analyze_business(html, {"registrar": "GoDaddy", "privacy_redacted": False})
    
    assert res["email"] == "support@mystore.com"
    assert res["phone_number"] == "123-456-7890"
    assert "123 Main St" in res["business_address"]
    assert "GSTIN" in res["vat_gst"]
    assert res["transparency_score"] > 50

def test_privacy_analysis():
    html = "<html><body><script src='https://www.google-analytics.com/analytics.js'></script><p>privacy-policy</p></body></html>"
    service = PrivacyAnalysisService()
    res = service.analyze_privacy(html)
    
    assert res["privacy_policy_exists"] is True
    assert res["trackers_count"] >= 1
    assert res["privacy_score"] > 50

def test_shopping_analysis():
    html = "<html><body><p>We accept Paypal and Visa payments. Refund policy and Return policy pages exist.</p></body></html>"
    service = ShoppingAnalysisService()
    res = service.analyze_shopping(html)
    
    assert res["refund_policy_exists"] is True
    assert res["payment_methods"]["paypal"] is True
    assert res["buying_recommendation"] == "Safe to Buy" or res["buying_recommendation"] == "Proceed Carefully"

def test_brand_detection():
    service = BrandImpersonationService()
    
    # typosquatting check
    impersonation_res = service.detect_impersonation("paypal-update-security.com")
    assert impersonation_res["impersonation_detected"] is True
    assert impersonation_res["target_brand"] == "Paypal"
    
    clean_res = service.detect_impersonation("legitstore.com")
    assert clean_res["impersonation_detected"] is False

def test_category_detection():
    service = CategoryDetectionService()
    cat = service.detect_category("mycryptobank.com", "<html><body>blockchain and loans</body></html>")
    assert isinstance(cat, dict), "CategoryDetection should return a dict with structured output"
    assert cat.get("primary_category") in ["Crypto / Blockchain", "Bank / Financial"]

def test_ai_summary():
    from src.services.ai_summary.ai_summary import AISummaryService
    service = AISummaryService()
    res = service.extract_summary("<html><title>Tech Store</title><body>Welcome to Tech Store. We sell hardware.</body></html>", "techstore.com")
    assert res["business_name"] == "Tech Store"
    assert "retailer" in res["ai_summary"].lower() or "platform" in res["ai_summary"].lower()

def test_buying_advisor():
    from src.services.buying_advisor.buying_advisor import BuyingAdvisorService
    service = BuyingAdvisorService()
    res = service.formulate_advice(90, 800, 90, 90, 90, True, True, True, {"credit_card": True})
    assert res["buying_recommendation"] == "Very Safe"
    assert len(res["positive_findings"]) >= 3

def test_fake_store():
    from src.services.fake_store.fake_store import FakeStoreDetectionService
    service = FakeStoreDetectionService()
    res = service.detect_fake_store("<html><body>Hurry up! countdown clock ends in hours left! Save 80% off!</body></html>")
    assert res["fake_store_probability"] > 40
    assert res["has_countdown_timers"] is True

def test_scam_patterns():
    from src.services.scam_patterns.scam_patterns import ScamPatternDetectionService
    service = ScamPatternDetectionService()
    res = service.detect_scam("<html><body>guaranteed profit with bitcoin doubler deposit blockchain wallet</body></html>", "doubler.com")
    assert res["detected_scam_type"] == "Crypto Scam"
    assert res["scam_confidence"] > 0.5

def test_content_analysis():
    from src.services.content_analysis.content_analysis import AIContentAnalysisService
    service = AIContentAnalysisService()
    res = service.analyze_content("<html><body>act fast limited time account locked suspended legal action satisfaction guaranteed</body></html>")
    assert res["content_trust_score"] < 70
    assert res["urgency_count"] >= 1

def test_contact_verification():
    from src.services.contact_verification.contact_verification import ContactVerificationService
    service = ContactVerificationService()
    res = service.verify_contacts("support@shop.com", "123-456-7890", "123 Shop St, NY", True)
    assert res["email_status"] == "Verified"
    assert "google" in res["google_maps_link"]

def test_trust_confidence():
    from src.services.trust_confidence.trust_confidence import TrustConfidenceService
    service = TrustConfidenceService()
    res = service.calculate_confidence(True, True, True, True, 3, 3)
    assert res["trust_confidence"] == "High"
    assert res["model_confidence"] == "High"

def test_question_answering():
    from src.services.question_answering.question_answering import AIQuestionAnsweringService
    service = AIQuestionAnsweringService()
    data = {
        "overall_trust": 88,
        "buying_recommendation": "Very Safe",
        "fake_store": {"fake_store_probability": 5},
        "scam_patterns": {"detected_scam_type": "None"},
        "understanding": {"business_name": "Secure Shop", "ai_summary": "Secure shop is a SaaS portal."},
        "business_profile": {"owner_hidden": False, "email": "help@secure.com"},
        "shopping_analysis": {"payment_methods": {"paypal": True, "credit_card": True}}
    }
    ans = service.answer_question("Should I buy here?", data)
    assert "yes" in ans.lower()
    assert "88" in ans
    
    ans_fake = service.answer_question("is this website fake?", data)
    assert "legitimate" in ans_fake.lower() or "scam" in ans_fake.lower()

