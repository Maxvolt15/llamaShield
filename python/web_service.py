import os
import sys
import logging
from typing import List, Dict
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

sys.path.append(os.path.dirname(__file__))

try:
    import llamashield_py as llamashield_engine
except ImportError as e:
    print(f"Failed to import C++ engine (llamashield_py): {e}")
    sys.exit(1)

from llm_orchestrator import LLMOrchestrator, ThreatAnalysis

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="LlamaShield API", version="2.0.0")


class URLRequest(BaseModel):
    urls: List[str]
    use_ai_analysis: bool = False


class URLResponse(BaseModel):
    url: str
    is_blocked: bool
    reason: str
    confidence: float = 0.0


class AnalysisRequest(BaseModel):
    urls: List[str]
    update_filters: bool = False


class AnalysisResponse(BaseModel):
    analyses: List[Dict]


class LlamaShieldService:
    def __init__(self, cerebras_api_key: str):
        self.numa_filter = llamashield_engine.NUMAOptimizedFilter()
        self.numa_filter.initialize(1000000)
        self.llm_orchestrator = LLMOrchestrator(cerebras_api_key)
        logger.info("LlamaShield service initialized (NUMA nodes=%d)", self.numa_filter.num_nodes())

    def check_urls(self, urls: List[str]) -> List[URLResponse]:
        """Check URLs against all filter layers (L0 -> L1 -> L2 -> L3)."""
        layers = self.numa_filter.check_urls_batch(urls)
        results = []
        for url, layer in zip(urls, layers):
            is_blocked = layer not in ("ALLOWED", "L0_Allowlist")
            results.append(URLResponse(
                url=url,
                is_blocked=is_blocked,
                reason=layer,
                confidence=1.0 if is_blocked else 0.0,
            ))
        return results

    async def analyze_urls_with_ai(self, urls: List[str], update_filters: bool = True) -> List[ThreatAnalysis]:
        """Analyze unknown URLs with L4 AI and optionally update L2/L1 filters."""
        if update_filters:
            return await self.llm_orchestrator.analyze_and_update_filters(urls, self.numa_filter)
        return await self.llm_orchestrator.analyze_only(urls)


# Load API key strictly from environment (never hardcode secrets in source)
service = LlamaShieldService(os.getenv("CEREBRAS_API_KEY", ""))


@app.get("/")
async def root():
    return {"message": "LlamaShield URL Filtering API", "status": "operational"}


@app.post("/check-urls", response_model=List[URLResponse])
async def check_urls(request: URLRequest):
    """Check URLs against the C++ multi-layer filter cascade."""
    try:
        results = service.check_urls(request.urls)

        if request.use_ai_analysis:
            uncertain_urls = [r.url for r in results if not r.is_blocked and r.reason != "L0_Allowlist"]
            if uncertain_urls:
                ai_analyses = await service.analyze_urls_with_ai(uncertain_urls, update_filters=True)
                by_url = {a.url: a for a in ai_analyses}
                for r in results:
                    analysis = by_url.get(r.url)
                    if analysis and analysis.is_malicious and analysis.confidence >= 0.85:
                        r.is_blocked = True
                        r.reason = f"L4_AI_{analysis.threat_type}"
                        r.confidence = analysis.confidence

        return results
    except Exception as e:
        logger.error("Error checking URLs: %s", e)
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/analyze-urls", response_model=AnalysisResponse)
async def analyze_urls(request: AnalysisRequest):
    """Analyze URLs with L4 AI (does not update filters unless update_filters=True)."""
    try:
        analyses = await service.analyze_urls_with_ai(
            request.urls, update_filters=request.update_filters
        )
        return AnalysisResponse(analyses=[a.__dict__ for a in analyses])
    except Exception as e:
        logger.error("Error analyzing URLs: %s", e)
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/stats")
async def get_stats():
    """Return structured multi-layer filter statistics."""
    s = service.numa_filter.get_stats()
    return {
        "numa_nodes": service.numa_filter.num_nodes(),
        "total_checks": s.total_checks,
        "l0_checks": s.l0_checks,
        "l0_hits": s.l0_hits,
        "l1_checks": s.l1_checks,
        "l1_hits": s.l1_hits,
        "l1_promotions": s.l1_promotions,
        "l2_checks": s.l2_checks,
        "l2_hits": s.l2_hits,
        "l2_count": s.l2_count,
        "l3_checks": s.l3_checks,
        "l3_hits": s.l3_hits,
        "memory_usage_bytes": s.memory_usage,
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
