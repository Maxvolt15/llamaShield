import json
import logging
from dataclasses import dataclass
from typing import List, Dict, Optional
import aiohttp


@dataclass
class ThreatAnalysis:
    url: str
    is_malicious: bool
    confidence: float
    threat_type: str
    indicators: List[str]


class CerebrasClient:
    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.cerebras.ai/v1",
        model: str = "llama-3.3-70b",
    ):
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.session: Optional[aiohttp.ClientSession] = None
        self.logger = logging.getLogger(__name__)

    async def __aenter__(self):
        self.session = aiohttp.ClientSession(
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            timeout=aiohttp.ClientTimeout(total=30),
        )
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self.session:
            await self.session.close()
            self.session = None

    async def analyze_urls_batch(self, urls: List[str]) -> List[ThreatAnalysis]:
        """Analyze a batch of URLs using Cerebras Chat Completions (fail-open on error)."""
        if not urls:
            return []
        if not self.api_key:
            self.logger.warning("CEREBRAS_API_KEY not configured; failing open.")
            return [ThreatAnalysis(u, False, 0.0, "api_unconfigured", []) for u in urls]
        if not self.session:
            raise RuntimeError("Client not initialized. Use async context manager.")

        prompt = self._create_batch_prompt(urls)

        try:
            async with self.session.post(
                f"{self.base_url}/chat/completions",
                json={
                    "model": self.model,
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are a URL security classifier. Return ONLY a JSON object "
                                'with key "results" containing an array of objects, one per input URL: '
                                '{"url": str, "is_malicious": bool, "confidence": float, '
                                '"threat_type": "phishing|malware|scam|safe", "indicators": [str]}.'
                            ),
                        },
                        {"role": "user", "content": prompt},
                    ],
                    "max_tokens": min(2048, 128 * len(urls) + 128),
                    "temperature": 0.0,
                },
            ) as response:
                if response.status == 200:
                    data = await response.json()
                    return self._parse_chat_response(urls, data)

                self.logger.error("Cerebras API error: HTTP %d", response.status)
                # Fail-open: never poison the blocklist during an API outage
                return [ThreatAnalysis(u, False, 0.0, "api_error", []) for u in urls]

        except Exception as e:
            self.logger.error("Cerebras API exception: %s", e)
            return [ThreatAnalysis(u, False, 0.0, "api_exception", []) for u in urls]

    def _create_batch_prompt(self, urls: List[str]) -> str:
        numbered = "\n".join(f"{i + 1}. {u}" for i, u in enumerate(urls))
        return (
            "Classify each of the following URLs for phishing, malware, or scam indicators.\n"
            "Return valid JSON only.\n\n"
            f"URLs:\n{numbered}"
        )

    def _parse_chat_response(self, urls: List[str], api_response: Dict) -> List[ThreatAnalysis]:
        by_url: Dict[str, ThreatAnalysis] = {}
        try:
            choices = api_response.get("choices", [])
            if choices:
                content = choices[0].get("message", {}).get("content", "").strip()
                start = content.find("{")
                end = content.rfind("}") + 1
                if start != -1 and end > start:
                    parsed = json.loads(content[start:end])
                    for item in parsed.get("results", []):
                        u = item.get("url")
                        if u:
                            by_url[u] = ThreatAnalysis(
                                url=u,
                                is_malicious=bool(item.get("is_malicious", False)),
                                confidence=float(item.get("confidence", 0.0)),
                                threat_type=str(item.get("threat_type", "unknown")),
                                indicators=list(item.get("indicators", [])),
                            )
        except Exception as e:
            self.logger.error("Failed to parse LLM JSON response: %s", e)

        return [
            by_url.get(u, ThreatAnalysis(u, False, 0.0, "parse_fallback", []))
            for u in urls
        ]


class LLMOrchestrator:
    def __init__(self, cerebras_api_key: str, confidence_threshold: float = 0.85):
        self.cerebras_client = CerebrasClient(cerebras_api_key)
        self.confidence_threshold = confidence_threshold
        self.logger = logging.getLogger(__name__)

    async def analyze_only(self, urls: List[str]) -> List[ThreatAnalysis]:
        if not urls:
            return []
        async with self.cerebras_client as client:
            return await client.analyze_urls_batch(urls)

    async def analyze_and_update_filters(self, urls: List[str], filter_engine) -> List[ThreatAnalysis]:
        """Analyze URLs with L4 LLM and insert high-confidence threats into L2/L1."""
        analyses = await self.analyze_only(urls)
        threats_to_block = [
            a.url for a in analyses
            if a.is_malicious and a.confidence >= self.confidence_threshold
        ]
        if threats_to_block:
            filter_engine.insert_batch(threats_to_block)
            self.logger.info("Queued %d high-confidence threats for filter update", len(threats_to_block))
        return analyses
