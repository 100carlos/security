"""Combine the heuristic engine and the ML model into one verdict."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path

from .heuristics import heuristic_score
from .model import LogisticModel

DEFAULT_MODEL_PATH = Path(__file__).with_name("model.json")

PHISHING_THRESHOLD = 0.65
SUSPICIOUS_THRESHOLD = 0.35


@dataclass
class Verdict:
    url: str
    label: str  # "phishing" | "suspicious" | "benign"
    score: float  # 0.0 - 1.0
    heuristic_score: int
    model_probability: float | None
    reasons: list[str] = field(default_factory=list)
    model_top_features: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


class Detector:
    """Blend of heuristic score (0-100) and model probability (0-1).

    If no model is available it falls back to heuristics alone.
    """

    def __init__(self, model: LogisticModel | None = None, heuristic_weight: float = 0.5):
        if not 0.0 <= heuristic_weight <= 1.0:
            raise ValueError("heuristic_weight must be between 0 and 1")
        self.model = model
        self.heuristic_weight = heuristic_weight if model else 1.0

    @classmethod
    def default(cls) -> "Detector":
        model = LogisticModel.load(DEFAULT_MODEL_PATH) if DEFAULT_MODEL_PATH.exists() else None
        return cls(model=model)

    def scan(self, url: str) -> Verdict:
        h = heuristic_score(url)
        prob = self.model.predict_proba(url) if self.model else None
        score = self.heuristic_weight * h.score / 100
        if prob is not None:
            score += (1 - self.heuristic_weight) * prob
        if score >= PHISHING_THRESHOLD:
            label = "phishing"
        elif score >= SUSPICIOUS_THRESHOLD:
            label = "suspicious"
        else:
            label = "benign"
        top = []
        if self.model and label != "benign":
            top = [name for name, _ in self.model.top_contributions(url)]
        return Verdict(
            url=url,
            label=label,
            score=round(score, 3),
            heuristic_score=h.score,
            model_probability=None if prob is None else round(prob, 3),
            reasons=h.reasons,
            model_top_features=top,
        )

    def is_phishing(self, url: str) -> int:
        """Binary decision for evaluation: suspicious counts as a positive."""
        return int(self.scan(url).label != "benign")
