"""phishdetect: explainable phishing URL detection.

Combines transparent heuristic rules with a small, dependency-free
logistic regression model trained on lexical URL features.
"""

from .features import extract_features, parse_url, FEATURE_NAMES
from .heuristics import heuristic_score
from .model import LogisticModel
from .detector import Detector, Verdict

__all__ = [
    "extract_features",
    "parse_url",
    "FEATURE_NAMES",
    "heuristic_score",
    "LogisticModel",
    "Detector",
    "Verdict",
]

__version__ = "0.1.0"
