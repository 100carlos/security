"""A tiny logistic regression, written from scratch.

No numpy or scikit-learn: the point is to show the maths and keep the tool
installable anywhere. Features are standardised (z-scores) and the model is
trained with full-batch gradient descent plus L2 regularisation.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field
from pathlib import Path

from .features import FEATURE_NAMES, feature_vector


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    ez = math.exp(z)
    return ez / (1.0 + ez)


@dataclass
class LogisticModel:
    weights: list[float] = field(default_factory=list)
    bias: float = 0.0
    means: list[float] = field(default_factory=list)
    stds: list[float] = field(default_factory=list)
    feature_names: list[str] = field(default_factory=lambda: list(FEATURE_NAMES))

    # ---- training -------------------------------------------------------
    @classmethod
    def train(
        cls,
        urls: list[str],
        labels: list[int],
        epochs: int = 800,
        lr: float = 0.3,
        l2: float = 0.01,
        seed: int = 7,
    ) -> "LogisticModel":
        if len(urls) != len(labels) or not urls:
            raise ValueError("need the same, non-zero number of urls and labels")
        X = [feature_vector(u) for u in urls]
        n, d = len(X), len(X[0])
        means = [sum(row[j] for row in X) / n for j in range(d)]
        stds = []
        for j in range(d):
            var = sum((row[j] - means[j]) ** 2 for row in X) / n
            stds.append(math.sqrt(var) or 1.0)
        Xs = [[(row[j] - means[j]) / stds[j] for j in range(d)] for row in X]

        rng = random.Random(seed)
        w = [rng.uniform(-0.01, 0.01) for _ in range(d)]
        b = 0.0
        for _ in range(epochs):
            gw = [0.0] * d
            gb = 0.0
            for xi, yi in zip(Xs, labels):
                err = _sigmoid(sum(wj * xj for wj, xj in zip(w, xi)) + b) - yi
                for j in range(d):
                    gw[j] += err * xi[j]
                gb += err
            for j in range(d):
                w[j] -= lr * (gw[j] / n + l2 * w[j])
            b -= lr * gb / n
        return cls(weights=w, bias=b, means=means, stds=stds)

    # ---- inference ------------------------------------------------------
    def _standardise(self, x: list[float]) -> list[float]:
        return [(v - m) / s for v, m, s in zip(x, self.means, self.stds)]

    def predict_proba(self, url: str) -> float:
        xs = self._standardise(feature_vector(url))
        return _sigmoid(sum(w * x for w, x in zip(self.weights, xs)) + self.bias)

    def predict(self, url: str, threshold: float = 0.5) -> int:
        return int(self.predict_proba(url) >= threshold)

    def top_contributions(self, url: str, k: int = 3) -> list[tuple[str, float]]:
        """Features that pushed this URL's score up the most."""
        xs = self._standardise(feature_vector(url))
        contrib = [(n, w * x) for n, w, x in zip(self.feature_names, self.weights, xs)]
        contrib = [c for c in contrib if c[1] > 0]
        return sorted(contrib, key=lambda c: c[1], reverse=True)[:k]

    # ---- persistence ----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "feature_names": self.feature_names,
            "weights": self.weights,
            "bias": self.bias,
            "means": self.means,
            "stds": self.stds,
        }

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n")

    @classmethod
    def load(cls, path: str | Path) -> "LogisticModel":
        data = json.loads(Path(path).read_text())
        if data["feature_names"] != FEATURE_NAMES:
            raise ValueError("model was trained on a different feature set; retrain it")
        return cls(**data)


def evaluate(predict, urls: list[str], labels: list[int]) -> dict[str, float]:
    """Accuracy / precision / recall / F1 for any url -> {0,1} callable."""
    tp = fp = tn = fn = 0
    for u, y in zip(urls, labels):
        yhat = predict(u)
        if yhat and y:
            tp += 1
        elif yhat and not y:
            fp += 1
        elif not yhat and y:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "accuracy": (tp + tn) / max(len(urls), 1),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }
