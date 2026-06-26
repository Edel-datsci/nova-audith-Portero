from __future__ import annotations

from collections.abc import Iterable


def clamp_confidence(value: object) -> float:
    if isinstance(value, int | float):
        return max(0.0, min(1.0, float(value)))
    return 0.0


def calibrate_confidence(confidence: float, *, temperature: float = 1.0) -> float:
    if temperature <= 0:
        raise ValueError("temperature must be > 0")
    clamped = clamp_confidence(confidence)
    if clamped in {0.0, 1.0}:
        return clamped
    odds = clamped / (1.0 - clamped)
    scaled = odds ** (1.0 / temperature)
    return scaled / (1.0 + scaled)


def expected_calibration_error(
    predictions: Iterable[tuple[float, bool]],
    *,
    bins: int = 10,
) -> float:
    if bins < 1:
        raise ValueError("bins must be >= 1")
    buckets: list[list[tuple[float, bool]]] = [[] for _ in range(bins)]
    for raw_confidence, correct in predictions:
        confidence = clamp_confidence(raw_confidence)
        index = min(bins - 1, int(confidence * bins))
        buckets[index].append((confidence, correct))
    total = sum(len(bucket) for bucket in buckets)
    if total == 0:
        return 0.0
    ece = 0.0
    for bucket in buckets:
        if not bucket:
            continue
        accuracy = sum(1 for _confidence, correct in bucket if correct) / len(bucket)
        average_confidence = sum(confidence for confidence, _correct in bucket) / len(bucket)
        ece += (len(bucket) / total) * abs(accuracy - average_confidence)
    return round(ece, 6)
