"""Persisted full-input model with an explicit train-selected feature subset."""

import numpy as np


class NativeSubsetScorer:
    def __init__(self, owner):
        self.owner = owner

    def predict(self, x, num_threads=1):
        return self.owner.predict_proba(x)[:, 1]


class FeatureSubsetModel:
    def __init__(self, estimator, indices):
        self.estimator = estimator
        self.indices = tuple(int(i) for i in indices)
        self.n_features_in_ = 14
        self.classes_ = np.array([0, 1])

    @property
    def booster_(self):
        return NativeSubsetScorer(self)

    def predict_proba(self, x):
        x = np.asarray(x)
        if x.ndim != 2 or x.shape[1] != 14:
            raise ValueError("Expected complete NF physical14 input")
        subset = np.ascontiguousarray(x[:, self.indices])
        if hasattr(self.estimator, "booster_"):
            s = self.estimator.booster_.predict(subset, num_threads=1)
            return np.column_stack((1 - s, s))
        return self.estimator.predict_proba(subset)

    def predict(self, x):
        return (self.predict_proba(x)[:, 1] > 0.5).astype(int)
