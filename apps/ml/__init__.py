"""AEGIS AI machine learning training and inference engine.

This app implements a *real* supervised training system for the cybersecurity
modalities AEGIS AI supports. It is deliberately separate from the detector and
risk-engine packages:

* ``features``   – deterministic feature extraction per modality.
* ``datasets``   – import, validation and statistics for uploaded datasets.
* ``training``   – real scikit-learn training with leak-free splits.
* ``registry``   – versioned, checksummed model artifacts and activation.
* ``inference``  – loads the *active* model and turns its output into evidence.
* ``services``   – orchestration used by the dashboard and management commands.

Nothing here fabricates metrics: every number displayed comes from an actual
evaluation run, and a model is only ever marked ACTIVE after real training has
completed and persisted an artifact.
"""
