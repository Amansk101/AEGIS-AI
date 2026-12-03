"""AEGIS AI central risk engine.

Every scanner module produces *evidence*; this package converts that evidence
into a deterministic, explainable risk assessment.

The package deliberately contains no persistence code and no external API
calls so that scoring stays testable and reproducible.
"""

default_app_config = "apps.risk_engine.apps.RiskEngineConfig"
