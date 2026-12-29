"""M5 规则引擎：裁决权归规则，模型只供料。"""

from .clause_engine import A_CLAUSES, ALL_CLAUSES, B_CLAUSES, C_CLAUSES, RULE_VERSION, ClauseEngine, EngineContext

__all__ = ["ClauseEngine", "EngineContext", "A_CLAUSES", "B_CLAUSES", "C_CLAUSES", "ALL_CLAUSES", "RULE_VERSION"]

