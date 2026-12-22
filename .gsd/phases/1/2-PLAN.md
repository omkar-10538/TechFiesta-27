---
phase: 1
plan: 2
wave: 2
depends_on:
  - "1"
files_modified:
  - backend/app/schemas/__init__.py
  - backend/app/schemas/analysis.py
  - backend/app/schemas/errors.py
  - docs/API_AND_SCORING_CONTRACT.md
  - backend/app/services/__init__.py
  - backend/app/services/scoring.py
  - backend/tests/test_scoring_and_schemas.py
autonomous: true
gap_closure: false
---

# Plan 1.2: Core Schemas, Heuristic Scoring Engine, Critical Finding Preservation & REST Contract

## Objective
Define and implement ScamShield's shared Pydantic v2 data contracts, deeply immutable evidence/response/consent/health/error models, `0–100` heuristic risk scoring engine, critical-finding preservation and AI citation-grounding reconciliation, dual-gated external reputation consent model and 5-state status validator, normalized error envelope, and REST contract documentation—establishing one stateless, zero-retention foundation for all analyzers and the Gemini explainer.

## Context
Load before executing:
- `.gsd/SPEC.md`
- `.gsd/ROADMAP.md`
- `.gsd/REQUIREMENTS.md` (`REQ-01`, `REQ-02`, `REQ-03`, `NFR-01`, `NFR-02`, `NFR-04`, `NFR-05`, `CON-04`)
- `.gsd/RESEARCH.md`
- `.gsd/DECISIONS.md`
- `.gsd/STATE.md`
- `backend/app/core/config.py` (Plan 1.1)
- `backend/app/core/logging.py` & `backend/tests/test_config_and_logging.py` (Plan 1.1)

## Authoritative Contract Reference

### 1. Severity Weights & Heuristic Risk Thresholds
| Severity (`IndicatorSeverity`) | Weight | Monotonic Floor |
|---|---:|---:|
| `info` | 0 | 0 |
| `low` | 8 | 0 |
| `medium` | 20 | 25 |
| `high` | 45 | 50 |
| `critical` | 80 | 75 |

| Score Range (`0–100`) | Risk Level (`RiskLevel`) |
|---|---|
| `0–24` | `Low` |
| `25–49` | `Medium` |
| `50–74` | `High` |
| `75–100` | `Critical` |

### 2. Consent Semantics & `ExternalReputationStatus` Five-State Matrix
- **`consent_requested`**: Whether the user was explicitly presented with an external URL-reputation opt-in choice on this request (`False` when not presented; `True` when presented).
- **`consent_granted`**: Whether the user provided explicit affirmative consent (`external_reputation_consent=True`) to share the submitted URL with Google Web Risk.
- **Global invariants**:
  1. `consent_granted=True` requires `consent_requested=True`.
  2. `provider_called=True` requires `enabled_on_server=True`, `consent_requested=True`, AND `consent_granted=True`.
  3. Server disablement (`ENABLE_WEB_RISK=false`) always prevents external calls and forces `consent_requested=False` so it never implies the user declined consent.

| `status` (`ExternalReputationState`) | `enabled_on_server` | `consent_requested` | `consent_granted` | `provider_called` | Meaning |
|---|---|---|---|---|---|
| `not_applicable` | `True` or `False` | `False` | `False` | `False` | External URL reputation checking does not apply to this scan |
| `disabled_by_server` | `False` | `False` | `False` | `False` | Server `ENABLE_WEB_RISK` is disabled; no consent choice presented or call made |
| `consent_not_granted` | `True` | `True` or `False` | `False` | `False` | Server enabled, affirmative consent absent (`True` = presented and declined; `False` = not presented) |
| `completed` | `True` | `True` | `True` | `True` | Server enabled, affirmative consent granted, provider call completed |
| `unavailable` | `True` | `True` | `True` | `True` | Server enabled, affirmative consent granted, provider call attempted but could not complete |

## Tasks

<task type="auto">
  <name>Task 1: Implement deeply immutable Pydantic v2 schemas and author docs/API_AND_SCORING_CONTRACT.md</name>
  <files>
    backend/app/schemas/__init__.py
    backend/app/schemas/analysis.py
    backend/app/schemas/errors.py
    docs/API_AND_SCORING_CONTRACT.md
  </files>
  <depends_on>Plan 1.1 (`backend/.venv`, `backend/app/core/config.py`)</depends_on>
  <action>
    Execute the steps below in order:

    1. Create `backend/app/schemas/analysis.py`:
       - **Deep immutability (`FrozenMetadata`)**:
         - Implement `_freeze_value(value)` recursively converting `Mapping` -> `types.MappingProxyType` and `list`/`tuple`/`set`/`frozenset` -> `tuple`, with `_freeze_mapping(value)` enforcing top-level `Mapping` input; implement `_unfreeze_mapping(value)` recursively converting `MappingProxyType`/`Mapping` -> `dict` and `tuple` -> `list`.
         - Define `FrozenMetadata = Annotated[Mapping[str, Any], AfterValidator(_freeze_mapping), PlainSerializer(_unfreeze_mapping, return_type=dict[str, Any])]` (using `AfterValidator` because Pydantic's inner `Mapping` validator re-materializes `MappingProxyType` into a mutable `dict` if freezing runs before validation).
         - Set `default_factory=lambda: MappingProxyType({})` with `Field(default_factory=..., validate_default=True)` on `AnalysisResponse.extracted_artifacts`.
         - If Python 3.14.7 + Pydantic v2 / FastAPI verification reveals any `MappingProxyType` schema or serialization edge case, replace it with a custom read-only `Mapping` wrapper (`GetPydanticSchema` with `__setitem__` raising `TypeError`) and document that choice in `docs/API_AND_SCORING_CONTRACT.md`.
       - **Enums (`StrEnum`)**:
         - `IndicatorSeverity`: `info`, `low`, `medium`, `high`, `critical`
         - `RiskLevel`: `Low`, `Medium`, `High`, `Critical`
         - `ScanChannel`: `message`, `url`, `qr_upi`, `phone`, `investment`
         - `AnalysisMode`: `gemini_grounded`, `deterministic_fallback`
         - `ExternalReputationState`: `not_applicable`, `disabled_by_server`, `consent_not_granted`, `completed`, `unavailable`
       - **Frozen API-facing models** (every model in this group uses `model_config = ConfigDict(frozen=True, extra="forbid")` and `tuple` for all collections):
         - `Indicator`: `id: str`, `category: str`, `severity: IndicatorSeverity`, `title: str`, `evidence_snippet: str`, `rule_explanation: str`, `source: Literal["deterministic"] = "deterministic"`. `@field_validator("id", "category", "title", "rule_explanation")` strips whitespace and rejects empty/whitespace-only strings (`id` is a non-empty whitespace-trimmed identifier; do not claim regex slug validation).
         - `ScoreThresholds`: `low: Literal["0-24"] = "0-24"`, `medium: Literal["25-49"] = "25-49"`, `high: Literal["50-74"] = "50-74"`, `critical: Literal["75-100"] = "75-100"`.
         - `ScoreMetadata`: `score_type: Literal["heuristic_risk_score"] = "heuristic_risk_score"`, `is_fraud_probability: Literal[False] = False`, `thresholds: ScoreThresholds = ScoreThresholds()`, `disclaimer: str` (explicitly stating heuristic score, not probability of fraud).
         - `DeterministicAssessment`: `base_score: int = Field(ge=0, le=100)`, `risk_level: RiskLevel`, `indicators: tuple[Indicator, ...] = ()`, `has_critical_finding: bool`, `highest_severity: IndicatorSeverity | None`.
         - `AIContextualCue`: `observation: str`, `source: Literal["ai_contextual_unverified"] = "ai_contextual_unverified"`.
         - `ExplanationPayload`: `summary_plain_language: str`, `cited_indicator_ids: tuple[str, ...] = ()`, `ai_contextual_cues: tuple[AIContextualCue, ...] = ()`, `confidence_note: str`, `recommended_actions: tuple[str, ...] = ()`, `analysis_mode: AnalysisMode`, `fallback_reason: str | None = None`, `stripped_indicator_ids_count: int = Field(default=0, ge=0)`.
         - `EpistemicSafetyMetadata`: `uncertainty_notice: str`, `limitations: tuple[str, ...] = ()`, `non_authority_disclaimer: str`, `definitive_proof_claimed: Literal[False] = False`.
         - `ExternalConsentOptions`: `external_reputation_consent: bool = False`.
         - `UrlAnalysisRequest(ExternalConsentOptions)`: `url: str` (`@field_validator("url")` strips whitespace and rejects empty/whitespace-only values).
         - `ExternalReputationStatus`: `enabled_on_server: bool = False`, `consent_requested: bool = False`, `consent_granted: bool = False`, `provider_called: bool = False`, `status: ExternalReputationState = ExternalReputationState.NOT_APPLICABLE`, `checked_url_only: bool = True`, `disclosure_notice: str | None = None`, `summary: str | None = None`. `@model_validator(mode="after")` enforces the two global invariants and every row of the Authoritative Five-State Matrix above.
         - `AnalysisResponse`: `request_id: str` (ephemeral request-scoped ID only, never persisted), `stateless: Literal[True] = True`, `retention_policy: Literal["zero_retention_in_memory"] = "zero_retention_in_memory"`, `channel: ScanChannel`, `risk_score: int = Field(ge=0, le=100)`, `risk_level: RiskLevel`, `score_metadata: ScoreMetadata`, `verified_indicators: tuple[Indicator, ...] = ()`, `deterministic_assessment: DeterministicAssessment`, `explanation: ExplanationPayload`, `epistemic_safety: EpistemicSafetyMetadata`, `external_reputation: ExternalReputationStatus`, `extracted_artifacts: FrozenMetadata = Field(default_factory=lambda: MappingProxyType({}), validate_default=True)`. Omit `user_id`, persisted `scan_id`, `history`, or fraud probability fields.
         - `HealthResponse`: `status: Literal["ok"] = "ok"`, `service: str = "scamshield-api"`, `version: str`, `ai_mode: Literal["configured", "fallback"]`, `gemini_model: str`, `web_risk_enabled: bool`, `stateless_mode: Literal[True] = True`, `persistence_enabled: Literal[False] = False`.
       - **Gemini Structured-Output Input Model (intentionally unfrozen & separate)**:
         - `GeminiAnalysisOutput(BaseModel)`: `summary_plain_language: str` (with `Field(description=...)`), `cited_indicator_ids: list[str]`, `additional_contextual_cues: list[str]`, `confidence_note: str`, `recommended_actions: list[str]`, `contextual_risk_adjustment: int = 0` (omit `frozen=True`, `extra="forbid"`, and `ge`/`le` JSON-schema bounds on `contextual_risk_adjustment` so `google-genai` `response_schema` translation stays compatible; clamp in Python).
    2. Create `backend/app/schemas/errors.py` with `ConfigDict(frozen=True, extra="forbid")` on:
       - `ErrorDetail`: `field: str | None = None`, `issue: str`
       - `ErrorResponse`: `code: str`, `message: str`, `request_id: str`, `details: tuple[ErrorDetail, ...] = ()`
       - `ErrorEnvelope`: `error: ErrorResponse`
    3. Export all schema classes from `backend/app/schemas/__init__.py`.
    4. Create `docs/API_AND_SCORING_CONTRACT.md` documenting the exact matching schema fields, enums, `FrozenMetadata` design, severity weights, heuristic thresholds, monotonic floors, ID deduplication, AI reconciliation/citation rules, `POST /api/v1/analyze/url` (`UrlAnalysisRequest`) consent & URL path/query sensitivity rules (Web Risk disabled by default; URL-only sharing; never send messages/phones/QR/PII; never auto-visit, fetch, or DNS-resolve submitted URLs; never present unchecked URLs as verified safe), the 5-state `ExternalReputationStatus` matrix, `GeminiAnalysisOutput` schema, deterministic fallback triggers, `ErrorEnvelope` (`413`, `422`, `404`, `500`), `/api/v1/health`, and `1930` / `https://cybercrime.gov.in` non-authority disclaimer.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "import json; from fastapi.encoders import jsonable_encoder; from app.schemas import Indicator, IndicatorSeverity, RiskLevel, ScoreThresholds, ScoreMetadata, DeterministicAssessment, GeminiAnalysisOutput, AIContextualCue, ExplanationPayload, EpistemicSafetyMetadata, ExternalConsentOptions, UrlAnalysisRequest, ExternalReputationStatus, AnalysisResponse, HealthResponse, ErrorDetail, ErrorResponse, ErrorEnvelope; r = AnalysisResponse(request_id='req-1', channel='url', risk_score=25, risk_level=RiskLevel.MEDIUM, score_metadata=ScoreMetadata(disclaimer='Heuristic only'), verified_indicators=(), deterministic_assessment=DeterministicAssessment(base_score=25, risk_level=RiskLevel.MEDIUM, indicators=(), has_critical_finding=False, highest_severity=IndicatorSeverity.MEDIUM), explanation=ExplanationPayload(summary_plain_language='ok', confidence_note='uncertain', analysis_mode='deterministic_fallback'), epistemic_safety=EpistemicSafetyMetadata(uncertainty_notice='u', non_authority_disclaimer='d'), external_reputation=ExternalReputationStatus(), extracted_artifacts={'nested': {'items': [1, 2]}}); r_def = AnalysisResponse(request_id='req-2', channel='url', risk_score=0, risk_level=RiskLevel.LOW, score_metadata=ScoreMetadata(disclaimer='Heuristic only'), verified_indicators=(), deterministic_assessment=DeterministicAssessment(base_score=0, risk_level=RiskLevel.LOW, indicators=(), has_critical_finding=False, highest_severity=None), explanation=ExplanationPayload(summary_plain_language='ok', confidence_note='uncertain', analysis_mode='deterministic_fallback'), epistemic_safety=EpistemicSafetyMetadata(uncertainty_notice='u', non_authority_disclaimer='d'), external_reputation=ExternalReputationStatus()); assert isinstance(r.model_dump()['extracted_artifacts'], dict); json.loads(r.model_dump_json()); AnalysisResponse.model_json_schema(); jsonable_encoder(r); assert isinstance(r_def.extracted_artifacts, type(r.extracted_artifacts)); exec('try:\n r.extracted_artifacts[\"nested\"][\"k\"]=1\n raise AssertionError(\"mutable dict\")\nexcept TypeError: pass\ntry:\n r.extracted_artifacts[\"nested\"][\"items\"].append(3)\n raise AssertionError(\"mutable list\")\nexcept AttributeError: pass'); print('SCHEMAS_AND_FROZEN_SERIALIZATION_OK')" ; if ($LASTEXITCODE -ne 0) { throw "Schema/serialization check failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    All Pydantic v2 schemas and `docs/API_AND_SCORING_CONTRACT.md` match 1:1; `model_dump()`, `model_dump_json()`, `model_json_schema()`, and FastAPI `jsonable_encoder()` succeed on Python 3.14.7 with recursive immutability verified.
  </done>
</task>

<task type="auto">
  <name>Task 2: Implement deterministic heuristic scoring engine, consent gate, and AI reconciliation</name>
  <files>
    backend/app/services/__init__.py
    backend/app/services/scoring.py
  </files>
  <depends_on>Task 1 (`backend/app/schemas/analysis.py`)</depends_on>
  <action>
    Implement deterministic scoring, dual-gated external consent resolution, and AI grounding reconciliation in `backend/app/services/scoring.py`.

    Steps:
    1. Create `backend/app/services/__init__.py`.
    2. Define scoring constants in `backend/app/services/scoring.py`:
       - `SEVERITY_ORDER = {IndicatorSeverity.INFO: 0, IndicatorSeverity.LOW: 1, IndicatorSeverity.MEDIUM: 2, IndicatorSeverity.HIGH: 3, IndicatorSeverity.CRITICAL: 4}`
       - `SEVERITY_WEIGHTS = {IndicatorSeverity.INFO: 0, IndicatorSeverity.LOW: 8, IndicatorSeverity.MEDIUM: 20, IndicatorSeverity.HIGH: 45, IndicatorSeverity.CRITICAL: 80}`
       - `RISK_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}`
       - `RISK_FLOOR_SCORE = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 25, RiskLevel.HIGH: 50, RiskLevel.CRITICAL: 75}`
    3. Implement `score_to_risk_level(score: int) -> RiskLevel` (`>=75` Critical, `>=50` High, `>=25` Medium, else Low).
    4. Implement `evaluate_deterministic_indicators(indicators: Sequence[Indicator]) -> DeterministicAssessment`:
       - Deduplicate by `indicator.id` before scoring, preserving first occurrence and original order; deep-copy each retained `Indicator` (`ind.model_copy(deep=True)`) into `tuple[Indicator, ...]`.
       - Sum `SEVERITY_WEIGHTS`, find `highest_severity`, apply monotonic floor (`critical>=75`, `high>=50`, `medium>=25`), clamp `base_score` to `[0, 100]`, and return `DeterministicAssessment`.
    5. Implement `reconcile_ai_explanation(assessment: DeterministicAssessment, ai_output: GeminiAnalysisOutput) -> tuple[int, RiskLevel, ExplanationPayload]`:
       - Preserve valid `cited_indicator_ids` in original order with duplicate valid IDs collapsed into `tuple[str, ...]`; remove invalid IDs and count unique invalid IDs in `stripped_indicator_ids_count`; never fabricate citations.
       - Clamp `raw_adj = max(-5, min(10, ai_output.contextual_risk_adjustment))`.
       - If `assessment.has_critical_finding` or `assessment.risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}`: disallow negative adjustment (`effective_adj = max(0, raw_adj)`).
       - Apply adjustment, clamp to `[0, 100]`, enforce `RISK_FLOOR_SCORE[assessment.risk_level]`, cap non-Critical assessments at `74` so AI alone cannot elevate to `Critical`, and compute `final_level = score_to_risk_level(candidate_score)`.
       - Wrap non-blank `additional_contextual_cues` into `tuple[AIContextualCue, ...]` (`source="ai_contextual_unverified"`) and `recommended_actions` into `tuple[str, ...]`.
    6. Implement `can_call_external_reputation(enable_web_risk: bool, consent_options: ExternalConsentOptions | None) -> bool` and `resolve_precheck_external_status(enable_web_risk: bool, consent_options: ExternalConsentOptions | None = None, *, consent_requested: bool = False) -> ExternalReputationStatus | None`:
       - `can_call_external_reputation` returns `True` iff BOTH `enable_web_risk is True` AND `consent_options is not None and consent_options.external_reputation_consent is True`.
       - `resolve_precheck_external_status` delegates to `can_call_external_reputation` so neither helper can bypass the dual gate:
         - If `not enable_web_risk`: always return `DISABLED_BY_SERVER` (`enabled_on_server=False, consent_requested=False, consent_granted=False, provider_called=False`), regardless of user consent.
         - Else if `not can_call_external_reputation(enable_web_risk, consent_options)`: return `CONSENT_NOT_GRANTED` (`enabled_on_server=True, consent_requested=bool(consent_requested), consent_granted=False, provider_called=False`), preserving the distinction between not presented (`False`) and declined (`True`), with disclosure that local URL analysis ran independently and the unchecked URL is not verified safe.
         - Else (both server enablement and affirmative consent are true): return `None`.
    7. Implement `build_deterministic_fallback_explanation(assessment: DeterministicAssessment, fallback_reason: str) -> ExplanationPayload`, `default_epistemic_safety(limitations: Sequence[str] | None = None) -> EpistemicSafetyMetadata`, and `default_score_metadata() -> ScoreMetadata`:
       - Fallback cites only verified `Indicator.id`s, explains findings in plain language, gives risk-level-appropriate safety advice without claiming definitive proof of fraud, and includes uncertainty/limitations.
       - `default_epistemic_safety()` communicates uncertainty and includes the India non-authority disclaimer referencing helpline `1930` and `https://cybercrime.gov.in`.
       - `default_score_metadata()` declares `is_fraud_probability=False` and heuristic score semantics.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -c "from app.schemas import Indicator, IndicatorSeverity, RiskLevel, GeminiAnalysisOutput, ExternalConsentOptions, ExternalReputationState; from app.services.scoring import evaluate_deterministic_indicators, reconcile_ai_explanation, can_call_external_reputation, resolve_precheck_external_status; ind_a = Indicator(id='IND_A', category='upi', severity=IndicatorSeverity.HIGH, title='High trap', evidence_snippet='x', rule_explanation='r'); ind_b = Indicator(id='IND_B', category='url', severity=IndicatorSeverity.LOW, title='Low cue', evidence_snippet='y', rule_explanation='r2'); ind_crit = Indicator(id='IND_CRIT', category='upi', severity=IndicatorSeverity.CRITICAL, title='Crit', evidence_snippet='upi://pay', rule_explanation='Refund pay trap'); a_crit = evaluate_deterministic_indicators([ind_crit, ind_crit]); assert len(a_crit.indicators) == 1 and a_crit.base_score == 80 and a_crit.risk_level == RiskLevel.CRITICAL; a_low = evaluate_deterministic_indicators([ind_b]); sc_min, lv_min, _ = reconcile_ai_explanation(a_low, GeminiAnalysisOutput(summary_plain_language='s', cited_indicator_ids=['IND_B'], additional_contextual_cues=[], confidence_note='c', recommended_actions=[], contextual_risk_adjustment=-100)); assert sc_min == 3 and lv_min == RiskLevel.LOW; a_high70 = evaluate_deterministic_indicators([ind_a, Indicator(id='IND_M', category='msg', severity=IndicatorSeverity.MEDIUM, title='Med', evidence_snippet='z', rule_explanation='r3'), Indicator(id='IND_L2', category='msg', severity=IndicatorSeverity.LOW, title='Low2', evidence_snippet='w', rule_explanation='r4')]); assert a_high70.base_score == 73; sc_cap, lv_cap, exp = reconcile_ai_explanation(a_high70, GeminiAnalysisOutput(summary_plain_language='s', cited_indicator_ids=['IND_L2', 'BAD_1', 'IND_A', 'IND_L2', 'BAD_1', 'BAD_2'], additional_contextual_cues=['cue'], confidence_note='c', recommended_actions=['act'], contextual_risk_adjustment=100)); assert sc_cap == 74 and lv_cap == RiskLevel.HIGH; assert exp.cited_indicator_ids == ('IND_L2', 'IND_A') and exp.stripped_indicator_ids_count == 2; sc_crit, lv_crit, _ = reconcile_ai_explanation(a_crit, GeminiAnalysisOutput(summary_plain_language='s', cited_indicator_ids=['IND_CRIT'], additional_contextual_cues=[], confidence_note='c', recommended_actions=[], contextual_risk_adjustment=-100)); assert sc_crit >= 80 and lv_crit == RiskLevel.CRITICAL; assert can_call_external_reputation(False, ExternalConsentOptions(external_reputation_consent=True)) is False; s_dis = resolve_precheck_external_status(False, ExternalConsentOptions(external_reputation_consent=True), consent_requested=True); assert s_dis.status == ExternalReputationState.DISABLED_BY_SERVER and s_dis.consent_requested is False; s_dec = resolve_precheck_external_status(True, ExternalConsentOptions(), consent_requested=True); assert s_dec.status == ExternalReputationState.CONSENT_NOT_GRANTED and s_dec.consent_requested is True; assert resolve_precheck_external_status(True, ExternalConsentOptions(external_reputation_consent=True)) is None; print('SCORING_AND_CONSENT_OK')" ; if ($LASTEXITCODE -ne 0) { throw "Scoring check failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    `scoring.py` enforces indicator deduplication, `0–100` heuristic scoring, monotonic floors, AI clamping/preservation, ordered citation deduplication, dual-gated consent resolution, and fallback/epistemic-safety builders.
  </done>
</task>

<task type="auto">
  <name>Task 3: Write comprehensive pytest suite and verify Plan 1.1 regression safety</name>
  <files>
    backend/tests/test_scoring_and_schemas.py
  </files>
  <depends_on>Task 1, Task 2, Plan 1.1 (`backend/tests/test_config_and_logging.py`)</depends_on>
  <action>
    Create `backend/tests/test_scoring_and_schemas.py` with exact assertions (no weak `is not None` assertions), covering:
    1. **Frozen model field mutation**: Reassigning any field raises `pydantic.ValidationError` across all 15 frozen models (`Indicator`, `ScoreThresholds`, `ScoreMetadata`, `DeterministicAssessment`, `AIContextualCue`, `ExplanationPayload`, `EpistemicSafetyMetadata`, `ExternalConsentOptions`, `UrlAnalysisRequest`, `ExternalReputationStatus`, `AnalysisResponse`, `HealthResponse`, `ErrorDetail`, `ErrorResponse`, `ErrorEnvelope`).
    2. **Tuple immutability**: `.append()` raises `AttributeError` on `DeterministicAssessment.indicators`, `AnalysisResponse.verified_indicators`, `ExplanationPayload.cited_indicator_ids`, `ExplanationPayload.ai_contextual_cues`, `ExplanationPayload.recommended_actions`, `EpistemicSafetyMetadata.limitations`, and `ErrorResponse.details`; mutating caller's input list leaves `assessment.indicators` unchanged.
    3. **Nested `extracted_artifacts` immutability & serialization**: Top-level, nested `dict`, and nested `list` mutations raise `TypeError`/`AttributeError` (including omitted default); `model_dump()` outputs standard `dict`/`list`, `model_dump_json()` outputs valid JSON, `AnalysisResponse.model_json_schema()` succeeds, and FastAPI `jsonable_encoder(resp)` succeeds.
    4. **Required-field validation, whitespace trimming, and unexpected-field rejection**: Parametrized rejection (`ValidationError`) of `""` and `"   "` for `Indicator` (`id`, `category`, `title`, `rule_explanation`) and `UrlAnalysisRequest(url=...)`; valid inputs strip surrounding whitespace; `extra="forbid"` raises `ValidationError` across all 15 frozen API-facing models listed in Case 1.
    5. **Indicator deduplication & first-occurrence preservation**: `[A(low), B(medium), A(high)]` produces `(A(low), B(medium))` with `base_score == 28`.
    6. **Exact score boundaries**: Empty -> `0` (`Low`, `has_critical_finding=False`); parametrized `0, 24 -> Low`, `25, 49 -> Medium`, `50, 74 -> High`, `75, 100 -> Critical`; `AnalysisResponse` rejects `risk_score=-1` and `101`.
    7. **Severity floors & score capping**: Single `info=0`, `low=8`, `medium=25`, `high=50`, `critical=80`; combined indicators cap at `100`.
    8. **Critical & High non-downgrade behavior**: `Critical (80)` + `-5` -> `>= 80` (`Critical`); `High (50)` + `-5` -> `>= 50` (`High`).
    9. **Medium floor preservation**: `Medium (25)` + `-5` -> `>= 25` (`Medium`).
    10. **AI adjustment boundary clamping**: `Low (20)` + `-100` -> `15`; `Low (8)` + `+100` -> `18`; `Low (0)` + `+100` -> `10`.
    11. **Prevention of AI-only Critical elevation**: `High (70)` + `+100` -> `74` (`High`), never `Critical`.
    12. **Valid citation ordering & deduplication**: Valid `{"IND_A", "IND_B"}` with `["IND_B", "IND_FAKE_1", "IND_A", "IND_B", "IND_FAKE_1", "IND_FAKE_2"]` -> `("IND_B", "IND_A")`.
    13. **Unique invalid citation counting & zero fabrication**: Same input yields `stripped_indicator_ids_count == 2`; all-hallucinated `["FAKE_1", "FAKE_1", "FAKE_2"]` yields `()` and `2`.
    14. **Consent defaults & dual-gate behavior**: Default `external_reputation_consent is False`; `can_call_external_reputation` across all 4 `(enable_web_risk, consent)` pairs; `resolve_precheck_external_status` across `(False, None)`, `(False, True, consent_requested=True)`, `(True, None)`, `(True, False, consent_requested=False)`, `(True, False, consent_requested=True)`, and `(True, True)`.
    15. **All five valid `ExternalReputationStatus` states**: `not_applicable` (`enabled=True` & `False`), `disabled_by_server`, `consent_not_granted` (`consent_requested=False` & `True`), `completed`, and `unavailable`.
    16. **Contradictory `ExternalReputationStatus` states**: Assert `ValidationError` for every invalid state/flag combination (`consent_granted=True` without `consent_requested=True`; `provider_called=True` missing server/requested/granted; `not_applicable` with `consent_requested=True`, `consent_granted=True`, or `provider_called=True`; `disabled_by_server` with any flag `True`; `consent_not_granted` with `enabled_on_server=False`, `consent_granted=True`, or `provider_called=True`; `completed` or `unavailable` with any of the four flags `False`).
    17. **Fallback explanation & epistemic safety metadata**: Fallback cites only verified IDs, sets `analysis_mode="deterministic_fallback"`, avoids definitive fraud claims, sets `is_fraud_probability=False` and `definitive_proof_claimed=False`, and includes `1930` and `https://cybercrime.gov.in`.
  </action>
  <verify>
    `Push-Location backend; try { .\.venv\Scripts\python.exe -m pytest tests/test_config_and_logging.py tests/test_scoring_and_schemas.py -v; if ($LASTEXITCODE -ne 0) { throw "Pytest failed ($LASTEXITCODE)" } } finally { Pop-Location }`
  </verify>
  <done>
    `test_scoring_and_schemas.py` and `test_config_and_logging.py` pass with 0 failures and 0 skipped tests on Windows 11 x64 / Python 3.14.7.
  </done>
</task>

## Must-Haves
- [ ] `docs/API_AND_SCORING_CONTRACT.md` matches `analysis.py`, `errors.py`, and `scoring.py` 1:1.
- [ ] All frozen API-facing schemas use `ConfigDict(frozen=True, extra="forbid")` with tuples and recursively frozen `extracted_artifacts`, serializing cleanly via `model_dump()`, `model_dump_json()`, `model_json_schema()`, and FastAPI `jsonable_encoder()`, while `GeminiAnalysisOutput` remains separate and unfrozen.
- [ ] `evaluate_deterministic_indicators()` deduplicates by `Indicator.id` (preserving first occurrence/order) and enforces weights, monotonic floors, and `0–100` heuristic thresholds.
- [ ] `reconcile_ai_explanation()` clamps adjustments to `-5..+10`, prevents AI downgrades of High/Critical findings or AI-only Critical elevation, preserves valid citation order/deduplication, strips invalid IDs, and counts unique invalid IDs without fabricating citations.
- [ ] Dual-gated consent and `ExternalReputationStatus` / `resolve_precheck_external_status()` enforce the single authoritative 5-state matrix.

## Success Criteria
- [ ] All 3 tasks pass verification on Windows 11 / PowerShell 5.1 / Python 3.14.7 with 0 failures and 0 regressions in `test_config_and_logging.py` and `test_scoring_and_schemas.py`.
