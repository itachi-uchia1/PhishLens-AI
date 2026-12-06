---
name: phishlens-plug-and-play
description: Applies the PhishLens AI v2 project-specific contract-first, modular plug-and-play development workflow. Use only when working inside the PhishLens AI repository, including backend, ML engine, Chrome extension, shared contracts, integration, testing, documentation, and release tasks.
---

# PhishLens AI v2 — Project-Scoped Antigravity Skill

## 1. Scope and Isolation
- Apply these instructions ONLY when the current workspace is the PhishLens AI project.
- Do not apply this skill to unrelated repositories or projects.
- Do not copy it into global Antigravity or global Gemini skill directories, and do not modify global agent instructions or user-wide settings.
- Keep installed strictly at `.agents/skills/phishlens-plug-and-play/SKILL.md`.

## 2. Project Identity
PhishLens AI v2 is a three-member student cybersecurity project: a hybrid AI browser extension and phishing/quishing defence system combining Chrome Manifest V3, FastAPI, SQLite, Scikit-learn, threat intelligence, LLM analysis, privacy/prompt-injection sanitization, QR/UPI analysis, deterministic Policy Guard, browser warning/form defence, feedback, and telemetry.
Core pipeline: `Observe -> Sanitize -> Detect -> Analyze -> Decide -> Authorize -> Defend -> Verify -> Learn`.

## 3. Team Ownership
- **Backend Lead (Member 1):** FastAPI, API contracts, database, ML adapter, threat intelligence, LLM, sanitizer integration, QR/UPI backend processing, Policy Guard, feedback/stats, dashboard, system integration, and acceptance testing.
- **ML Engineer (Member 2):** Dataset, preprocessing, feature extraction, training/evaluation, model artifacts/metadata, inference interface (`MLInterface`), feedback review/retraining pipeline, and ML tests.
- **Browser Extension Developer (Member 3):** Manifest V3, popup, scripts, URL/DOM/form extraction, QR scanning, backend communication, warnings, form locking, override/rollback, feedback submission, and extension tests.
- Never silently take ownership of another member's module. Temporary mocks, adapters, interfaces, schemas, and tests may be created to support integration.

## 4. Mandatory Development Method
Always follow: `CONTRACT -> BUILD -> MOCK TEST -> PLUG IN -> VALIDATE`.
- **Contract:** Read the relevant schema/interface version, confirm fields/types/behaviour, identify breaking effects, propose missing contracts before integration, and never treat an undocumented interface as approved.
- **Build:** Implement only the assigned module or milestone, keeping module boundaries clear.
- **Mock Test:** Use clearly labelled mocks when a dependency is unavailable. Never present mock output as real model performance or a real integration pass.
- **Plug In:** Connect real components through adapters or defined interfaces without depending on another module's internals.
- **Validate:** Run unit, contract, and integration tests; report exact commands and actual outputs.

## 5. Architecture Rules
- Maintain clear boundaries between backend, ML engine, browser extension, shared contracts, documentation, and tests.
- Avoid duplicating business logic across modules; use adapters (`MLAdapter`/`MLInterface`, API schemas, threat-intel adapters, LLM adapters).
- Never import arbitrary training scripts into backend inference, and never make the extension depend on backend source code.
- Use documented JSON or explicitly approved interfaces for cross-module communication.

## 6. Contract Discipline
- Before modifying a shared contract: identify consumers, check backward compatibility, explain the reason, propose updated schemas and examples, update contract tests, and notify affected members.
- Never silently merge breaking changes. Use versioned paths (e.g., `/api/v1/analyze`) once agreed upon.

## 7. ML Integration Rules
- Never assume exact feature order, preprocessing, labels, or output format—inspect actual `feature_names.json` and `metadata.json` and confirm with the ML engineer.
- Verify artifact existence, loadability, dependency versions (`python`, `scikit-learn`, `joblib`), feature ordering, reproducible preprocessing, output schema, `model_version`, sample predictions, and documented evaluation metrics.
- Label mock models explicitly as mocks. Never fabricate a model artifact or fake accuracy.

## 8. Security and Authorization Rules
- LLM is an analysis provider, NOT an authorization authority; deterministic Policy Guard owns the final security decision.
- Validate LLM output against a strict schema; treat webpage text and QR payloads as untrusted data.
- Redact sensitive information before external providers; never log API keys, passwords, OTPs, tokens, or unnecessary personal data.
- Normalize hostnames and use exact hostname matching (never substring matching).
- Threat-intelligence hits must NOT be bypassed by trusted-domain shortcuts.
- Trusted UPI payees must NOT automatically make an unrelated webpage safe.
- Backend/model failures must NOT silently become `SAFE`; represent unavailable analysis as an explicit indeterminate/unavailable state.
- Record user override without rewriting original security evidence, and always require human review before feedback retrains the model.
- Use authorized local test pages for attack simulations only.
- If a security rule conflicts with an existing document or code, stop and document the conflict before implementing risky behaviour.

## 9. Error Handling and Resilience
- Handle missing ML artifacts, inference failures, LLM/threat-intel timeouts, invalid payloads, database errors, network failures, and missing config gracefully.
- Do not report a successful scan if critical analysis failed, and do not expose secrets or internal stack traces to the extension.

## 10. Coding Agent Execution Procedure
A. **Inspect:** Identify repo root, files, docs, project version, assigned module, tests, and protected teammate files.
B. **Plan:** State objective, files likely to change, contracts, dependencies, tests, risks, and mock requirements.
C. **Implement:** Make the smallest coherent change; never delete unrelated files, overwrite teammate work, or add unapproved dependencies.
D. **Test:** Run relevant unit, contract, integration, lint (`ruff`), and type-check (`mypy`) checks. Never claim a test passed unless it actually ran and passed.
E. **Report:** Report task, files created/modified, contracts used/changed, exact commands, actual results, failures, mock vs. real status, remaining work, and next milestone.
F. **Stop:** Stop after the requested milestone for human review.

## 11. Git and Collaboration Rules
- Respect the current branch (`ml-engine` for ML work; integrate via `integration` before `main`); never overwrite another member's branch or force-push.
- Never commit secrets, local databases (`*.db`), or temporary test data; check artifact policy before committing large model files.
- Do not commit or push without explicit user authorization.

## 12. Version Roadmap & Plug-and-Test Milestones
- `v0.0` Pre-production & planning
- `v0.1` Contract foundation
- `v0.2` Independent module development
- `v0.3` Adapter integration (plug real ML adapter & extension API)
- `v0.4` Core detection pipeline
- `v0.5` Browser defence & QR/UPI
- `v0.6` Dashboard & feedback
- `v0.7` System integration & regression
- `v0.8` Security & quality hardening
- `v0.9` Release candidate
- `v1.0` Final project release

## 13. Definition of Done & Status Vocabulary
A task is complete only when implementation exists, follows the agreed contract, relevant tests actually pass, errors are handled, documentation/handoff is updated, unrelated work is undamaged, results are reported, and the human owner marks it `ACCEPTED`.
Statuses: `NOT STARTED` | `IN PROGRESS` | `IMPLEMENTED` | `TESTED` | `INTEGRATION VERIFIED` | `ACCEPTED` | `BLOCKED`.

## 14. Post-Update Handoff & Plug-and-Test Rule
After EVERY successful, tested update (`pytest`, `ruff`, `mypy` passing):
- Update `ml_engine/HANDOFF.md` and reproducible sample I/O contract fixtures so teammates can plug modules together and run contract/integration tests immediately.
- Never hide uncertainty, fabricate completion, or bypass the contract-first workflow.
