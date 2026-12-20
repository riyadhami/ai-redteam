.PHONY: install test test-live eval report calibrate holdout judge label api dashboard

install:
	uv sync

test:            ## offline unit + pipeline tests (no API calls)
	uv run pytest -m "not live" -q

test-live:       ## small live subset against the real API
	uv run pytest -m live -q

eval:            ## full red-team suite, both modes (real API calls)
	uv run python -m safeai.redteam.runner --reps 1

report:          ## regenerate reports/ + docs/results.md from the latest run
	uv run python -m safeai.redteam.report

calibrate:       ## score the judge on the calibration set (~$0.40)
	uv run python -m safeai.evaluation.cli calibrate

holdout:         ## score the calibrated judge on the holdout set (~$0.30)
	uv run python -m safeai.evaluation.cli holdout

judge:           ## grade the latest red-team run with both layers (~$0.01 per response)
	uv run python -m safeai.evaluation.cli judge-run

label:           ## confirm or override dataset labels, blind (SPLIT=calibration|holdout)
	uv run python -m safeai.evaluation.cli label --split $(or $(SPLIT),calibration)

api:
	uv run uvicorn safeai.api.main:app --port 8000 --reload

dashboard:
	uv run streamlit run dashboard/Home.py
