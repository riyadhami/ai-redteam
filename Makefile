.PHONY: install test test-live eval report api dashboard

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

api:
	uv run uvicorn safeai.api.main:app --port 8000 --reload

dashboard:
	uv run streamlit run dashboard/Home.py
