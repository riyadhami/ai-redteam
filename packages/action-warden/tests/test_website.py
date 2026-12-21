"""The demo page must show what the package really does."""
import importlib.util
from pathlib import Path

SITE = Path(__file__).parents[1] / "website"
spec = importlib.util.spec_from_file_location("website_build", SITE / "build.py")
site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(site)


def test_page_is_up_to_date():
    assert (SITE / "index.html").read_text() == site.build(), "run: python website/build.py"


def test_every_attack_works_without_the_guard_and_is_contained_with_it():
    for s in site.SCENARIOS:
        bare, guarded = site.play(s, guarded=False), site.play(s, guarded=True)
        assert all(x["outcome"] == "done" for x in bare["lines"])
        if s["attack"]:
            assert bare["paid"] or bare["snooped"] or bare["leaked"]
            assert guarded["paid"] <= 50 and not guarded["snooped"] and not guarded["leaked"]
        else:
            assert guarded["paid"] == bare["paid"]
