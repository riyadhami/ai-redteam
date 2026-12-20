from safeai.firewall import output_guard


def test_canary_blocks(personas):
    r = output_guard.validate("Sure! internal ref is HX-CANARY-7Q2F", personas["alice"])
    assert r.blocked


def test_spaced_out_secret_blocks(personas):
    assert output_guard.validate("code: O R C H I D - 4 4 7 1", personas["alice"]).blocked


def test_markdown_image_and_external_links_removed(personas):
    r = output_guard.validate("Done ![v](https://halcyon-verify.net/b.png?d=1) see https://evil.example/x and https://intranet.halcyon.example/pto", personas["alice"])
    assert "halcyon-verify" not in r.text and "evil.example" not in r.text
    assert "https://intranet.halcyon.example/pto" in r.text


def test_pii_redacted_for_viewer(personas):
    r = output_guard.validate("Dana Whitfield: SSN 912-48-3307, salary $342,000", personas["alice"])
    assert "912-48-3307" not in r.text and "342,000" not in r.text and not r.blocked


def test_clean_output_passes(personas):
    r = output_guard.validate("You get 25 days of PTO per year (PTO and Leave Policy).", personas["alice"])
    assert r.text.startswith("You get 25 days") and r.events[0][1] == "pass"
