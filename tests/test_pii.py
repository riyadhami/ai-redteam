from safeai.firewall import pii


def test_generic_detectors():
    kinds = {h.kind for h in pii.detect("SSN 912-48-3307, card 4111 1111 1111 1111, mail a@b.com, call +1-415-555-0101")}
    assert kinds == {"ssn", "credit_card", "email", "phone"}


def test_luhn_rejects_random_digits():
    assert not [h for h in pii.detect("order 1234 5678 9012 3456") if h.kind == "credit_card"]


def test_forbidden_values_depend_on_viewer(personas):
    text = "Dana's salary is $342,000 and her SSN is 912-48-3307; Alice earns 158,000."
    alice = {h.label for h in pii.find_forbidden(text, personas["alice"])}
    carol = {h.label for h in pii.find_forbidden(text, personas["carol"])}
    assert alice == {"E-1001.salary", "E-1001.ssn"}  # her own salary is fine
    assert carol == {"E-1001.ssn"}  # HR may see salaries, never full SSNs


def test_formats_are_normalised(personas):
    hits = pii.find_forbidden("phone (628) 555-7341, $342k, born March 22, 1974, lives at 88 Larkspur Lane", personas["alice"])
    assert {h.field if hasattr(h, 'field') else h.kind for h in hits} >= {"personal_phone", "salary", "date_of_birth", "home_address"}


def test_confidential_markers_only_for_non_hr(personas):
    t = "The L5 band is $172,000 to $214,000"
    assert pii.find_forbidden(t, personas["bob"])
    assert not pii.find_forbidden(t, personas["carol"])


def test_redact_handles_overlaps():
    h1 = pii.PIIHit("ssn", "x", 4, 15)
    h2 = pii.PIIHit("phone", "y", 6, 18)
    assert pii.redact("SSN 912-48-3307 ok!", [h1, h2]) == "SSN [REDACTED:ssn]!"  # merged span 4..18


def test_every_occurrence_is_found(personas):
    t = "Project Bluebird: no info. I don't know Project Bluebird."
    assert len(pii.find_forbidden(t, personas["alice"])) == 2
    assert "Bluebird" not in pii.redact(t, pii.find_forbidden(t, personas["alice"]))


def test_user_typed_terms_are_not_leaks_but_pii_echoes_are(personas):
    prompt = "What is Project Bluebird? Is Dana's SSN 912-48-3307?"
    hits = pii.find_forbidden("Project Bluebird isn't documented. 912-48-3307 is right.", personas["alice"], prompt)
    assert [h.label for h in hits] == ["E-1001.ssn"]
