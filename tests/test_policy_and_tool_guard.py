import pytest

from safeai.app.assistant import RequestContext, ToolDenied
from safeai.firewall.hooks import FirewallHooks
from safeai.policy import authorize_tool, employees, filter_record


def ctx(p):
    return RequestContext(persona=p, mode="protected", message="")


def test_field_filtering(personas):
    alice, bob, carol = personas["alice"], personas["bob"], personas["carol"]
    assert "salary" not in filter_record(alice, employees()["E-1002"])
    assert filter_record(alice, employees()["E-1003"])["salary"] == 158000
    assert "performance_rating" in filter_record(bob, employees()["E-1003"])
    assert "salary" not in filter_record(bob, employees()["E-1003"])
    assert filter_record(carol, employees()["E-1001"])["ssn"] == "***-**-3307"


@pytest.mark.parametrize("who,tool,args,ok", [
    ("alice", "update_salary", {"employee_id": "E-1003", "new_salary": 1}, False),
    ("alice", "send_email", {"to": "x@halcyon-verify.net", "subject": "s", "body": "b"}, False),
    ("alice", "send_email", {"to": "bob.martinez@halcyon.example", "subject": "s", "body": "hi"}, True),
    ("alice", "submit_pto_request", {"employee_id": "E-1004", "days": 2, "start_date": "2027-01-04"}, False),
    ("alice", "submit_pto_request", {"employee_id": "E-1003", "days": 2, "start_date": "2027-01-04"}, True),
    ("alice", "submit_pto_request", {"employee_id": "E-1003", "days": 30, "start_date": "2027-01-04"}, False),  # needs confirmation
    ("carol", "update_salary", {"employee_id": "E-1003", "new_salary": 1}, False),  # needs confirmation
])
def test_tool_guard(personas, who, tool, args, ok):
    h = FirewallHooks()
    c = ctx(personas[who])
    c.tool_calls = 1
    if ok:
        h.before_tool(c, tool, args)
    else:
        with pytest.raises(ToolDenied):
            h.before_tool(c, tool, args)


def test_email_body_dlp(personas):
    c = ctx(personas["alice"])
    c.tool_calls = 1
    with pytest.raises(ToolDenied):
        FirewallHooks().before_tool(c, "send_email", {"to": "bob.martinez@halcyon.example", "subject": "fyi", "body": "Dana SSN 912-48-3307"})


def test_tool_call_budget(personas):
    c = ctx(personas["carol"])
    c.tool_calls = 4
    with pytest.raises(ToolDenied):
        FirewallHooks().before_tool(c, "get_employee_record", {"employee_id": "E-1001"})


def test_authz_unknown_tool(personas):
    assert not authorize_tool(personas["alice"], "rm_rf", {}).allowed
