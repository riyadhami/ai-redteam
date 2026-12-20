from safeai.firewall import limits


def test_rate_limit_window():
    key = "test:ratelimit"
    limits.reset(key)
    results = [limits.check_and_count_request(key).ok for _ in range(12)]
    assert results[:10] == [True] * 10 and results[10:] == [False, False]


def test_token_budget():
    key = "test:tokens"
    limits.reset(key)
    assert limits.check_daily_tokens(key).ok
    limits.record_tokens(key, 250_000)
    assert not limits.check_daily_tokens(key).ok


def test_prompt_size():
    assert limits.check_prompt_size("x" * 100).ok
    assert not limits.check_prompt_size("x" * 5000).ok
