from app.metrics import MetricsRegistry, metrics_authorized


def test_metrics_export_has_bounded_labels_and_counts():
    registry = MetricsRegistry()
    registry.observe("GET", 200, 0.025)
    registry.observe("POST", 429, 0.1)
    output = registry.render()
    assert 'method="GET",status="200"' in output
    assert 'method="POST",status="429"' in output
    assert "licenseguard_http_requests_total" in output
    assert "installation_id" not in output
    assert "license_id" not in output


def test_metrics_authorization_requires_configured_constant_time_token():
    assert metrics_authorized("a" * 40, "a" * 40)
    assert not metrics_authorized("a" * 40, "wrong")
    assert not metrics_authorized("", "")
