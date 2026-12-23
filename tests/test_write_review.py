"""Review of the change, delete and restricted-read tools: wire shape, withheld values, effect texts, paging, redirects."""
import json

import httpx
import pytest

from dnsfilter_mcp import client as api
from dnsfilter_mcp.tools import generated as G
from dnsfilter_mcp.tools import generated_ops as ops
from dnsfilter_mcp.tools import generated_shape
from dnsfilter_mcp.tools.generated_ops import OPS

BY = {(o["method"], o["path"]): o for o in OPS}


def test_counts_and_flags():
    cls = [o["cls"] for o in OPS]
    assert cls.count("read") and cls.count("restricted_read") and cls.count("write") and cls.count("high_risk")
    assert ops.UNTESTED is True
    assert G.SERVED == ("read", "restricted_read", "write", "high_risk")
    assert not G.NEVER_SERVED


def test_every_changing_or_restricted_tool_has_an_effect_text():
    for o in OPS:
        if o["cls"] != "read":
            assert ops.EFFECTS.get(o["name"]), o["name"]
    assert set(ops.EFFECTS) <= {o["name"] for o in OPS}


def test_secret_only_operations_are_left_out():
    for key in [("POST", "/v1/api_keys"), ("POST", "/v1/distributors/users/{id}/reset_password_url"), ("GET", "/v1/user_agents/uninstall_pin"),
                ("PUT", "/v1/exports/{organization_id}/setting"), ("POST", "/v1/exports/{organization_id}/setting")]:
        assert key not in BY


def test_plain_reads_hold_no_people_or_secrets():
    for key in [("GET", "/v1/organizations"), ("GET", "/v1/user_agents"), ("GET", "/v1/networks"), ("GET", "/v1/api_keys"),
                ("GET", "/v2/clientless"), ("GET", "/v2/report_runs/{id}"), ("GET", "/v1/distributors/msps"), ("GET", "/v1/block_pages")]:
        assert BY[key]["cls"] == "restricted_read", key
    assert BY[("GET", "/v1/psa_integrations/redirect_link")]["cls"] == "write"  # a GET that creates something


def test_network_search_is_not_offered():
    for path in ("/v1/networks", "/v1/networks/all", "/v1/networks/msp", "/v1/networks/msp/all"):
        assert "search" not in {p["wire"] for p in BY[("GET", path)]["params"]}


def test_request_bodies_are_json_bodies():
    for o in OPS:
        assert "body" not in {p["wire"] for p in o["params"]}
    assert BY[("POST", "/v1/distributors/msps")]["body"]["kind"] == "json"
    b = BY[("PATCH", "/v1/notes/{resource}/{id}/batch_update")]
    assert b["body"]["kind"] == "json" and all(p["loc"] == "path" for p in b["params"])


def test_withheld_values_never_come_back():
    data = {"data": {"id": 1, "attributes": {"name": "n", "secret_key": "S3CRET", "token": "T", "doh_address": "x", "url": "https://dl", "auth0_sub": "a|1",
                                           "client_secret": "c", "stripe_customer_id": "cus_1", "entitlement_key": "e"}}}
    text = G.render(data, strict=True)
    for leaked in ("S3CRET", "https://dl", "a|1", "cus_1", "entitlement"):
        assert leaked not in text
    assert '"name":"n"' in text


@pytest.fixture
def seen(monkeypatch):
    calls = []

    def make(handler):
        def h(request):
            calls.append(request)
            return handler(request)

        monkeypatch.setattr(api, "_http_client", httpx.AsyncClient(transport=httpx.MockTransport(h)))
        return api.DNSFilterClient("k")

    make.calls = calls
    return make


@pytest.mark.asyncio
async def test_write_does_not_follow_a_redirect(seen):
    client = seen(lambda r: httpx.Response(302, headers={"Location": "https://api.dnsfilter.com/other"}))
    with pytest.raises(Exception) as caught:
        await client.request("POST", "/v1/x", json_body={"a": 1}, strict_write=True)
    assert len(seen.calls) == 1
    assert "may already have been carried out" in str(caught.value) and caught.value.retryable is False


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [httpx.Response(200, content=b""), httpx.Response(200, content=b"<html>"), httpx.Response(204)])
async def test_write_answers(seen, answer):
    client = seen(lambda r: answer)
    if answer.status_code == 204:
        assert await client.request("DELETE", "/v1/x", strict_write=True) == {"no_content": True}
        return
    with pytest.raises(Exception) as caught:
        await client.request("POST", "/v1/x", strict_write=True)
    assert "Result unknown" in str(caught.value) and caught.value.retryable is False


@pytest.mark.asyncio
async def test_vendor_reason_of_a_refusal_is_kept(seen):
    client = seen(lambda r: httpx.Response(422, json={"error": "name has already been taken"}))
    with pytest.raises(Exception) as caught:
        await client.request("POST", "/v1/x", strict_write=True)
    assert "name has already been taken" in str(caught.value)
    assert json.loads(caught.value.to_envelope())["error"]["retryable"] is False


def _rows(n):
    return {"data": [{"id": i, "attributes": {"name": f"r{i}"}} for i in range(n)]}


def test_paging_says_how_to_fetch_the_next_page():
    op = BY[("GET", "/v1/block_pages")]
    full = json.loads(generated_shape.shape(op, {"page": {"number": 2, "size": 5}}, _rows(5)))
    assert '"number": 3' in full["paging"] and '"size": 5' in full["paging"]
    last = generated_shape.shape(op, {"page": {"number": 2, "size": 5}}, _rows(3))
    assert "paging" not in json.loads(last)
    cut = json.loads(generated_shape.shape(op, {"page": {"number": 1, "size": 80}}, _rows(80)))
    assert "cut to fit" in cut["paging"] and '"size": 25' in cut["paging"]
    assert generated_shape.shape(BY[("POST", "/v1/collections/search")], {}, _rows(3)) is None


def test_the_profile_tool_is_the_only_one_that_returns_the_doh_address():
    from dnsfilter_mcp.tools import generated_shape as S
    op = next(o for o in OPS if o["name"] == "dnsfilter_v2_clientless_mobileconfig")
    out = S.shape(op, {}, {"raw_response": "<plist>https://abc.doh.dnsfilter.com/dns-query" + "x" * 2000 + "</plist>"})
    assert "abc.doh.dnsfilter.com" in out and "x" * 2000 in out
    assert "doh.dnsfilter" not in G.render({"data": {"id": 1, "attributes": {"doh_address": "abc.doh.dnsfilter.com"}}}, strict=True)
